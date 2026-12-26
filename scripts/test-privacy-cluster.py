#!/usr/bin/env python3
"""Run a Privacy Ring on a real cluster of Solana validators, under load, while things break.

Several `agave-validator`s run consensus with each other, each in its own network namespace. The
program is deployed the way it is on mainnet, with mainnet's features. Wallets then pay each other
without pause through three Edge PoPs, each of which reads from a different validator, while this
script

  1. lets everything run undisturbed,
  2. delays and drops packets between the validators,
  3. kills a validator, and starts it again,
  4. kills an edge, and starts it again,
  5. cuts the cluster in two halves, so that nothing can become final, and joins them again,
  6. sends transactions that mention the ring's accounts but do nothing (spam), after sending as
     many to other accounts, to tell what the edges suffer from what this machine does.

At the end every atom must be accounted for: the vault holds what the wallets own; every payment
that was reported as landed arrived exactly once and every other one not at all; wallets restored
from their seeds and the chain alone own the same; all edges and all validators agree.

The namespaces have no way out, so nothing leaves this machine. Creating them needs root: the
script starts itself again with sudo and runs every other program as the calling user.

Needs Linux, Python 3.12, iproute2, and in the environment:

  AGAVE_BIN    directory with agave-validator, solana-genesis, solana, solana-keygen, spl-token.
               The first two are not in Solana's release archive. In a checkout of the same version:
               cargo build --release -p agave-validator -p solana-genesis
  AGAVE_SRC    that checkout (for the programs in program-binaries/src/programs)
  PIPE_BIN, EDGE_BIN, PROGRAM_SO    as for test-privacy-localnet.sh

Optional: PHASE_SECONDS (60), VALIDATORS (4), WALLETS (3), SEED (random, printed), KEEP=1,
INACTIVE_FEATURES (features to leave off; default scripts/privacy-inactive-features.txt,
those that mainnet has not activated).
"""

import asyncio
import collections
import concurrent.futures
import json
import os
import pathlib
import random
import re
import shutil
import signal
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.request

ENV = ["AGAVE_BIN", "AGAVE_SRC", "PIPE_BIN", "EDGE_BIN", "PROGRAM_SO", "PHASE_SECONDS",
       "VALIDATORS", "WALLETS", "SEED", "KEEP", "INACTIVE_FEATURES", "TMPDIR"]
ROOT = pathlib.Path(__file__).resolve().parent.parent
HOST = "10.77.0.254"
RPC = 8899
MINT_TOTAL = 1_000_000
DEPOSIT = 512
FEE = 1
UPGRADEABLE = "BPFLoaderUpgradeab1e11111111111111111111111"
PROGRAMS = [
    ("AddressLookupTab1e1111111111111111111111111", UPGRADEABLE, "core_bpf_address_lookup_table"),
    ("Config1111111111111111111111111111111111111", UPGRADEABLE, "core_bpf_config"),
    ("Feature111111111111111111111111111111111111", UPGRADEABLE, "core_bpf_feature_gate"),
    ("Stake11111111111111111111111111111111111111", UPGRADEABLE, "core_bpf_stake"),
    ("TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", UPGRADEABLE, "spl_p_token"),
    ("ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL",
     "BPFLoader2111111111111111111111111111111111", "spl_associated_token_account"),
]


class Failure(Exception):
    pass


START = time.monotonic()


def say(text=""):
    print(f"[{time.monotonic() - START:5.0f}s] {text}" if text else "", flush=True)


def check(what, got, want):
    if got != want:
        raise Failure(f"{what}: expected {want}, got {got}")
    say(f"ok: {what} = {got}")


def b58decode(text):
    n = 0
    for c in text:
        n = n * 58 + "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz".index(c)
    return n.to_bytes(32, "big")


class Cluster:
    def __init__(self):
        need = lambda k: os.environ.get(k) or sys.exit(f"set {k}; see the top of this script")
        self.uid, self.gid = int(os.environ["RING_UID"]), int(os.environ["RING_GID"])
        self.agave = pathlib.Path(need("AGAVE_BIN"))
        self.programs = pathlib.Path(need("AGAVE_SRC")) / "program-binaries/src/programs"
        self.pipe_bin, self.edge_bin = need("PIPE_BIN"), need("EDGE_BIN")
        self.program_so = need("PROGRAM_SO")
        self.phase = float(os.environ.get("PHASE_SECONDS", 60))
        self.n = int(os.environ.get("VALIDATORS", 4))
        self.wallet_count = int(os.environ.get("WALLETS", 3))
        self.seed = int(os.environ.get("SEED") or random.SystemRandom().randrange(2**32))
        self.inactive = pathlib.Path(os.environ.get("INACTIVE_FEATURES")
                                     or ROOT / "scripts/privacy-inactive-features.txt")
        self.w = pathlib.Path(tempfile.mkdtemp(prefix="ring-cluster-"))
        os.chown(self.w, self.uid, self.gid)
        self.nodes, self.validators, self.edges = {}, {}, {}
        self.children, self.forwarder = [], None

    # ---- processes and network

    def user(self):
        home = self.w / "home"
        env = {"HOME": str(home), "PATH": f"{self.agave}:/usr/bin:/bin", "TMPDIR": str(self.w),
               "RUST_LOG": "warn"}
        return dict(user=self.uid, group=self.gid, extra_groups=[], env=env, cwd=self.w)

    def run(self, *cmd, timeout=180, env=None):
        opts = self.user()
        opts["env"] |= env or {}
        r = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, timeout=timeout,
                           stdin=subprocess.DEVNULL, **opts)
        if r.returncode:
            what = " ".join(str(c) for c in cmd[1:8])
            raise Failure(f"{pathlib.Path(str(cmd[0])).name} {what} ...: "
                          f"{r.stderr.strip()[-600:]} {r.stdout.strip()[-600:]}")
        return r.stdout.strip()

    def ip(self, *args, ns=None):
        cmd = (["nsenter", "-t", str(ns), "-n"] if ns else []) + ["ip", *map(str, args)]
        subprocess.run(cmd, check=True, capture_output=True, text=True)

    def build_network(self):
        os.unshare(os.CLONE_NEWNET)
        self.ip("link", "set", "lo", "up")
        for bridge in ("br0", "br1"):
            self.ip("link", "add", bridge, "type", "bridge")
            self.ip("link", "set", bridge, "up")
        self.ip("addr", "add", f"{HOST}/24", "dev", "br0")
        for i in range(1, self.n + 1):
            holder = subprocess.Popen(["unshare", "-n", "sleep", "infinity"])
            self.children.append(holder)
            own = os.stat("/proc/self/ns/net").st_ino
            while os.stat(f"/proc/{holder.pid}/ns/net").st_ino == own:
                time.sleep(0.01)
            self.nodes[i] = holder.pid
            self.ip("link", "add", f"v{i}", "type", "veth", "peer", "name", "eth0",
                    "netns", holder.pid)
            self.ip("link", "set", f"v{i}", "master", "br0", "up")
            self.ip("link", "set", "lo", "up", ns=holder.pid)
            self.ip("addr", "add", f"{self.addr(i)}/24", "dev", "eth0", ns=holder.pid)
            self.ip("link", "set", "eth0", "up", ns=holder.pid)

    def addr(self, i):
        return f"10.77.0.{i}"

    def cut(self, away):
        """Validators in `away` keep talking to each other and to this host, not to the others."""
        for i in away:
            self.ip("link", "set", f"v{i}", "master", "br1")
            self.ip("route", "replace", f"{self.addr(i)}/32", "dev", "br1", "src", HOST)

    def join(self, away):
        for i in away:
            self.ip("link", "set", f"v{i}", "master", "br0")
            self.ip("route", "del", f"{self.addr(i)}/32", "dev", "br1")

    def disturb(self, *netem):
        """Queueing discipline on what each validator sends."""
        for pid in self.nodes.values():
            tc = ["nsenter", "-t", str(pid), "-n", "tc", "qdisc"]
            if netem:
                subprocess.run([*tc, "replace", "dev", "eth0", "root", "netem", *netem], check=True)
            else:
                subprocess.run([*tc, "del", "dev", "eth0", "root"], check=True)

    # ---- Solana

    def key(self, name):
        path = self.w / f"{name}.json"
        self.run("solana-keygen", "new", "--no-bip39-passphrase", "--silent", "--force", "-o", path)
        return self.run("solana-keygen", "pubkey", path)

    def genesis(self):
        ledger = self.w / "genesis"
        args = ["--ledger", ledger, "--cluster-type", "development", "--hashes-per-tick", "sleep",
                "--faucet-pubkey", self.keys["deployer"], "--faucet-lamports", 10**15,
                "--bootstrap-validator-stake-lamports", 10**12,
                "--max-genesis-archive-unpacked-size", 2**30]
        for i in range(1, self.n + 1):
            ids = [self.key(f"{kind}{i}") for kind in ("identity", "vote", "stake")]
            args += ["--bootstrap-validator", *ids, "--bootstrap-validator-bls-pubkey",
                     self.run("solana-keygen", "bls-pubkey", self.w / f"identity{i}.json")]
        for address, loader, name in PROGRAMS:
            [so] = self.programs.glob(f"{name}-*.so")
            args += (["--upgradeable-program", address, loader, so, "none"]
                     if loader == UPGRADEABLE else ["--bpf-program", address, loader, so])
        for line in self.inactive.read_text().splitlines():
            if line and not line.startswith("#"):
                args += ["--deactivate-feature", line.strip()]
        self.run("solana-genesis", *args)
        for i in range(1, self.n + 1):
            self.run("cp", "-r", ledger, self.w / f"ledger{i}")

    def start_validator(self, i):
        at = self.addr(i)
        cmd = ["nsenter", "-t", self.nodes[i], "-n", "setpriv", "--reuid", self.uid, "--regid",
               self.gid, "--clear-groups", self.agave / "agave-validator",
               "--identity", self.w / f"identity{i}.json", "--vote-account",
               self.w / f"vote{i}.json", "--ledger", self.w / f"ledger{i}", "--log", "-",
               "--bind-address", at, "--rpc-bind-address", at, "--rpc-port", RPC,
               "--gossip-port", 8001, "--dynamic-port-range", "8002-8040", "--allow-private-addr",
               "--full-rpc-api", "--enable-rpc-transaction-history", "--no-genesis-fetch",
               "--no-snapshot-fetch", "--no-poh-speed-test", "--no-os-network-limits-test",
               "--no-port-check", "--no-xdp", "--no-wait-for-vote-to-start-leader",
               "--full-snapshot-interval-slots", 1000, "--no-incremental-snapshots",
               # All validators share this machine's cores.
               "--rayon-global-threads", 2, "--rpc-threads", 2, "--rpc-blocking-threads", 2,
               "--replay-transactions-threads", 1, "--replay-forks-threads", 1]
        for j in self.nodes:
            if j != i:
                cmd += ["--entrypoint", f"{self.addr(j)}:8001"]
        opts = self.user()
        for k in ("user", "group", "extra_groups"):  # nsenter needs root; setpriv drops it
            del opts[k]
        with open(self.w / f"validator{i}.log", "ab") as log:
            self.validators[i] = subprocess.Popen([str(c) for c in cmd], stdout=log,
                                                  stderr=subprocess.STDOUT, **opts)

    def forward_rpc(self):
        """Wallets and edges refuse plain HTTP except on loopback, so put the RPC ports there."""
        async def copy(reader, writer):
            try:
                while data := await reader.read(65536):
                    writer.write(data)
                    await writer.drain()
            except OSError:
                pass
            writer.close()

        async def serve():
            for i in self.nodes:
                async def accept(reader, writer, at=self.addr(i)):
                    try:
                        up = await asyncio.wait_for(asyncio.open_connection(at, RPC), 5)
                    except OSError:  # includes the timeout
                        return writer.close()
                    await asyncio.gather(copy(reader, up[1]), copy(up[0], writer))

                await asyncio.start_server(accept, "127.0.0.1", RPC + i)
            await asyncio.Event().wait()

        pid = os.fork()
        if pid == 0:
            signal.signal(signal.SIGTERM, signal.SIG_DFL)
            try:
                os.setgroups([])
                os.setgid(self.gid)
                os.setuid(self.uid)
                asyncio.run(serve())
            finally:
                os._exit(1)
        self.forwarder = pid

    def rpc_url(self, i):
        return f"http://127.0.0.1:{RPC + i}"

    def rpc(self, i, method, params=(), timeout=5):
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": list(params)})
        req = urllib.request.Request(self.rpc_url(i), body.encode(),
                                     {"content-type": "application/json"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            answer = json.load(r)
        if "error" in answer:
            raise Failure(f"{method}: {answer['error']}")
        return answer["result"]

    def finalized(self, i):
        try:
            return self.rpc(i, "getSlot", [{"commitment": "finalized"}], timeout=2)
        except (OSError, ValueError, Failure):
            return -1

    def sol(self, *args):
        return self.run("solana", "--url", self.rpc_url(1), "--keypair",
                        self.w / "deployer.json", *args)

    def spl(self, *args):
        return self.run("spl-token", "--url", self.rpc_url(1), "--fee-payer",
                        self.w / "deployer.json", *args)

    def tokens(self, owner):
        found = self.rpc(1, "getTokenAccountsByOwner", [
            owner, {"mint": self.mint}, {"encoding": "jsonParsed", "commitment": "finalized"}])
        return sum(int(a["account"]["data"]["parsed"]["info"]["tokenAmount"]["amount"])
                   for a in found["value"])

    # ---- Pipe

    def pipe(self, wallet, *args, rpc=1, timeout=300):
        env = {"PIPE_DISABLE_KEYRING": "1", "PIPE_PRIVACY_PASSPHRASE": "cluster",
               "PIPE_PRIVACY_DATA_DIR": str(self.w / wallet),
               "PIPE_PRIVACY_PROGRAM_ID": self.keys["program"],
               "PIPE_PRIVACY_L1_RPC_URL": self.rpc_url(rpc),
               "PIPE_CLI_CONFIG": str(self.w / "none.json")}
        # Consensus comes first when the machine is busy.
        out = self.run("nice", "-n", 10, self.pipe_bin, "--output", "json", "privacy", *args, env=env,
                       timeout=timeout)
        return json.loads(out)["result"]

    def edge_url(self, i):
        return f"http://127.0.0.1:{9000 + i}"

    def start_edge(self, i):
        opts = self.user()
        opts["env"] |= {"PIPE_PRIVACY_SOLANA_RPC_URL": self.rpc_url(i),
                        "PIPE_PRIVACY_PROGRAM_ID": b58decode(self.keys["program"]).hex(),
                        "PIPE_PRIVACY_NETWORK": "devnet",
                        "PIPE_PRIVACY_OPERATOR_ID": f"operator-{i}",
                        "PIPE_PRIVACY_RELAYER_KEYPAIR": str(self.w / f"relayer{i}.json"),
                        "PIPE_PRIVACY_MIN_RELAYER_FEE": f"{self.mint}:{FEE}", "RUST_LOG": "info"}
        with open(self.w / f"edge{i}.log", "ab") as log:
            self.edges[i] = subprocess.Popen([self.edge_bin, str(9000 + i),
                                              str(self.w / f"edge{i}")],
                                             stdout=log, stderr=subprocess.STDOUT, **opts)

    def edge_lag(self):
        """Slots that the edges are behind the validators, for each edge that answers."""
        newest, lag = max(self.finalized(i) for i in self.nodes), []
        for i, p in self.edges.items():
            if p.poll() is None:
                try:
                    url = f"{self.edge_url(i)}/_pipe/privacy/v1/roots"
                    with urllib.request.urlopen(url, timeout=2) as r:
                        lag.append(max(0, newest - json.load(r)["head_slot"]))
                except (OSError, ValueError):
                    pass
        return lag

    def audit(self, *extra, rpc=1):
        return self.pipe("admin", "admin", "audit", "--mint", self.mint, "--expect-authority",
                         self.keys["multisig"], "--expect-upgrade-authority",
                         self.keys["multisig"], *extra, rpc=rpc)["ok"]

    def eventually(self, what, seconds, attempt):
        """Wait until `attempt` returns something true."""
        end, last = time.monotonic() + seconds, None
        while time.monotonic() < end:
            try:
                if result := attempt():
                    say(f"ok: {what}")
                    return result
            except (Failure, OSError, ValueError, subprocess.TimeoutExpired) as e:
                last = e
            time.sleep(1)
        raise Failure(f"{what}: not within {seconds} s. Last problem: {last}")

    def stop(self):
        if self.forwarder:
            os.kill(self.forwarder, signal.SIGKILL)
        procs = [*self.edges.values(), *self.validators.values(), *self.children]
        for p in procs:
            if p.poll() is None:
                p.kill()
        for p in procs:
            p.wait()


class BooksWrong(Exception):
    """A wallet contradicts itself. Waiting does not help."""


class Wallet(threading.Thread):
    """Pays random other wallets, one payment at a time, and keeps the books."""

    def __init__(self, cluster, number, seed):
        super().__init__(daemon=True)
        self.c, self.name_, self.rng = cluster, f"wallet{number}", random.Random(seed)
        self.seed_hex = self.rng.randbytes(32).hex()
        self.address, self.others, self.quit = None, [], threading.Event()
        # payment id -> [recipient or None for a withdrawal, amount, landed (None: open)]
        self.payments, self.unknown = {}, {}
        self.made_at = {}  # payment id -> when the wallet started to make the payment
        self.landed, self.errors, self.crash = [], [], None

    def pipe(self, *args, **kw):
        return self.c.pipe(self.name_, *args, **kw)

    def sync(self, **kw):
        """Read the chain through any edge that answers. Returns how many spends are open."""
        edge = self.c.edge_url(self.rng.randrange(3) + 1)
        report = self.pipe("sync", "--edge-url", edge, **kw)
        self.book(report)
        return report["pending_spends"]

    def book(self, report):
        for s in report["settled_spends"]:
            key, landed = s["payment_id"], s["landed"]
            if key not in self.payments:
                # The command failed before it named the payment, but had sent it.
                if s["amount"] not in self.unknown:
                    raise BooksWrong(f"{self.name_}: settled a payment it never made: {s}")
                self.payments[key] = [*self.unknown.pop(s["amount"]), None]
            if self.payments[key][2] is not None:
                raise BooksWrong(f"{self.name_}: payment {key} settled twice")
            self.payments[key][2] = landed
            if landed:
                # Unknown for payments whose command failed.
                self.landed.append((self.made_at.get(key, 0), time.monotonic()))

    def balance(self):
        return self.pipe("balance")["total_atoms"]

    def pay(self):
        # Amounts are unique per wallet for a while, so that a payment can be told by its amount.
        # Two of three edges, so that some routes avoid one that is down.
        order = self.rng.sample([1, 2, 3], 2)
        route = ["--mint", self.c.mint, "--edge-url", self.c.edge_url(order[0]), "--hops", 2,
                 "--relayer-fee", FEE, "--allow-local-mix", "--force-immediate-spend", "--submit"]
        for hop in order:
            route += ["--hop-url", self.c.edge_url(hop)]
        if self.rng.random() < 0.15:
            to, amount = None, self.rng.choice([1, 2, 4])
            args = ["unshield", "--to", self.c.keys["recipient"], "--amount", amount, *route]
        else:
            to, amount = self.rng.choice(self.others), self.rng.randint(5, 40)
            args = ["send", "--to", to.address, "--amount", amount, *route]
        start = time.monotonic()
        try:
            sent = self.pipe(*args)
            key = sent["payment_id"]
            if key in self.payments:
                raise BooksWrong(f"{self.name_}: two payments are called {key}")
            self.made_at[key], self.payments[key] = start, [to, amount, None]
        except (Failure, subprocess.TimeoutExpired) as e:
            # Expected while an edge or its validator is down. It may have been delivered or not.
            self.unknown[amount] = (to, amount)
            self.errors.append(str(e)[-300:])

    def run(self):
        try:
            while not self.quit.is_set():
                self.settle(self.quit)
                self.unknown.clear()
                if not self.quit.is_set():
                    self.pay()
        except Exception as e:  # reported by the main thread
            self.crash = e

    def settle(self, quit):
        """Sync until no spend is open."""
        while True:
            try:
                if self.sync() == 0:
                    return
            except (Failure, subprocess.TimeoutExpired) as e:
                self.errors.append(str(e)[-300:])
            if quit.wait(1):
                return


def scenario(c):
    say(f"seed {c.seed}, {c.n} validators, {c.wallet_count} wallets, working in {c.w}")
    c.run("mkdir", "-p", c.w / "home")
    c.build_network()
    c.keys = {k: c.key(k) for k in ("deployer", "program", "multisig", "guardian", "relayer1",
                                    "relayer2", "relayer3", "recipient")}
    c.genesis()
    c.forward_rpc()
    for i in c.nodes:
        c.start_validator(i)

    def progress(among, slots):
        base = {i: c.finalized(i) for i in among}
        return lambda: all(c.finalized(i) >= max(base.values()) + slots for i in among)

    c.eventually("all validators answer", 180, lambda: all(c.finalized(i) >= 0 for i in c.nodes))
    c.eventually("the cluster finalizes slots", 120, progress(c.nodes, 20))
    leaders = set(c.rpc(1, "getSlotLeaders", [1, 400]))
    check("validators that lead slots", len(leaders), c.n)
    a, b = c.finalized(1), time.monotonic()
    time.sleep(5)
    say(f"about {(time.monotonic() - b) / max(1, c.finalized(1) - a):.2f} s per slot")

    say("deploy the program and set up the ring")
    c.sol("program", "deploy", "--program-id", c.w / "program.json", c.program_so)
    for k in ("multisig", "guardian", "relayer1", "relayer2", "relayer3"):
        c.sol("transfer", "--allow-unfunded-recipient", c.keys[k], 10)
    made = c.spl("create-token", "--decimals", 0, "--mint-authority", c.w / "deployer.json",
                 "--output", "json")
    c.mint = json.loads(made)["commandOutput"]["address"]
    limits = ["--max-deposit", 1024, "--max-total", 100_000, "--guardian", c.keys["guardian"]]
    deployer = ["--payer-keypair", c.w / "deployer.json"]
    multisig = ["--payer-keypair", c.w / "multisig.json"]
    vault = c.pipe("admin", "admin", "init-vault", "--mint", c.mint, *limits,
                   "--dry-run")["vault_pda"]
    owners = [c.keys["deployer"], vault, c.keys["recipient"]]
    owners += [c.keys[f"relayer{i}"] for i in (1, 2, 3)]
    for owner in owners:
        c.spl("create-account", c.mint, "--owner", owner)
    c.spl("mint", c.mint, MINT_TOTAL, "--mint-authority", c.w / "deployer.json",
          "--recipient-owner", c.keys["deployer"])
    ring = c.pipe("admin", "admin", "init-ring", *deployer)
    c.pipe("admin", "admin", "init-vault", "--mint", c.mint, *limits, *deployer)
    c.pipe("admin", "admin", "propose-authority", "--new-authority", c.keys["multisig"], *deployer)
    c.pipe("admin", "admin", "accept-authority", *multisig)
    c.sol("program", "set-upgrade-authority", c.keys["program"], "--new-upgrade-authority",
          c.w / "multisig.json")
    c.eventually("audit", 60, c.audit)
    for i in (1, 2, 3):
        c.start_edge(i)
    edges = [x for i in (1, 2, 3) for x in ("--check-edge", c.edge_url(i))]
    c.eventually("audit with three edges", 60, lambda: c.audit(*edges))

    wallets = [Wallet(c, i, c.seed + i) for i in range(c.wallet_count)]

    def report_errors():
        messages = collections.Counter((re.findall(r'"message": "(.*)"', e) or [e])[-1][:160]
                                       for w in wallets for e in list(w.errors))
        for text, count in messages.most_common(12):
            say(f"  {count} x {text}")

    c.report_errors = report_errors
    pool = concurrent.futures.ThreadPoolExecutor(4)

    def deposit(w):
        for attempt in range(3):
            try:
                return w.pipe("shield", "--mint", c.mint, *deployer, "--amount", DEPOSIT // 2)
            except Failure as e:
                # ProofExpired: the machine was too busy to prove in time. Nothing was deposited.
                if "0x1772" not in str(e) or attempt == 2:
                    raise
                say(f"{w.name_}'s proof took too long; again")

    def set_up(w):
        w.others = [o for o in wallets if o is not w]
        w.address = w.pipe("restore", "--from-l1", "--seed-hex", w.seed_hex,
                           "--wait-slots", 0)["shielded_address"]
        for _ in range(2):
            deposit(w)

    list(pool.map(set_up, wallets))
    say("deposits made")
    for w in wallets:
        c.eventually(f"{w.name_} sees its deposits", 90,
                     lambda: w.sync() == 0 and w.balance() == DEPOSIT)

    # ---- load and faults
    for w in wallets:
        w.start()

    def healthy():
        for w in wallets:
            if w.crash:
                raise w.crash

    def load(name, seconds=None, minimum=1):
        start, lag = time.monotonic(), []

        def times():
            """Of payments both made and landed in this phase: those made before prove nothing."""
            return [end - made for w in wallets for made, end in list(w.landed) if made >= start]

        def landed():
            return len(times())

        while time.monotonic() - start < (seconds or c.phase):
            healthy()
            lag += c.edge_lag()
            time.sleep(2)
        # A minimum shows that people can still pay. Give slow machines time to reach it.
        while landed() < minimum and time.monotonic() - start < 6 * c.phase:
            healthy()
            time.sleep(0.5)
        got = landed()
        say(f"{name}: {got} payments landed in {time.monotonic() - start:.0f} s"
            + (f", half of them within {statistics.median(times()):.0f} s" if got else "")
            + (f"; edges behind by {statistics.median(lag):.0f} slots, at most {max(lag)}"
               if lag else ""))
        if got < minimum:
            c.report_errors()
            raise Failure(f"{name}: payments stopped")

    load("undisturbed", minimum=5)

    c.disturb("delay", "40ms", "20ms", "loss", "5%")
    load("40±20 ms delay and 5% loss between validators")
    c.disturb()

    victim = 2
    c.validators[victim].kill()
    c.validators[victim].wait()
    c.eventually("the others go on without validator 2", 60,
                 progress([i for i in c.nodes if i != victim], 10))
    load("one validator (and with it edge 2's RPC node) dead")
    c.start_validator(victim)
    c.eventually("validator 2 is back and catches up", 240,
                 lambda: c.finalized(victim) >= c.finalized(1) - 20 > 0)
    c.eventually("audit with three edges", 120, lambda: c.audit(*edges))
    load("after the validator came back")

    c.edges[1].kill()
    c.edges[1].wait()
    load("one edge dead")
    c.start_edge(1)
    load("after the edge came back")

    away = [i for i in c.nodes if i > c.n / 2]
    c.cut(away)
    time.sleep(10)
    frozen = {i: c.finalized(i) for i in c.nodes}
    load("cluster cut in two", seconds=c.phase * 2 / 3, minimum=0)
    check("slots finalized by either half", {i: c.finalized(i) - frozen[i] for i in c.nodes},
          {i: 0 for i in c.nodes})
    c.join(away)
    c.eventually("the cluster finalizes slots again", 240, progress(c.nodes, 10))
    load("after the halves were joined")

    def spam(name, targets):
        stop, sent = threading.Event(), []

        def spammer():
            while not stop.is_set():
                try:
                    c.sol("transfer", "--no-wait", random.choice(targets), "0.001")
                    sent.append(1)
                except (Failure, subprocess.TimeoutExpired):
                    pass

        spammers = [threading.Thread(target=spammer, daemon=True) for _ in range(3)]
        for t in spammers:
            t.start()
        load(name)
        stop.set()
        for t in spammers:
            t.join()
        say(f"  {len(sent)} transactions sent")

    spam("spam that has nothing to do with the ring", [c.keys["guardian"], c.keys["multisig"]])
    spam("spam that mentions the ring", [ring["ring_state_pda"], ring["root_buffer_pda"]])

    # ---- the books
    say("stop paying and settle")
    for w in wallets:
        w.quit.set()
    for w in wallets:
        w.join()
    healthy()
    def settled(w):
        return w.sync() == 0

    for w in wallets:
        c.eventually(f"{w.name_} has no open payment", 240, lambda: settled(w))
    c.eventually("audit with three edges", 120, lambda: c.audit(*edges))

    done = [(w, *p) for w in wallets for p in w.payments.values()]
    if any(p[3] is None for p in done):
        raise Failure(f"payments without an outcome: {[p[2:] for p in done if p[3] is None]}")
    expected = {w: DEPOSIT for w in wallets}
    withdrawn = 0
    ok = [p for p in done if p[3]]
    for sender, to, amount, _ in ok:
        expected[sender] -= amount + FEE
        if to:
            expected[to] += amount
        else:
            withdrawn += amount
    say(f"{len(ok)} payments landed, {len(done) - len(ok)} expired, "
        f"{sum(len(w.errors) for w in wallets)} commands failed while something was broken")
    c.report_errors()
    leaves = wallets[0].pipe("sync", "--edge-url", c.edge_url(1))["local_merkle_leaves"]
    check("deposits and payments on chain", leaves // 4, 2 * len(wallets) + len(ok))
    for w in wallets:
        def right():
            w.sync()
            return w.balance() == expected[w]
        try:
            c.eventually(f"{w.name_} owns {expected[w]}", 60, right)
        except Failure:
            check(f"{w.name_}'s balance", w.balance(), expected[w])
    total = sum(expected.values())
    check("vault", c.tokens(vault), total)
    check("withdrawn", c.tokens(c.keys["recipient"]), withdrawn)
    check("relayers earned", sum(c.tokens(c.keys[f"relayer{i}"]) for i in (1, 2, 3)),
          FEE * len(ok))
    check("tokens in all accounts", sum(c.tokens(o) for o in owners), MINT_TOTAL)

    for i in c.nodes:
        check(f"audit through validator {i}", c.audit(*edges, rpc=i), True)
    slot = min(c.finalized(i) for i in c.nodes) - 5
    # Every block names its parent's hash, so equal last blocks mean equal histories.
    last = c.rpc(1, "getBlocks", [slot - 50, slot])[-1]
    block = [last, {"transactionDetails": "none", "rewards": False,
                    "maxSupportedTransactionVersion": 0}]
    hashes = {c.rpc(i, "getBlock", block)["blockhash"] for i in c.nodes}
    check("different histories among the validators", len(hashes), 1)

    for p in c.edges.values():
        p.kill()
    restore = {w: pool.submit(c.pipe, f"{w.name_}-restored", "restore", "--from-l1", "--seed-hex",
                              w.seed_hex, rpc=1 + k % c.n)
               for k, w in enumerate(wallets)}
    for w, r in restore.items():
        check(f"{w.name_} restored from its seed without any edge",
              r.result()["recovered_atoms"], expected[w])


def main():
    if os.geteuid() != 0 or "RING_UID" not in os.environ:
        keep = [f"{k}={os.environ[k]}" for k in ENV if k in os.environ]
        os.execvp("sudo", ["sudo", "-n", "env", *keep, f"RING_UID={os.getuid()}",
                           f"RING_GID={os.getgid()}", sys.executable, "-I", __file__])
    c = Cluster()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(1))
    status = 1
    try:
        scenario(c)
        say("PASSED")
        status = 0
    except (Failure, BooksWrong) as e:
        say(f"FAILED: {e}")
    except Exception:
        traceback.print_exc()
    finally:
        c.stop()
        if os.environ.get("KEEP") or status:
            print(f"logs: {c.w}")
        else:
            shutil.rmtree(c.w)
    sys.exit(status)


if __name__ == "__main__":
    main()
