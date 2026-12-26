//! A wallet must survive without any Edge PoP: everything it needs has to be on Solana, and nothing
//! an RPC node leaves out may go unnoticed.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::{Signer, SigningKey};
use pipe_pq::mldsa::sign_mldsa65_hex;
use pipe_privacy_ring::{
    encryption::{
        compute_note_bucket_digest, compute_nullifier_bucket_digest, note_bucket_sign_message,
        nullifier_bucket_sign_message, NoteBucketDigestEntry,
    },
    field::Fr,
    solana_l1::{
        build_publish_notes_solana_txs, decode_legacy_solana_tx, decode_transact_effects,
        note_board_address, ring_state_pda, NoteBundle, IX_TAG_PUBLISH_NOTES,
    },
    state::{MerkleRootRingBuffer, RingState},
    store::{PendingSpend, ShieldedWalletState},
    utxo::MerkleTree,
    NOTE_SYNC_BUCKET_SIZE,
};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};
use wiremock::{matchers::method, Mock, MockServer, Request, ResponseTemplate};

const PROGRAM: [u8; 32] = [0x50; 32];
const PASSPHRASE: &str = "chain-test-passphrase-7";
const MINT: &str = "So11111111111111111111111111111111111111112";

fn b58(b: &[u8]) -> String {
    bs58::encode(b).into_string()
}

/// Solana as the wallet sees it: whatever is sent lands, unless told otherwise.
struct Chain {
    slot: u64,
    /// `(signature, slot, transaction)`, for transfers and for published notes.
    ring: Vec<(String, u64, Value)>,
    board: Vec<(String, u64, Value)>,
    tree: MerkleTree,
    commitments: Vec<[u8; 32]>,
    nullifiers: Vec<[u8; 32]>,
    /// Everything sent, to tell another node.
    sent: Vec<Vec<u8>>,
    roots: MerkleRootRingBuffer,
    /// Accept transactions but never include them.
    drop_all: bool,
    /// Include transfers but no published notes.
    drop_notes: bool,
    hide_first_transfer: bool,
}

impl Chain {
    fn new() -> Self {
        let tree = MerkleTree::new();
        let mut roots = MerkleRootRingBuffer::default();
        roots.initialize(tree.root().to_be_bytes());
        Self {
            slot: 1_000,
            ring: Vec::new(),
            board: Vec::new(),
            tree,
            commitments: Vec::new(),
            nullifiers: Vec::new(),
            sent: Vec::new(),
            roots,
            drop_all: false,
            drop_notes: false,
            hide_first_transfer: false,
        }
    }

    fn send(&mut self, wire: &[u8]) -> String {
        let tx = decode_legacy_solana_tx(wire).unwrap();
        self.sent.push(wire.to_vec());
        let signature = b58(&wire[1..65]);
        let known = |t: &(String, u64, Value)| t.0 == signature;
        if self.drop_all || self.ring.iter().chain(&self.board).any(known) {
            return signature;
        }
        self.slot += 1;
        let mut on_board = false;
        for ix in &tx.instructions {
            if tx.account_keys[ix.program_id_index as usize] != PROGRAM {
                continue;
            }
            on_board = ix.data[0] == IX_TAG_PUBLISH_NOTES;
            if let Some(fx) = decode_transact_effects(&ix.data) {
                self.nullifiers.extend(fx.nullifiers);
                for cm in fx.out_commitments {
                    self.commitments.push(cm);
                    let cm = Fr::from_be_bytes_canonical(&cm).unwrap();
                    self.tree.insert(cm).unwrap();
                }
                self.roots.push_root(self.tree.root().to_be_bytes());
            }
        }
        if on_board && self.drop_notes {
            return signature;
        }
        let json = json!({
            "meta": { "err": null, "innerInstructions": [] },
            "transaction": { "message": {
                "accountKeys": tx.account_keys.iter().map(|k| b58(k)).collect::<Vec<_>>(),
                "instructions": tx.instructions.iter().map(|ix| json!({
                    "programIdIndex": ix.program_id_index,
                    "accounts": ix.accounts,
                    "data": b58(&ix.data),
                })).collect::<Vec<_>>(),
            } }
        });
        let list = if on_board {
            &mut self.board
        } else {
            &mut self.ring
        };
        list.push((signature.clone(), self.slot, json));
        signature
    }

    fn answer(&mut self, v: &Value) -> Value {
        let params = &v["params"];
        match v["method"].as_str().unwrap() {
            "getSlot" => json!(self.slot),
            "getLatestBlockhash" => json!({"value": {"blockhash": b58(&[self.slot as u8; 32])}}),
            "sendTransaction" => {
                let wire = B64.decode(params[0].as_str().unwrap()).unwrap();
                json!(self.send(&wire))
            }
            // Dropped transactions stay unknown; report notes as an on-chain failure so the
            // command does not wait for them.
            "getSignatureStatuses" => {
                let sig = params[0][0].as_str().unwrap();
                let landed = self.ring.iter().chain(&self.board).any(|t| t.0 == sig);
                let err = if landed {
                    Value::Null
                } else {
                    json!("Dropped")
                };
                json!({"value": [{"slot": 1, "confirmationStatus": "confirmed", "err": err}]})
            }
            "getSignaturesForAddress" => {
                let board = b58(&note_board_address(&PROGRAM).unwrap());
                let is_board = params[0].as_str() == Some(&board);
                let list = if is_board { &self.board } else { &self.ring };
                let hidden = usize::from(self.hide_first_transfer && !is_board);
                let until = params[1]["until"].as_str();
                let page = list.iter().skip(hidden).rev();
                json!(page
                    .take_while(|t| Some(t.0.as_str()) != until)
                    .map(|t| json!({"signature": t.0, "slot": t.1, "err": null}))
                    .collect::<Vec<_>>())
            }
            "getTransaction" => {
                let sig = params[0].as_str().unwrap();
                let mut all = self.ring.iter().chain(&self.board);
                all.find(|t| t.0 == sig).unwrap().2.clone()
            }
            "getAccountInfo" => {
                let data = if params[0] == json!(b58(&ring_state_pda(&PROGRAM).unwrap().0)) {
                    let mut state = RingState::default();
                    state.initialized = 1;
                    state.discriminator = pipe_privacy_ring::state::DISCRIMINATOR_RING_STATE;
                    state.next_leaf_index = self.tree.next_index();
                    state.current_root = self.tree.root().to_be_bytes();
                    let mut out = vec![0u8; RingState::SERIALIZED_LEN];
                    state.write_to_slice(&mut out).unwrap();
                    out
                } else {
                    let mut out = vec![0u8; MerkleRootRingBuffer::SERIALIZED_LEN];
                    let mut roots = self.roots.recent_roots();
                    roots.reverse();
                    MerkleRootRingBuffer::init_in_slice(&mut out, roots[0]).unwrap();
                    for r in &roots[1..] {
                        MerkleRootRingBuffer::push_root_in_slice(&mut out, *r).unwrap();
                    }
                    out
                };
                json!({
                    "context": {"slot": self.slot},
                    "value": {"data": [B64.encode(data), "base64"]},
                })
            }
            m => panic!("unexpected {m}"),
        }
    }
}

struct Cli<'a> {
    rpc: String,
    payer: &'a Path,
}

impl Cli<'_> {
    fn run(&self, wallet: &Path, args: &[&str]) -> Result<Value, String> {
        self.run_with(wallet, args, Some(&self.rpc))
    }

    fn run_without_solana(&self, wallet: &Path, args: &[&str]) -> Result<Value, String> {
        self.run_with(wallet, args, None)
    }

    fn run_with(&self, wallet: &Path, args: &[&str], rpc: Option<&str>) -> Result<Value, String> {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_pipe"));
        cmd.env_remove("PIPE_PRIVACY_L1_RPC_URL");
        if let Some(rpc) = rpc {
            cmd.env("PIPE_PRIVACY_L1_RPC_URL", rpc);
        }
        let out = cmd
            .env("PIPE_DISABLE_KEYRING", "1")
            .env("PIPE_PRIVACY_DATA_DIR", wallet)
            .env("PIPE_PRIVACY_PASSPHRASE", PASSPHRASE)
            .env("PIPE_CLI_CONFIG", wallet.join("nonexistent-config.json"))
            .args(["--output", "json", "privacy"])
            .args(args)
            .output()
            .unwrap();
        if !out.status.success() {
            return Err(String::from_utf8_lossy(&out.stdout).into_owned());
        }
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        Ok(v["result"].clone())
    }

    fn restore(&self, wallet: &Path, seed: &str) -> Result<Value, String> {
        self.run(wallet, &["restore", "--from-l1", "--seed-hex", seed])
    }

    fn shield(&self, wallet: &Path, amount: &str) -> Result<Value, String> {
        let payer = self.payer.to_str().unwrap();
        self.run(
            wallet,
            &[
                "shield",
                "--amount",
                amount,
                "--mint",
                MINT,
                "--payer-keypair",
                payer,
            ],
        )
    }
}

async fn serve(chain: Arc<Mutex<Chain>>) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(move |req: &Request| {
            let v: Value = serde_json::from_slice(&req.body).unwrap();
            let result = chain.lock().unwrap().answer(&v);
            ResponseTemplate::new(200)
                .set_body_json(json!({"jsonrpc": "2.0", "id": 1, "result": result}))
        })
        .mount(&server)
        .await;
    server
}

/// A Solana node over `chain`, and the depositor's keypair file.
async fn start_chain(dir: &Path) -> (Arc<Mutex<Chain>>, MockServer, PathBuf) {
    let payer = dir.join("payer.json");
    let key = SigningKey::from_bytes(&[0x77; 32]);
    let key = serde_json::to_vec(&key.to_bytes().to_vec()).unwrap();
    std::fs::write(&payer, key).unwrap();
    let chain = Arc::new(Mutex::new(Chain::new()));
    let server = serve(chain.clone()).await;
    (chain, server, payer)
}

/// Byte of the nullifier of a payment that never landed.
const LOST: &str = "17";

/// What an Edge PoP with valid keys of its own says that is not true.
#[derive(Clone, Copy, PartialEq)]
enum Lie {
    /// The last transfer did not happen.
    OldTree,
    /// A payment that never landed did.
    WrongSpent,
    /// There are 200 nullifiers, but it does not say which.
    BlankNullifiers,
    /// Four more notes, under a root of its own that it lists after the real one.
    ExtraNotes,
}

/// Serves the real tree, except for the lie, and signs everything properly.
async fn start_lying_edge(chain: Arc<Mutex<Chain>>, lie: Arc<Mutex<Lie>>) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .respond_with(move |req: &Request| {
            let (c, lie) = (chain.lock().unwrap(), *lie.lock().unwrap());
            let bucket = req.url.query_pairs().find(|(k, _)| k == "bucket");
            let bucket: u64 = bucket.map_or(0, |(_, v)| v.parse().unwrap());
            let mut leaves = c.commitments.clone();
            if lie == Lie::OldTree {
                leaves.truncate(leaves.len() - 4);
            }
            let mut tree = MerkleTree::new();
            for cm in &leaves {
                tree.insert(Fr::from_be_bytes_canonical(cm).unwrap())
                    .unwrap();
            }
            let mut roots = vec![tree.root().to_be_bytes()];
            if lie == Lie::ExtraNotes {
                for i in 1..=4 {
                    tree.insert(Fr::from_u64(i)).unwrap();
                    leaves.push(Fr::from_u64(i).to_be_bytes());
                }
                roots.push(tree.root().to_be_bytes());
            }
            let root = *roots.last().unwrap();
            let slice = bucket as usize * NOTE_SYNC_BUCKET_SIZE;
            let slice = slice..slice + NOTE_SYNC_BUCKET_SIZE;
            let (mut body, message) = match req.url.path().rsplit('/').next().unwrap() {
                "roots" => {
                    let head_slot = 1_000_000u64;
                    let mut m = b"pipe-privacy-roots-v1\n".to_vec();
                    m.extend(PROGRAM);
                    m.extend(head_slot.to_be_bytes());
                    m.extend((leaves.len() as u64).to_be_bytes());
                    m.extend(roots.concat());
                    let body = json!({
                        "ring_program_id": hex::encode(PROGRAM),
                        "head_slot": head_slot,
                        "next_leaf_index": leaves.len(),
                        "root_history": roots.iter().map(hex::encode).collect::<Vec<_>>(),
                    });
                    (body, m)
                }
                "nullifiers" => {
                    let total = match lie {
                        Lie::OldTree => 0,
                        Lie::WrongSpent => 1,
                        Lie::BlankNullifiers => 200,
                        Lie::ExtraNotes => c.nullifiers.len() as u64,
                    };
                    let all: Vec<String> = slice
                        .map(|i| match c.nullifiers.get(i) {
                            Some(nf) if lie == Lie::ExtraNotes => hex::encode(nf),
                            _ if lie == Lie::WrongSpent && i == 0 => LOST.repeat(32),
                            _ => String::new(),
                        })
                        .collect();
                    let refs: Vec<&str> = all.iter().map(String::as_str).collect();
                    let d = compute_nullifier_bucket_digest(&PROGRAM, bucket, total, &root, &refs);
                    let m = nullifier_bucket_sign_message(&PROGRAM, bucket, total, &root, &d);
                    let body = json!({
                        "total_nullifiers": total,
                        "nullifiers": all,
                        "head_root_hex": hex::encode(root),
                        "bucket_digest_hex": hex::encode(d),
                    });
                    (body, m)
                }
                _ => {
                    let total = leaves.len() as u64;
                    let cms: Vec<String> = slice
                        .clone()
                        .map(|i| leaves.get(i).map(hex::encode).unwrap_or_default())
                        .collect();
                    let entries: Vec<_> = slice
                        .clone()
                        .zip(&cms)
                        .map(|(leaf, cm)| NoteBucketDigestEntry {
                            leaf_index: leaf as u64,
                            note_version: 2,
                            commitment_hex: cm,
                            epk_hex: "",
                            mlkem_ct_hex: "",
                            nonce_hex: "",
                            ciphertext_hex: "",
                        })
                        .collect();
                    let d = compute_note_bucket_digest(&PROGRAM, bucket, total, &root, &entries);
                    let m = note_bucket_sign_message(&PROGRAM, bucket, total, &root, &d);
                    let notes = slice.zip(&cms).map(|(leaf, cm)| {
                        json!({"leaf_index": leaf, "note_version": 2, "commitment_hex": cm})
                    });
                    let body = json!({
                        "total_leaves": total,
                        "notes": notes.collect::<Vec<_>>(),
                        "head_root_hex": hex::encode(root),
                        "bucket_digest_hex": hex::encode(d),
                    });
                    (body, m)
                }
            };
            let key = SigningKey::from_bytes(&[0x66; 32]);
            let (pq_key, pq_sig) = sign_mldsa65_hex(&[0x66; 32], &message).unwrap();
            body["witness_ed25519_pubkey"] = json!(hex::encode(key.verifying_key().to_bytes()));
            body["witness_ed25519_sig"] = json!(hex::encode(key.sign(&message).to_bytes()));
            body["witness_mldsa65_pubkey"] = json!(pq_key);
            body["witness_mldsa65_sig"] = json!(pq_sig);
            ResponseTemplate::new(200).set_body_json(body)
        })
        .mount(&server)
        .await;
    server
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lying_edge_cannot_make_anybody_pay_twice() {
    let dir = tempfile::tempdir().unwrap();
    let (chain, solana, payer) = start_chain(dir.path()).await;
    let lie = Arc::new(Mutex::new(Lie::OldTree));
    let edge = start_lying_edge(chain.clone(), lie.clone()).await;
    let cli = Cli {
        rpc: solana.uri(),
        payer: &payer,
    };
    // Port 9 refuses connections.
    let alone = Cli {
        rpc: "http://127.0.0.1:9".into(),
        payer: &payer,
    };
    let wallet = dir.path().join("wallet");
    cli.restore(&wallet, &"a7".repeat(32)).unwrap();
    cli.shield(&wallet, "64").unwrap();
    cli.run(&wallet, &["sync", "--from-l1"]).unwrap();
    let reload = || ShieldedWalletState::load_encrypted(&wallet, PASSPHRASE).unwrap();
    let before = reload();
    assert_eq!(before.synced_commitments_hex.len(), 4);
    let landed = cli.shield(&wallet, "32").unwrap();
    let landed = landed["first_nullifier_hex"].as_str().unwrap().to_owned();
    let on_chain = {
        let mut c = chain.lock().unwrap();
        c.slot = 5_000;
        c.commitments[4..].iter().map(hex::encode).collect()
    };

    // Two payments through some edge, long overdue. Only one of them is on chain.
    let lost = (LOST.repeat(32), vec![LOST.repeat(32)]);
    let payments = [("landed", (landed.clone(), on_chain)), ("lost", lost)];
    let pay = || {
        let mut w = before.clone();
        w.edges = reload().edges.clone();
        for (name, (nullifier, outputs)) in payments.clone() {
            w.record_pending_spend(PendingSpend {
                tx_binding_hash_hex: name.into(),
                nullifiers_hex: vec![nullifier],
                out_commitments_hex: outputs,
                expiry_slot: 4_000,
                submitted_at_unix: 0,
                amount: 30,
                asset_hex: String::new(),
            });
        }
        w.save_encrypted(&wallet, PASSPHRASE).unwrap();
    };
    let ended = |report: &Value| -> Vec<(String, bool)> {
        let settled = report["settled_spends"].as_array().unwrap();
        let each = settled.iter().map(|s| {
            let name = s["tx_binding_hash_hex"].as_str().unwrap();
            (name.to_owned(), s["landed"].as_bool().unwrap())
        });
        each.collect()
    };
    let (did, did_not) = (("landed".to_owned(), true), ("lost".to_owned(), false));
    pay();
    let url = edge.uri();
    let sync = ["sync", "--edge-url", &url];

    // The edge hides the last transfer, under a root that is genuine but old. The wallet notices
    // that leaves are missing, and calls no payment failed.
    let report = cli.run(&wallet, &sync).unwrap();
    assert_eq!(ended(&report), []);
    assert_eq!(report["overdue_spends"], 2);
    assert!(reload().is_nullifier_pending(&landed));
    assert_eq!(reload().checkpoint.as_ref().unwrap().leaves, 8);
    // Nor does the edge decide how late it is.
    assert_eq!(report["head_slot"], 5_000);
    assert_eq!(reload().last_synced_slot, 5_000);

    // It claims that the lost payment landed, and hides that the other one did. The tree tells.
    *lie.lock().unwrap() = Lie::WrongSpent;
    let report = cli.run(&wallet, &sync).unwrap();
    assert_eq!(ended(&report), [did.clone(), did_not]);
    assert_eq!(report["pending_spends"], 0);
    assert!(reload().spent_nullifiers_hex.contains(&landed));
    assert!(reload().checkpoint.is_none());

    // If Solana cannot be asked, nothing is said to have failed, and the notes stay reserved.
    pay();
    let err = alone.run(&wallet, &sync).unwrap_err();
    assert!(err.contains("read the ring on L1"), "{err}");
    let report = cli.run_without_solana(&wallet, &sync).unwrap();
    assert_eq!(ended(&report), [did]);
    assert_eq!(report["overdue_spends"], 1);
    assert!(reload().is_nullifier_pending(&LOST.repeat(32)));

    // Nullifiers that are counted but not shown must not make the wallet skip any.
    *lie.lock().unwrap() = Lie::BlankNullifiers;
    let err = cli.run(&wallet, &sync).unwrap_err();
    assert!(err.contains("leaves some out"), "{err}");
    assert_eq!(reload().edges[&url].nullifier_bucket_cursor, 0);

    // Notes that are not on chain are not believed, although the newest root is.
    *lie.lock().unwrap() = Lie::ExtraNotes;
    let err = cli.run(&wallet, &sync).unwrap_err();
    assert!(err.contains("not in verified root history"), "{err}");
    assert_eq!(reload().synced_commitments_hex.len(), 8);

    // A wallet restored from Solana has history, too: no edge is taken on trust.
    let restored = dir.path().join("restored");
    cli.restore(&restored, &"a7".repeat(32)).unwrap();
    let err = cli.run_without_solana(&restored, &sync).unwrap_err();
    assert!(err.contains("has never used"), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_solana_node_notices_what_the_first_one_hides() {
    let dir = tempfile::tempdir().unwrap();
    let (chain, honest, payer) = start_chain(dir.path()).await;
    let lie = Arc::new(Mutex::new(Lie::OldTree));
    let edge = start_lying_edge(chain.clone(), lie).await;
    let cli = |rpc: &MockServer| Cli {
        rpc: rpc.uri(),
        payer: &payer,
    };
    let (seed, wallet) = ("a7".repeat(32), dir.path().join("wallet"));
    cli(&honest).restore(&wallet, &seed).unwrap();
    cli(&honest).shield(&wallet, "64").unwrap();
    cli(&honest).run(&wallet, &["sync", "--from-l1"]).unwrap();
    let mut before = ShieldedWalletState::load_encrypted(&wallet, PASSPHRASE).unwrap();
    let sent_before = chain.lock().unwrap().sent.len();
    let second = cli(&honest).shield(&wallet, "32").unwrap();
    // A node that consistently pretends that the second deposit did not happen.
    let liar = Arc::new(Mutex::new(Chain::new()));
    {
        let mut c = chain.lock().unwrap();
        c.slot = 5_000;
        let mut l = liar.lock().unwrap();
        for wire in &c.sent[..sent_before] {
            l.send(wire);
        }
        l.slot = 5_000;
    }
    let liar = serve(liar).await;

    let restore = |name: &str, rpc: &MockServer, check: Option<&MockServer>| {
        let mut args = vec!["restore", "--from-l1", "--seed-hex", &seed];
        let check = check.map(MockServer::uri);
        args.extend(check.iter().flat_map(|c| ["--l1-check-rpc-url", c]));
        cli(rpc).run(&dir.path().join(name), &args)
    };
    let atoms = |r: &Value| r["recovered_atoms"].clone();
    assert_eq!(atoms(&restore("alone", &liar, None).unwrap()), 64); // nothing to notice it by
    let err = restore("checked", &liar, Some(&honest)).unwrap_err();
    assert!(err.contains("hides some"), "{err}");
    // The other way round there is nothing wrong with what the wallet reads.
    assert_eq!(atoms(&restore("ok", &honest, Some(&liar)).unwrap()), 96);
    assert_eq!(atoms(&restore("both", &honest, Some(&honest)).unwrap()), 96);

    // A node that claims it is much later than it is makes no payment look expired.
    before.record_pending_spend(PendingSpend {
        tx_binding_hash_hex: "still possible".into(),
        nullifiers_hex: vec!["19".repeat(32)],
        out_commitments_hex: vec!["1a".repeat(32)],
        expiry_slot: 9_000,
        submitted_at_unix: 0,
        amount: 1,
        asset_hex: String::new(),
    });
    before.save_encrypted(&wallet, PASSPHRASE).unwrap();
    let early = Arc::new(Mutex::new(Chain::new()));
    {
        let mut e = early.lock().unwrap();
        for wire in &chain.lock().unwrap().sent {
            e.send(wire);
        }
        e.slot = 1_000_000;
    }
    let (early, check) = (serve(early).await, honest.uri());
    let sync = ["sync", "--from-l1", "--l1-check-rpc-url", &check];
    let report = cli(&early).run(&wallet, &sync).unwrap();
    assert_eq!(report["settled_spends"], json!([]), "{report}");
    let after = ShieldedWalletState::load_encrypted(&wallet, PASSPHRASE).unwrap();
    assert_eq!(after.pending_spends.len(), 1);
    assert_eq!(after.last_synced_slot, 5_000);
    // On its own nobody contradicts it.
    let report = cli(&early).run(&wallet, &["sync", "--from-l1"]).unwrap();
    assert_eq!(report["settled_spends"][0]["landed"], false, "{report}");
    before.pending_spends.clear();

    // An edge on another computer is not believed without a Solana node.
    let far = ["sync", "--edge-url", "http://192.0.2.1:6882"];
    let err = cli(&honest).run_without_solana(&wallet, &far).unwrap_err();
    assert!(err.contains("--l1-rpc-url"), "{err}");

    // The node and an edge together hide that a payment landed. The second node does not let the
    // wallet call it failed.
    before.record_pending_spend(PendingSpend {
        tx_binding_hash_hex: "landed".into(),
        nullifiers_hex: vec![second["first_nullifier_hex"].as_str().unwrap().into()],
        out_commitments_hex: {
            let c = chain.lock().unwrap();
            c.commitments[4..].iter().map(hex::encode).collect()
        },
        expiry_slot: 4_000,
        submitted_at_unix: 0,
        amount: 30,
        asset_hex: String::new(),
    });
    before.save_encrypted(&wallet, PASSPHRASE).unwrap();
    let (edge, honest) = (edge.uri(), honest.uri());
    let sync = ["sync", "--edge-url", &edge, "--l1-check-rpc-url", &honest];
    let report = cli(&liar).run(&wallet, &sync).unwrap();
    assert_eq!(report["settled_spends"], json!([]));
    assert_eq!(report["overdue_spends"], 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wallet_recovers_from_seed_and_chain_alone() {
    let dir = tempfile::tempdir().unwrap();
    let (chain, server, payer) = start_chain(dir.path()).await;
    let cli = Cli {
        rpc: server.uri(),
        payer: &payer,
    };
    let (seed, other_seed) = ("a7".repeat(32), "b8".repeat(32));
    let wallet = |name: &str| dir.path().join(name);

    // A wallet on an empty ring, then a deposit whose encrypted notes are published with it.
    let first = wallet("first");
    assert_eq!(cli.restore(&first, &seed).unwrap()["recovered_notes"], 0);
    let shield = cli.shield(&first, "64").unwrap();
    assert_eq!(shield["notes_published"], true);
    // Somebody else publishes garbage for the same transfer, before and after.
    {
        let mut c = chain.lock().unwrap();
        let nf = hex::decode(shield["first_nullifier_hex"].as_str().unwrap()).unwrap();
        let garbage = NoteBundle {
            first_nullifier: nf.try_into().unwrap(),
            note_version: 2,
            bytes: vec![0xEE; 4 * pipe_privacy_ring::encryption::HYBRID_NOTE_WIRE_LEN],
        };
        let stranger = SigningKey::from_bytes(&[0x78; 32]);
        for w in build_publish_notes_solana_txs(&stranger, [1; 32], PROGRAM, &garbage, 0).unwrap() {
            c.send(&w);
        }
        c.board.rotate_right(6); // garbage first
        for (i, t) in c.board.iter_mut().enumerate() {
            t.1 = 1_010 + i as u64;
        }
        c.slot = 1_100;
    }

    // Nothing but the seed and the chain: the funds are back.
    let restored = cli.restore(&wallet("second"), &seed).unwrap();
    assert_eq!(restored["recovered_atoms"], 64);
    // Somebody else's seed finds nothing.
    let other = cli.restore(&wallet("other"), &other_seed).unwrap();
    assert_eq!(other["recovered_atoms"], 0);

    // A deposit whose notes did not get published is still known to the wallet that made it...
    chain.lock().unwrap().drop_notes = true;
    let shield = cli.shield(&first, "32").unwrap();
    assert_eq!(shield["notes_published"], false);
    chain.lock().unwrap().drop_notes = false;
    let sync = cli.run(&first, &["sync", "--from-l1"]).unwrap();
    assert_eq!(sync["pool_transfers"], 2);
    assert_eq!(sync["unpublished_notes"], 1);
    assert_eq!(cli.run(&first, &["balance"]).unwrap()["total_atoms"], 96);
    // ...but not to a restored one, until its owner publishes them.
    let gap = cli.restore(&wallet("third"), &seed).unwrap();
    assert_eq!(gap["recovered_atoms"], 64);
    let payer_arg = payer.to_str().unwrap();
    let publish = ["publish-notes", "--payer-keypair", payer_arg];
    assert_eq!(cli.run(&first, &publish).unwrap()["transfers"], 1);
    assert_eq!(cli.run(&first, &publish).unwrap()["transfers"], 0);
    let third = cli.run(&wallet("third"), &["sync", "--from-l1"]).unwrap();
    assert_eq!(third["discovered_notes"], 1);
    assert_eq!(
        cli.run(&wallet("third"), &["balance"]).unwrap()["total_atoms"],
        96
    );

    // A deposit that never lands is kept until it provably cannot, then forgotten.
    chain.lock().unwrap().drop_all = true;
    assert!(cli.shield(&first, "16").is_err());
    let sync = cli.run(&first, &["sync", "--from-l1"]).unwrap();
    assert_eq!(sync["pending_outputs"], 1);
    chain.lock().unwrap().slot += 1_000;
    let sync = cli.run(&first, &["sync", "--from-l1"]).unwrap();
    assert_eq!(sync["failed_transfers_dropped"], 1);
    assert_eq!(sync["pending_outputs"], 0);
    assert_eq!(cli.run(&first, &["balance"]).unwrap()["total_atoms"], 96);

    // A node that is stuck in the past must not undo what the wallet knows, however far behind.
    chain.lock().unwrap().slot -= 1_050;
    let err = cli.run(&first, &["sync", "--from-l1"]).unwrap_err();
    assert!(err.contains("is behind"), "{err}");
    chain.lock().unwrap().slot += 1_050;

    // An RPC node that leaves out a transfer is caught, not believed.
    chain.lock().unwrap().hide_first_transfer = true;
    let err = cli.restore(&wallet("fourth"), &seed).unwrap_err();
    assert!(err.contains("incomplete history"), "{err}");
}
