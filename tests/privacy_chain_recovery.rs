//! A wallet must survive without any Edge PoP: everything it needs has to be on Solana, and nothing
//! an RPC node leaves out may go unnoticed.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use ed25519_dalek::SigningKey;
use pipe_privacy_ring::{
    field::Fr,
    solana_l1::{
        build_publish_notes_solana_txs, decode_legacy_solana_tx, decode_transact_effects,
        note_board_address, ring_state_pda, NoteBundle, IX_TAG_PUBLISH_NOTES,
    },
    state::{MerkleRootRingBuffer, RingState},
    utxo::MerkleTree,
};
use serde_json::{json, Value};
use std::path::Path;
use std::process::Command;
use std::sync::{Arc, Mutex};
use wiremock::{matchers::method, Mock, MockServer, Request, ResponseTemplate};

const PROGRAM: [u8; 32] = [0x50; 32];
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
            roots,
            drop_all: false,
            drop_notes: false,
            hide_first_transfer: false,
        }
    }

    fn send(&mut self, wire: &[u8]) -> String {
        let tx = decode_legacy_solana_tx(wire).unwrap();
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
                for cm in fx.out_commitments {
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
                json!({"value": {"data": [B64.encode(data), "base64"]}})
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
        let out = Command::new(env!("CARGO_BIN_EXE_pipe"))
            .env("PIPE_DISABLE_KEYRING", "1")
            .env("PIPE_PRIVACY_DATA_DIR", wallet)
            .env("PIPE_PRIVACY_PASSPHRASE", "chain-test-passphrase-7")
            .env("PIPE_PRIVACY_L1_RPC_URL", &self.rpc)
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wallet_recovers_from_seed_and_chain_alone() {
    let dir = tempfile::tempdir().unwrap();
    let payer = dir.path().join("payer.json");
    let key = SigningKey::from_bytes(&[0x77; 32]);
    std::fs::write(
        &payer,
        serde_json::to_vec(&key.to_bytes().to_vec()).unwrap(),
    )
    .unwrap();
    let chain = Arc::new(Mutex::new(Chain::new()));
    let state = chain.clone();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(move |req: &Request| {
            let v: Value = serde_json::from_slice(&req.body).unwrap();
            let result = state.lock().unwrap().answer(&v);
            ResponseTemplate::new(200)
                .set_body_json(json!({"jsonrpc": "2.0", "id": 1, "result": result}))
        })
        .mount(&server)
        .await;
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
