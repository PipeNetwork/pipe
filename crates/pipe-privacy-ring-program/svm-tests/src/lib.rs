//! A Privacy Ring running the deployable program binary in LiteSVM, with mainnet features, real
//! SPL Token transfers and real Groth16 proofs.
//!
//! Build the program first: `scripts/build-privacy-program.sh`.

use litesvm::LiteSVM;
use pipe_privacy_ring::{
    ceremony::devnet_ceremony_bundle,
    encryption::NOTE_MEMO_LEN,
    field::Fr,
    prover::{mint_to_asset_fr, ClientProver, OutputSpec, OwnedNote, ShieldedKeypair},
    solana_l1::*,
    state::{
        DepositLimits, ShieldedTransferInstruction, VaultAccountingState,
        BPF_LOADER_UPGRADEABLE_PROGRAM_ID, SPL_TOKEN_PROGRAM_ID,
    },
    utxo::{pubkey_to_fr, DenominationPolicy, MerkleTree, TxContext, Utxo},
};
use rand::{rngs::StdRng, SeedableRng};
use solana_account::Account;
use solana_address::Address;
use solana_transaction::versioned::VersionedTransaction;

pub const RING: [u8; 32] = [0x50; 32];
pub const MINT: [u8; 32] = [0x21; 32];
/// Receives withdrawals.
pub const USER: [u8; 32] = [0x61; 32];
pub const LIMITS: DepositLimits = DepositLimits {
    max_deposit: 64,
    max_total: 1_000,
    guardian: [0; 32],
};
/// Solana's compute limit for one transaction.
pub const NETWORK_CU_LIMIT: u32 = 1_400_000;

pub fn program_binary() -> Vec<u8> {
    let path = std::env::var("PIPE_PRIVACY_PROGRAM_SO").unwrap_or_else(|_| {
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../target/sbpfv3-solana-solana/release/pipe_privacy_ring_program.so"
        )
        .into()
    });
    std::fs::read(&path)
        .unwrap_or_else(|e| panic!("{path}: {e}\nrun scripts/build-privacy-program.sh first"))
}

/// Outcome of a transaction: compute units used, or the runtime's error.
pub type Outcome = Result<u64, String>;

#[derive(Clone)]
pub struct Note {
    pub utxo: Utxo,
    pub leaf: u64,
    pub amount: u64,
}

pub struct Ring {
    pub svm: LiteSVM,
    /// Fee payer, depositor, relayer and ring authority.
    pub payer: SigningKey,
    pub alice: ShieldedKeypair,
    pub prover: ClientProver,
    pub tree: MerkleTree,
    pub rng: StdRng,
}

pub fn token_account(owner: [u8; 32], amount: u64) -> Vec<u8> {
    let mut d = vec![0u8; 165];
    d[..32].copy_from_slice(&MINT);
    d[32..64].copy_from_slice(&owner);
    d[64..72].copy_from_slice(&amount.to_le_bytes());
    d[108] = 1;
    d
}

pub fn ata(owner: &[u8; 32]) -> [u8; 32] {
    associated_token_address(owner, &MINT).unwrap()
}

pub fn vault_address() -> [u8; 32] {
    vault_pda(&RING, &MINT).unwrap().0
}

/// The program error code inside a failed outcome.
pub fn error_code(outcome: &Outcome) -> Option<u32> {
    let e = outcome.as_ref().err()?;
    let digits = e.split("Custom(").nth(1)?.split(')').next()?;
    digits.parse().ok()
}

impl Ring {
    /// Accounts exist, nothing of the ring is set up yet.
    pub fn empty(seed: u64) -> Self {
        let mut svm = LiteSVM::new()
            .with_mainnet_features()
            // Solana itself refuses a repeated transaction. Here it must reach the program, which
            // has to refuse it on its own.
            .with_blockhash_check(false)
            .with_transaction_history(0);
        svm.add_program(Address::from(RING), &program_binary())
            .unwrap();
        svm.warp_to_slot(100);
        let payer = SigningKey::from_bytes(&[0x19; 32]);
        let mut rng = StdRng::seed_from_u64(seed);
        let alice = ShieldedKeypair::generate(&mut rng);
        let mut ring = Self {
            svm,
            payer,
            alice,
            prover: ClientProver::new_devnet(RING, DenominationPolicy::PowerOfTwo),
            tree: MerkleTree::new(),
            rng,
        };
        let pk = ring.payer_pk();
        ring.fund(pk, 100_000_000_000);
        let mut mint = vec![0u8; 82];
        mint[36..44].copy_from_slice(&1_000_000u64.to_le_bytes());
        mint[44] = 6;
        mint[45] = 1;
        ring.put(MINT, SPL_TOKEN_PROGRAM_ID, mint);
        for (owner, amount) in [(vault_address(), 0), (pk, 100_000), (USER, 0)] {
            ring.put(
                ata(&owner),
                SPL_TOKEN_PROGRAM_ID,
                token_account(owner, amount),
            );
        }
        // What the upgradeable loader records: `payer` may upgrade the program.
        let mut program_data = vec![0u8; 45 + 8];
        program_data[0] = 3;
        program_data[12] = 1;
        program_data[13..45].copy_from_slice(&pk);
        ring.put(
            program_data_address(&RING).unwrap(),
            BPF_LOADER_UPGRADEABLE_PROGRAM_ID,
            program_data,
        );
        ring
    }

    /// Ring and vault set up, ready for deposits.
    pub fn new(seed: u64) -> Self {
        let mut ring = Self::empty(seed);
        ring.initialize();
        ring
    }

    fn initialize(&mut self) {
        // Somebody sending lamports to the ring's address first must not block setup.
        self.fund(ring_state_pda(&RING).unwrap().0, 1_000_000);
        for step in 0..4 {
            let w = build_expand_root_buffer_solana_tx_step(&self.payer, self.bh(), RING, step);
            self.send(&w.unwrap()).unwrap();
        }
        let bundle = devnet_ceremony_bundle();
        let w = build_initialize_solana_tx(
            &self.payer,
            self.bh(),
            RING,
            bundle.vk.hash(),
            self.payer_pk(),
            100,
            DenominationPolicy::PowerOfTwo as u8,
        );
        self.send(&w.unwrap()).unwrap();
        for w in build_upload_vk_chunk_solana_txs(&self.payer, self.bh(), RING, &bundle.vk).unwrap()
        {
            self.send(&w).unwrap();
        }
        self.init_vault(SPL_TOKEN_PROGRAM_ID).unwrap();
    }

    pub fn init_vault(&mut self, token_program: [u8; 32]) -> Outcome {
        let w = build_initialize_vault_solana_tx(
            &self.payer,
            self.bh(),
            RING,
            MINT,
            ata(&vault_address()),
            token_program,
            false,
            &LIMITS,
        );
        self.send(&w.unwrap())
    }

    pub fn payer_pk(&self) -> [u8; 32] {
        self.payer.verifying_key().to_bytes()
    }

    pub fn bh(&self) -> [u8; 32] {
        self.svm.latest_blockhash().to_bytes()
    }

    pub fn fund(&mut self, key: [u8; 32], lamports: u64) {
        self.svm.airdrop(&Address::from(key), lamports).unwrap();
    }

    pub fn put(&mut self, key: [u8; 32], owner: [u8; 32], data: Vec<u8>) {
        let account = Account {
            lamports: 10_000_000,
            data,
            owner: Address::from(owner),
            executable: false,
            rent_epoch: 0,
        };
        self.svm.set_account(Address::from(key), account).unwrap();
    }

    pub fn data(&self, key: [u8; 32]) -> Vec<u8> {
        self.svm.get_account(&Address::from(key)).unwrap().data
    }

    pub fn tokens(&self, owner: &[u8; 32]) -> u64 {
        u64::from_le_bytes(self.data(ata(owner))[64..72].try_into().unwrap())
    }

    pub fn vault(&self) -> VaultAccountingState {
        decode_vault_account(&self.data(vault_address())).unwrap()
    }

    pub fn state(&self) -> DecodedRingStateSummary {
        decode_ring_state_account(&self.data(ring_state_pda(&RING).unwrap().0)).unwrap()
    }

    pub fn send(&mut self, wire: &[u8]) -> Outcome {
        assert!(wire.len() <= SOLANA_WIRE_MAX_BYTES);
        let tx: VersionedTransaction = bincode::deserialize(wire).unwrap();
        match self.svm.send_transaction(tx) {
            Ok(m) => Ok(m.compute_units_consumed),
            Err(f) => Err(format!("{:?}", f.err)),
        }
    }

    /// Prove a transfer of `inputs` into `outputs` plus a public amount. A deposit has
    /// `is_deposit`; otherwise `public` goes to `USER` and `fee` to the relayer.
    pub fn prove(
        &mut self,
        inputs: &[Note],
        outputs: &[u64],
        public: u64,
        fee: u64,
        is_deposit: bool,
    ) -> (ShieldedTransferInstruction, Vec<Utxo>) {
        let asset = mint_to_asset_fr(&MINT);
        let hash_if = |on: bool, key: &[u8; 32]| if on { pubkey_to_fr(key) } else { Fr::ZERO };
        let ctx = TxContext {
            relayer_pk_hash: hash_if(fee > 0, &self.payer_pk()),
            relayer_fee: Fr::from_u64(fee),
            unshield_recipient_hash: hash_if(!is_deposit && public > 0, &USER),
            public_delta_amount: Fr::from_u64(public),
            public_delta_asset: asset,
            expiry_slot: Fr::from_u64(5_000),
            is_shield: Fr::from_u64(u64::from(is_deposit)),
        };
        let outs: Vec<OutputSpec> = outputs
            .iter()
            .map(|&amount| OutputSpec {
                recipient: self.alice.shielded_address(),
                asset,
                amount,
                memo: [0; NOTE_MEMO_LEN],
            })
            .collect();
        let owned: Vec<OwnedNote> = inputs
            .iter()
            .map(|n| OwnedNote {
                utxo: n.utxo,
                leaf_index: n.leaf,
                path: self.tree.proof(n.leaf).unwrap(),
            })
            .collect();
        let root = self.tree.root();
        let built = self
            .prover
            .build_transfer(&mut self.rng, &self.alice, &owned, &outs, root, ctx)
            .unwrap();
        (built.instruction, built.output_utxos.to_vec())
    }

    /// Wire transaction for a proven transfer.
    pub fn wire(&self, ix: &ShieldedTransferInstruction) -> Vec<u8> {
        let num = |b: &[u8; 32]| u64::from_be_bytes(b[24..].try_into().unwrap());
        let (public, fee) = (num(&ix.public_delta_amount), num(&ix.relayer_fee));
        let payer_pk = self.payer_pk();
        if public == 0 && fee == 0 {
            return build_transact_solana_tx(
                &self.payer,
                self.bh(),
                RING,
                payer_pk,
                NETWORK_CU_LIMIT,
                1,
                ix,
            )
            .unwrap();
        }
        let is_deposit = ix.is_shield[31] == 1;
        let relayer = ata(&payer_pk);
        let accounts = TransactVaultAccounts {
            mint: MINT,
            token_program: SPL_TOKEN_PROGRAM_ID,
            vault_token_account: ata(&vault_address()),
            user_token_account: if is_deposit || public == 0 {
                relayer
            } else {
                ata(&USER)
            },
            relayer_token_account: (fee > 0 && public > 0).then_some(relayer),
        };
        build_transact_vault_solana_tx(
            &self.payer,
            self.bh(),
            RING,
            &accounts,
            NETWORK_CU_LIMIT,
            1,
            ix,
        )
        .unwrap()
    }

    /// Follow a transfer that landed: append its leaves and return the notes with a value.
    pub fn apply(&mut self, ix: &ShieldedTransferInstruction, utxos: &[Utxo]) -> Vec<Note> {
        let mut notes = Vec::new();
        for (i, cm) in ix.out_commitments.iter().enumerate() {
            let cm = Fr::from_be_bytes_canonical(cm).unwrap();
            let (leaf, _) = self.tree.insert(cm).unwrap();
            let Some(&utxo) = utxos.get(i) else { continue };
            let amount = utxo.amount.to_u64_checked().unwrap();
            if amount > 0 {
                notes.push(Note { utxo, leaf, amount });
            }
        }
        notes
    }

    /// Prove and send. On success the local tree follows.
    pub fn transact(
        &mut self,
        inputs: &[Note],
        outputs: &[u64],
        public: u64,
        fee: u64,
        is_deposit: bool,
    ) -> Result<(u64, Vec<Note>), String> {
        let (ix, utxos) = self.prove(inputs, outputs, public, fee, is_deposit);
        let wire = self.wire(&ix);
        let cu = self.send(&wire)?;
        Ok((cu, self.apply(&ix, &utxos)))
    }

    pub fn deposit(&mut self, amount: u64) -> Result<(u64, Vec<Note>), String> {
        self.transact(&[], &[amount], amount, 0, true)
    }
}
