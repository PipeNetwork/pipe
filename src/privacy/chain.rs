//! Rebuild a wallet from finalized Solana data alone, and put a wallet's own encrypted notes on
//! chain. No Edge PoP is involved, so none can hide a note or invent a spent one.

use super::{Candidates, ScanKeys};
use anyhow::{anyhow, bail, ensure, Context, Result};
use pipe_edge::privacy_l1::{order_by_onchain_roots, SettledTransact, SolanaL1Client};
use pipe_privacy_ring::{
    field::Fr,
    solana_l1::{
        build_publish_notes_solana_txs, decode_ring_state_account, decode_root_buffer_account,
        note_board_address, ring_state_pda, root_buffer_pda, NoteBundle, NoteBundleAssembler,
        SigningKey,
    },
    store::{L1Transfer, OutgoingNotes, RingCheckpoint, SettledSpend, ShieldedWalletState},
    utxo::MerkleFrontier,
    DEFAULT_N_OUT,
};
use std::collections::{HashMap, HashSet};

/// Notes are published in several transactions. The next sync starts this many slots back, so it
/// sees the first part of a bundle whose last part had not landed yet.
const BOARD_OVERLAP_SLOTS: u64 = 1_000;
/// Transactions fetched between two progress messages.
const PROGRESS_STEP: usize = 1_000;

pub struct ChainReport {
    /// Everything up to this finalized slot has been read.
    pub slot: u64,
    pub transfers: usize,
    pub discovered: u64,
    pub failed_transfers_dropped: usize,
    pub settled_spends: Vec<SettledSpend>,
}

/// The Solana RPC nodes a wallet asks.
pub struct Nodes {
    main: SolanaL1Client,
    /// Of another operator, so that neither can hide a payment or invent one.
    check: Option<SolanaL1Client>,
}

impl Nodes {
    pub fn of(common: &super::CommonArgs) -> Result<Self> {
        Ok(Self {
            main: super::l1_client(common)?,
            check: super::l1_check_client(common)?,
        })
    }

    /// A slot, and leaves that include everything that had landed by then if at least one of the
    /// nodes is honest.
    pub async fn ring_checkpoint(&self, program_id: &[u8; 32]) -> Result<RingCheckpoint> {
        let main = ring_checkpoint(&self.main, program_id).await?;
        let Some(check) = &self.check else {
            return Ok(main);
        };
        let check = ring_checkpoint(check, program_id).await?;
        ensure!(
            main.leaves != check.leaves || main.root_hex == check.root_hex,
            "the two Solana RPC nodes disagree about the ring; one of them is wrong"
        );
        let slot = main.slot.min(check.slot);
        let most = if main.leaves > check.leaves {
            main
        } else {
            check
        };
        Ok(RingCheckpoint { slot, ..most })
    }
}

/// How many leaves the ring has, and under which root.
async fn ring_checkpoint(client: &SolanaL1Client, program_id: &[u8; 32]) -> Result<RingCheckpoint> {
    let ring_pda = ring_state_pda(program_id)?.0;
    let (slot, ring) = client
        .get_account_at(&ring_pda, 0)
        .await
        .map_err(|e| anyhow!("read the ring on L1: {e}"))?;
    let ring = ring.ok_or_else(|| anyhow!("privacy ring is not initialized on this cluster"))?;
    let ring = decode_ring_state_account(&ring)?;
    Ok(RingCheckpoint {
        slot,
        leaves: ring.next_leaf_index,
        root_hex: hex::encode(ring.current_root),
    })
}

/// Bring `wallet` up to date with L1. The caller saves it.
pub async fn sync_from_chain(
    nodes: &Nodes,
    wallet: &mut ShieldedWalletState,
    keys: &ScanKeys,
) -> Result<ChainReport> {
    let client = &nodes.main;
    let l1 = |e: String| anyhow!("read L1: {e}");
    let program_id = wallet.ring_program_id()?;
    // What the other node knows already, the first one must show as well.
    let check = match &nodes.check {
        Some(check) => Some(ring_checkpoint(check, &program_id).await?),
        None => None,
    };
    let ring_pda = ring_state_pda(&program_id)?.0;
    let root_pda = root_buffer_pda(&program_id)?.0;
    let mut slot = client.get_slot().await.map_err(l1)?;
    // Going back would undo what this wallet has learned, e.g. which notes are spent. What it read
    // from L1 is certain. What an Edge PoP reported may be a few seconds ahead of this node, or
    // plain wrong, so far beyond the node it does not count.
    let seen_by_check = check.as_ref().map_or(0, |at| at.slot);
    let from_l1 = wallet.l1_synced_slot.max(seen_by_check);
    let from_pops = wallet.last_synced_slot;
    let behind = |slot: u64| slot < from_l1 || (slot < from_pops && from_pops - slot <= 1_000);
    for _ in 0..30 {
        // Waiting only helps if it is a matter of seconds.
        if !behind(slot) || from_l1.max(from_pops) - slot > 150 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        slot = client.get_slot().await.map_err(l1)?;
    }
    ensure!(
        !behind(slot),
        "this Solana RPC node is behind what this wallet or the second node has already seen; try again in a minute"
    );
    // From here on, "everything" means up to the slot at which the ring looked like this.
    let (slot, ring) = client.get_account_at(&ring_pda, slot).await.map_err(l1)?;
    let ring = ring.ok_or_else(|| anyhow!("privacy ring is not initialized on this cluster"))?;
    let ring = decode_ring_state_account(&ring)?;

    // 1. Transfers: commitments and spent nullifiers.
    if wallet.l1_transfers.len() * DEFAULT_N_OUT > wallet.synced_commitments_hex.len() {
        wallet.l1_transfers.clear();
        wallet.l1_cursor = None;
    }
    let first_new = wallet.l1_transfers.len();
    let mut listed = client
        .get_signatures_since(&root_pda, wallet.l1_cursor.as_deref(), slot)
        .await
        .map_err(l1)?;
    // The accounts read next may come from a node that has not seen anything newer.
    listed.retain(|s| s.slot <= slot);
    let mut settled = Vec::new();
    for (i, part) in listed.chunks(PROGRESS_STEP).enumerate() {
        if i > 0 {
            eprintln!(
                "read {} of {} transactions",
                i * PROGRESS_STEP,
                listed.len()
            );
        }
        let txs = client.get_ring_transactions(part, &program_id).await;
        for (slot, tx) in txs.map_err(l1)? {
            settled.extend(tx.transacts.into_iter().map(|effects| SettledTransact {
                slot,
                fee_payer: tx.fee_payer,
                effects,
            }));
        }
    }
    // Read after listing, so it covers everything listed.
    let roots = client
        .get_account_data(&root_pda, slot)
        .await
        .map_err(l1)?
        .ok_or_else(|| anyhow!("privacy ring has no root buffer"))?;
    let roots = decode_root_buffer_account(&roots)?.recent_roots();
    let known: HashSet<[u8; 32]> = roots.iter().copied().collect();
    let mut frontier = MerkleFrontier::empty();
    let verified = &wallet.synced_commitments_hex[..first_new * DEFAULT_N_OUT];
    let verified = verified
        .iter()
        .map(|h| {
            let bytes: [u8; 32] = hex::decode(h).ok()?.try_into().ok()?;
            Fr::from_be_bytes_canonical(&bytes)
        })
        .collect::<Option<Vec<_>>>()
        .context("corrupt commitment in the wallet")?;
    frontier.append(&verified).context("commitment tree full")?;
    let (settled, end) = order_by_onchain_roots(frontier, settled, &known).map_err(l1)?;
    let leaves = ((first_new + settled.len()) * DEFAULT_N_OUT) as u64;
    let complete = leaves >= ring.next_leaf_index && known.contains(&end.root().to_be_bytes());
    if !complete && wallet.l1_cursor.take().is_some() {
        // A transfer may have been listed only after the cursor had passed it: read it all again.
        wallet.l1_transfers.clear();
        return Box::pin(sync_from_chain(nodes, wallet, keys)).await;
    }
    ensure!(
        complete,
        "this Solana RPC node returned an incomplete history ({leaves} of {} notes); use one that \
         keeps all transactions of the privacy ring",
        ring.next_leaf_index
    );
    for (i, t) in settled.iter().enumerate() {
        let first_leaf = (first_new + i) * DEFAULT_N_OUT;
        for (k, cm) in t.effects.out_commitments.iter().enumerate() {
            let (leaf, cm) = (first_leaf + k, hex::encode(cm));
            match wallet.synced_commitments_hex.get(leaf) {
                Some(have) if *have == cm => continue,
                Some(_) => {
                    eprintln!("warning: an Edge PoP had served wrong commitments; corrected");
                    wallet.rewind_to_leaf(leaf as u64);
                }
                None => {}
            }
            wallet.synced_commitments_hex.push(cm);
            wallet.unread_leaves.insert(leaf as u64);
        }
        wallet.l1_transfers.push(L1Transfer {
            nullifiers_hex: t.effects.nullifiers.iter().map(hex::encode).collect(),
            fee_payer_hex: hex::encode(t.fee_payer),
        });
    }
    if wallet.synced_commitments_hex.len() as u64 > leaves {
        eprintln!("warning: an Edge PoP had served commitments that are not on L1; removed");
        wallet.rewind_to_leaf(leaves);
    }
    if let Some(at) = &check {
        ensure!(
            wallet.covers(at)?,
            "the second Solana RPC node knows {} notes, the first one shows only {leaves}: it hides some",
            at.leaves
        );
    }
    wallet.adopt_l1_nullifiers();
    if let Some(last) = listed.last() {
        wallet.l1_cursor = Some(last.signature.clone());
    }
    wallet.known_roots_hex = roots.iter().map(hex::encode).collect();
    wallet.synced_bucket_cursor =
        leaves.saturating_sub(1) / pipe_privacy_ring::NOTE_SYNC_BUCKET_SIZE as u64;

    // 2. Encrypted notes. Anybody can publish some for any transfer: try all of them.
    let board = note_board_address(&program_id)?;
    let listed = client
        .get_signatures_since(&board, wallet.l1_board_cursor.as_deref(), slot)
        .await
        .map_err(l1)?;
    let transfer_of: HashMap<String, usize> = wallet
        .l1_transfers
        .iter()
        .enumerate()
        .map(|(i, t)| (t.first_nullifier_hex().to_string(), i))
        .collect();
    let mut discovered = 0;
    let mut candidates = Candidates::default();
    let mut pool = NoteBundleAssembler::default();
    for part in listed.chunks(PROGRESS_STEP) {
        let txs = client.get_ring_transactions(part, &program_id).await;
        for (_, tx) in txs.map_err(l1)? {
            for chunk in &tx.note_chunks {
                let Some(bundle) = pool.push(&tx.fee_payer, chunk) else {
                    continue;
                };
                let first_nullifier = hex::encode(bundle.first_nullifier);
                let Some(&transfer) = transfer_of.get(&first_nullifier) else {
                    continue;
                };
                // Only the fee payer's are taken as final: a PoP may still have better ones.
                let last_word =
                    wallet.l1_transfers[transfer].fee_payer_hex == hex::encode(tx.fee_payer);
                let bytes_hex = hex::encode(&bundle.bytes);
                wallet.outgoing_notes.retain(|o| {
                    o.first_nullifier_hex != first_nullifier || o.bytes_hex != bytes_hex
                });
                for i in 0..DEFAULT_N_OUT {
                    let leaf = transfer * DEFAULT_N_OUT + i;
                    if last_word {
                        wallet.unread_leaves.remove(&(leaf as u64));
                    }
                    let commitment = &wallet.synced_commitments_hex[leaf];
                    let commitment = hex::decode(commitment)
                        .ok()
                        .and_then(|b| Fr::from_be_bytes_canonical(&b.try_into().ok()?))
                        .context("corrupt commitment in the wallet")?;
                    let Some(note) = bundle.note(i) else { continue };
                    candidates.push(leaf as u64, note, commitment);
                }
            }
        }
        if let Some(full) = candidates.take_if_full() {
            discovered += keys.scan(wallet, &program_id, full, slot);
        }
    }
    discovered += keys.scan(wallet, &program_id, candidates, slot);
    let resume = listed
        .iter()
        .rev()
        .find(|s| s.slot + BOARD_OVERLAP_SLOTS <= slot);
    if let Some(s) = resume {
        wallet.l1_board_cursor = Some(s.signature.clone());
    }

    // 3. Settle what this wallet was waiting for. L1 was read completely up to `slot`, if that is
    // the slot: a node that names a later one would make payments look expired that can still land.
    // The other node vouches for its own, up to which it has just confirmed every leaf.
    let slot = check.as_ref().map_or(slot, |at| slot.min(at.slot));
    if let Some(nsk) = keys.nullifier_sk {
        discovered += wallet.resolve_pending_outputs(nsk, slot) as u64;
    }
    wallet.crowded_leaves.clear(); // every version published so far was tried
    let settled_spends = wallet.reconcile_pending_spends(slot);
    wallet.last_synced_slot = slot;
    wallet.l1_synced_slot = slot;
    Ok(ChainReport {
        slot,
        transfers: wallet.l1_transfers.len(),
        discovered,
        failed_transfers_dropped: wallet.drop_failed_transfers(slot),
        settled_spends,
    })
}

/// Keep the encrypted notes of a transfer about to be broadcast.
pub fn remember_outgoing(
    wallet: &mut ShieldedWalletState,
    first_nullifier: &[u8; 32],
    note_version: u8,
    notes: impl Iterator<Item = Vec<u8>>,
    expiry_slot: u64,
) {
    wallet.record_outgoing_notes(OutgoingNotes {
        first_nullifier_hex: hex::encode(first_nullifier),
        note_version,
        bytes_hex: notes.map(hex::encode).collect(),
        expiry_slot,
    });
}

/// Publish the encrypted notes of one transfer and wait until they are confirmed. Returns the
/// number of transactions.
pub async fn publish_notes(
    client: &SolanaL1Client,
    payer: &SigningKey,
    program_id: [u8; 32],
    notes: &OutgoingNotes,
    compute_unit_price: u64,
) -> Result<usize> {
    let bundle = NoteBundle {
        first_nullifier: hex::decode(&notes.first_nullifier_hex)?
            .try_into()
            .map_err(|_| anyhow!("corrupt outgoing notes"))?,
        note_version: notes.note_version,
        bytes: hex::decode(&notes.bytes_hex)?,
    };
    let blockhash = client.get_latest_blockhash().await;
    let txs = build_publish_notes_solana_txs(
        payer,
        blockhash.map_err(|e| anyhow!(e))?,
        program_id,
        &bundle,
        compute_unit_price,
    )?;
    let sends = txs.iter().map(|tx| client.send_and_confirm(tx));
    for result in futures_util::future::join_all(sends).await {
        if let Err(e) = result {
            bail!("publish encrypted notes: {e}");
        }
    }
    Ok(txs.len())
}
