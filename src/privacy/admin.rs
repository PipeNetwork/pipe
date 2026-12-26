//! `pipe privacy admin`: set up a ring, operate its vaults, hand control to a multisig, and audit
//! the result.

use super::{
    emit_json, parse_program_id, parse_pubkey32, parse_token_program_id, AdminArgs, CommonArgs,
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use clap::{Args, Subcommand};
use pipe_edge::privacy_l1::{load_relayer_keypair, SolanaL1Client};
use pipe_privacy_ring::{
    ceremony::{devnet_verifying_key, ensure_non_devnet_vk_for_mainnet, load_vk_file},
    solana_l1::{
        associated_token_address_for_program, build_and_sign_legacy_tx,
        build_expand_root_buffer_solana_tx_step, build_initialize_solana_tx,
        build_initialize_vault_solana_tx, build_upload_vk_chunk_solana_txs,
        decode_ring_state_account, decode_root_buffer_account, decode_vault_account,
        program_data_address, ring_state_pda, root_buffer_pda, vault_pda, AdminAction, SigningKey,
    },
    state::{
        DepositLimits, SPL_TOKEN_PROGRAM_ID, VERIFIER_MODE_V1_GROTH16_ONLY,
        WITHDRAWALS_ONLY_FROM_LEAF,
    },
    verifier::Groth16VerifyingKey,
};
use serde_json::{json, Value};
use std::path::PathBuf;

#[derive(Args, Debug)]
pub struct SignerArgs {
    /// Isolated Solana keypair file (JSON array or 64-char hex seed) that pays and signs.
    #[arg(long, env = "PIPE_PRIVACY_PAYER_KEYPAIR")]
    payer_keypair: Option<PathBuf>,
    /// Build and validate locally without broadcasting to Solana RPC.
    #[arg(long)]
    dry_run: bool,
}

/// Signer of a change that may come from a multisig.
#[derive(Args, Debug)]
pub struct ActionArgs {
    #[command(flatten)]
    common: CommonArgs,
    #[command(flatten)]
    signer: SignerArgs,
    /// Print the instruction for this signer (e.g. a multisig vault) instead of sending it.
    #[arg(long, conflicts_with = "payer_keypair")]
    propose_for: Option<String>,
}

#[derive(Args, Debug)]
pub struct LimitArgs {
    /// Largest single deposit, in base atoms.
    #[arg(long)]
    max_deposit: u64,
    /// Most the vault may hold, in base atoms.
    #[arg(long)]
    max_total: u64,
    /// Key that may pause deposits, and nothing else. Use a separate key that is quick to reach.
    #[arg(long)]
    guardian: Option<String>,
}

#[derive(Subcommand, Debug)]
pub enum AdminCommands {
    /// Build or submit the 7 setup transactions (4x expand root_buffer, init ring_state, 2x VK upload).
    InitRing {
        #[command(flatten)]
        common: CommonArgs,
        #[command(flatten)]
        signer: SignerArgs,
        /// Ring authority pubkey (defaults to the payer). Setup needs the payer's signature, so
        /// leave this out and use `propose-authority` once the vaults exist.
        #[arg(long)]
        upgrade_authority: Option<String>,
        /// Minimum migration grace-period slots before classical Groth16 sunset.
        #[arg(long, default_value_t = 216_000)]
        min_migration_slots: u64,
        /// Denomination policy (1 = power-of-two, 0 = unrestricted).
        #[arg(long, default_value_t = 1)]
        denomination_policy: u8,
    },
    /// Build or submit an InitializeVault transaction for an SPL Token mint.
    InitVault {
        #[command(flatten)]
        common: CommonArgs,
        #[command(flatten)]
        signer: SignerArgs,
        /// Mint address (base58 Solana pubkey or 64-char hex).
        #[arg(long)]
        mint: String,
        /// Token program. The deployed program accepts only `spl-token`.
        #[arg(long, default_value = "spl-token")]
        token_program: String,
        #[command(flatten)]
        limits: LimitArgs,
    },
    /// Change a vault's deposit limits and guardian.
    SetLimits {
        #[command(flatten)]
        action: ActionArgs,
        /// Mint address (base58 Solana pubkey or 64-char hex).
        #[arg(long)]
        mint: String,
        #[command(flatten)]
        limits: LimitArgs,
    },
    /// Stop new deposits (ring authority or guardian). Withdrawals always keep working.
    PauseDeposits {
        #[command(flatten)]
        action: ActionArgs,
        /// Mint address (base58 Solana pubkey or 64-char hex).
        #[arg(long)]
        mint: String,
    },
    /// Allow deposits again (ring authority only).
    ResumeDeposits {
        #[command(flatten)]
        action: ActionArgs,
        /// Mint address (base58 Solana pubkey or 64-char hex).
        #[arg(long)]
        mint: String,
    },
    /// Offer control of the ring to another key, e.g. a multisig. It must accept.
    ProposeAuthority {
        #[command(flatten)]
        action: ActionArgs,
        /// The new authority; the all-zero key withdraws an offer.
        #[arg(long)]
        new_authority: String,
    },
    /// Accept control of the ring. Signed by the key that was offered it.
    AcceptAuthority {
        #[command(flatten)]
        action: ActionArgs,
    },
    /// Check a deployed ring: vault balances, authorities, limits, verifying key and Edge PoPs.
    /// Exits with an error if anything is wrong, so it can run as a monitor.
    Audit(AuditArgs),
}

#[derive(Args, Debug)]
pub struct AuditArgs {
    #[command(flatten)]
    common: CommonArgs,
    /// Mint of a vault to check (repeatable).
    #[arg(long = "mint", required = true)]
    mints: Vec<String>,
    /// Expected ring authority (the multisig).
    #[arg(long)]
    expect_authority: Option<String>,
    /// Expected program upgrade authority (the multisig, or `none` for an immutable program).
    #[arg(long)]
    expect_upgrade_authority: Option<String>,
    /// Edge PoP to check for a stale tree or stuck transactions (repeatable).
    #[arg(long = "check-edge")]
    edges: Vec<String>,
}

pub async fn run(args: AdminArgs, json_flag: bool) -> Result<()> {
    match args.action {
        AdminCommands::InitRing {
            common,
            signer,
            upgrade_authority,
            min_migration_slots,
            denomination_policy,
        } => {
            let authority = upgrade_authority.as_deref().map(parse_pubkey32);
            init_ring(
                &common,
                &signer,
                authority.transpose()?,
                min_migration_slots,
                denomination_policy,
                json_flag,
            )
            .await
        }
        AdminCommands::InitVault {
            common,
            signer,
            mint,
            token_program,
            limits,
        } => init_vault(&common, &signer, &mint, &token_program, &limits, json_flag).await,
        AdminCommands::SetLimits {
            action,
            mint,
            limits,
        } => {
            let change = AdminAction::SetDepositLimits {
                mint: parse_pubkey32(&mint)?,
                limits: parse_limits(&limits)?,
            };
            change_ring(&action, "admin_set_limits", change, json_flag).await
        }
        AdminCommands::PauseDeposits { action, mint } => {
            let change = AdminAction::SetDepositsPaused {
                mint: parse_pubkey32(&mint)?,
                paused: true,
            };
            change_ring(&action, "admin_pause_deposits", change, json_flag).await
        }
        AdminCommands::ResumeDeposits { action, mint } => {
            let change = AdminAction::SetDepositsPaused {
                mint: parse_pubkey32(&mint)?,
                paused: false,
            };
            change_ring(&action, "admin_resume_deposits", change, json_flag).await
        }
        AdminCommands::ProposeAuthority {
            action,
            new_authority,
        } => {
            let change = AdminAction::ProposeAuthority(parse_pubkey32(&new_authority)?);
            change_ring(&action, "admin_propose_authority", change, json_flag).await
        }
        AdminCommands::AcceptAuthority { action } => {
            let change = AdminAction::AcceptAuthority;
            change_ring(&action, "admin_accept_authority", change, json_flag).await
        }
        AdminCommands::Audit(args) => audit(&args, json_flag).await,
    }
}

fn parse_limits(limits: &LimitArgs) -> Result<DepositLimits> {
    ensure!(
        limits.max_deposit <= limits.max_total,
        "--max-deposit must not exceed --max-total"
    );
    Ok(DepositLimits {
        max_deposit: limits.max_deposit,
        max_total: limits.max_total,
        guardian: match limits.guardian.as_deref() {
            Some(key) => parse_pubkey32(key)?,
            None => [0u8; 32],
        },
    })
}

impl SignerArgs {
    fn key(&self) -> Result<SigningKey> {
        match &self.payer_keypair {
            Some(p) => load_relayer_keypair(p).map_err(|e| anyhow!("{e}")),
            None if self.dry_run => Ok(SigningKey::from_bytes(&[0x42u8; 32])),
            None => bail!("--payer-keypair is required when not using --dry-run"),
        }
    }

    /// RPC client and blockhash; placeholders for a dry run.
    async fn connect(&self, common: &CommonArgs) -> Result<(Option<SolanaL1Client>, [u8; 32])> {
        if self.dry_run {
            return Ok((None, [0x11u8; 32]));
        }
        let client = super::l1_client(common)?;
        let blockhash = client.get_latest_blockhash().await;
        Ok((Some(client), blockhash.map_err(|e| anyhow!("{e}"))?))
    }
}

fn verifying_key(common: &CommonArgs) -> Result<Groth16VerifyingKey> {
    let vk = match &common.vk_file {
        Some(path) => load_vk_file(path).context("load verifying key")?,
        None => devnet_verifying_key().clone(),
    };
    ensure_non_devnet_vk_for_mainnet(&vk, &common.network).map_err(|e| anyhow!("{e}"))?;
    Ok(vk)
}

fn b58(key: &[u8; 32]) -> String {
    bs58::encode(key).into_string()
}

async fn init_ring(
    common: &CommonArgs,
    signer: &SignerArgs,
    authority: Option<[u8; 32]>,
    min_migration_slots: u64,
    denomination_policy: u8,
    json_flag: bool,
) -> Result<()> {
    let program_id = parse_program_id(common.program_id.as_deref())?;
    let payer = signer.key()?;
    let payer_pk = payer.verifying_key().to_bytes();
    let vk = verifying_key(common)?;
    let vk_hash = vk.hash();
    let ring_pda = ring_state_pda(&program_id)?.0;
    let root_pda = root_buffer_pda(&program_id)?.0;
    let (client, blockhash) = signer.connect(common).await?;

    let mut txs = Vec::with_capacity(7);
    for step in 0..4u8 {
        txs.push(build_expand_root_buffer_solana_tx_step(
            &payer, blockhash, program_id, step,
        )?);
    }
    txs.push(build_initialize_solana_tx(
        &payer,
        blockhash,
        program_id,
        vk_hash,
        authority.unwrap_or(payer_pk),
        min_migration_slots,
        denomination_policy,
    )?);
    txs.extend(build_upload_vk_chunk_solana_txs(
        &payer, blockhash, program_id, &vk,
    )?);
    let tx_sizes: Vec<usize> = txs.iter().map(Vec::len).collect();
    let mut signatures = Vec::new();
    if let Some(client) = &client {
        // Each step needs the one before it.
        for (i, tx) in txs.iter().enumerate() {
            let sent = client.send_and_confirm(tx).await;
            signatures.push(sent.map_err(|e| anyhow!("setup step {} of 7: {e}", i + 1))?);
        }
    }
    emit_json(
        json!({
            "action": "admin_init_ring",
            "dry_run": signer.dry_run,
            "program_id_hex": hex::encode(program_id),
            "ring_state_pda": b58(&ring_pda),
            "root_buffer_pda": b58(&root_pda),
            "vk_sha256": hex::encode(vk_hash),
            "tx_count": txs.len(),
            "tx_sizes": tx_sizes,
            "submitted": !signer.dry_run,
            "signatures": signatures,
        }),
        json_flag,
    )
}

async fn init_vault(
    common: &CommonArgs,
    signer: &SignerArgs,
    mint: &str,
    token_program: &str,
    limits: &LimitArgs,
    json_flag: bool,
) -> Result<()> {
    let program_id = parse_program_id(common.program_id.as_deref())?;
    let mint_bytes = parse_pubkey32(mint)?;
    let token_program = parse_token_program_id(token_program)?;
    let limits = parse_limits(limits)?;
    let payer = signer.key()?;
    let vault = vault_pda(&program_id, &mint_bytes)?.0;
    let vault_ta = associated_token_address_for_program(&vault, &mint_bytes, &token_program)?;
    let (client, blockhash) = signer.connect(common).await?;
    let tx = build_initialize_vault_solana_tx(
        &payer,
        blockhash,
        program_id,
        mint_bytes,
        vault_ta,
        token_program,
        false,
        &limits,
    )?;
    let signature = match &client {
        Some(c) => Some(c.send_and_confirm(&tx).await.map_err(|e| anyhow!("{e}"))?),
        None => None,
    };
    emit_json(
        json!({
            "action": "admin_init_vault",
            "dry_run": signer.dry_run,
            "program_id_hex": hex::encode(program_id),
            "mint": mint,
            "token_program_hex": hex::encode(token_program),
            "vault_pda": b58(&vault),
            "vault_token_account": b58(&vault_ta),
            "max_deposit": limits.max_deposit,
            "max_total": limits.max_total,
            "guardian": b58(&limits.guardian),
            "tx_size": tx.len(),
            "submitted": !signer.dry_run,
            "signature": signature,
        }),
        json_flag,
    )
}

async fn change_ring(
    args: &ActionArgs,
    name: &str,
    change: AdminAction,
    json_flag: bool,
) -> Result<()> {
    let program_id = parse_program_id(args.common.program_id.as_deref())?;
    if let Some(signer) = &args.propose_for {
        let ix = change.instruction(&program_id, &parse_pubkey32(signer)?)?;
        let accounts: Vec<Value> = ix
            .accounts
            .iter()
            .map(|a| {
                json!({
                    "pubkey": b58(&a.pubkey),
                    "is_signer": a.is_signer,
                    "is_writable": a.is_writable,
                })
            })
            .collect();
        return emit_json(
            json!({
                "action": name,
                "submitted": false,
                "instruction": {
                    "program_id": b58(&ix.program_id),
                    "accounts": accounts,
                    "data_base58": bs58::encode(&ix.data).into_string(),
                    "data_hex": hex::encode(&ix.data),
                },
            }),
            json_flag,
        );
    }
    let payer = args.signer.key()?;
    let ix = change.instruction(&program_id, &payer.verifying_key().to_bytes())?;
    let (client, blockhash) = args.signer.connect(&args.common).await?;
    let tx = build_and_sign_legacy_tx(&payer, blockhash, &[ix])?;
    let signature = match &client {
        Some(c) => Some(c.send_and_confirm(&tx).await.map_err(|e| anyhow!("{e}"))?),
        None => None,
    };
    emit_json(
        json!({
            "action": name,
            "dry_run": args.signer.dry_run,
            "tx_size": tx.len(),
            "submitted": !args.signer.dry_run,
            "signature": signature,
        }),
        json_flag,
    )
}

/// Upgrade authority recorded by the upgradeable loader; `None` if the program is immutable.
fn upgrade_authority(program_data: &[u8]) -> Result<Option<[u8; 32]>> {
    // bincode: tag(4) = 3 || slot(8) || Option<Pubkey>
    ensure!(
        program_data.len() >= 45 && program_data[..4] == [3, 0, 0, 0],
        "program data account has an unexpected format"
    );
    Ok((program_data[12] == 1).then(|| program_data[13..45].try_into().expect("32 bytes")))
}

async fn audit(args: &AuditArgs, json_flag: bool) -> Result<()> {
    let program_id = parse_program_id(args.common.program_id.as_deref())?;
    let vk = verifying_key(&args.common)?;
    let mints: Vec<[u8; 32]> = args
        .mints
        .iter()
        .map(|m| parse_pubkey32(m))
        .collect::<Result<_>>()?;
    let mut keys = vec![
        ring_state_pda(&program_id)?.0,
        root_buffer_pda(&program_id)?.0,
        program_data_address(&program_id)?,
    ];
    for mint in &mints {
        let vault = vault_pda(&program_id, mint)?.0;
        keys.push(vault);
        keys.push(associated_token_address_for_program(
            &vault,
            mint,
            &SPL_TOKEN_PROGRAM_ID,
        )?);
    }
    // Before the accounts: an Edge PoP asked later could already serve a newer root than they hold.
    let http = super::anonymous_http_client()?;
    let mut edge_reports = Vec::new();
    for url in &args.edges {
        edge_reports.push((url, edge_status(&http, url, &vk.hash()).await));
    }
    let client = super::l1_client(&args.common)?;
    // One request, so that all accounts are from the same slot.
    let accounts = client.get_accounts_data(&keys).await;
    let accounts = accounts.map_err(|e| anyhow!("{e}"))?;
    let account = |i: usize, what: &str| {
        accounts[i]
            .as_deref()
            .ok_or_else(|| anyhow!("{what} does not exist"))
    };

    let mut problems: Vec<String> = Vec::new();
    let mut check = |ok: bool, problem: String| {
        if !ok {
            problems.push(problem);
        }
    };
    let ring = decode_ring_state_account(account(0, "ring state")?)?;
    let roots = decode_root_buffer_account(account(1, "root buffer")?)?;
    let upgrader = upgrade_authority(account(2, "program data")?)?;
    check(ring.initialized == 1, "ring is not initialized".into());
    check(
        ring.vk_hash == vk.hash(),
        format!(
            "verifying key is {}, expected {}",
            hex::encode(ring.vk_hash),
            hex::encode(vk.hash())
        ),
    );
    check(
        ring.verifier_mode == VERIFIER_MODE_V1_GROTH16_ONLY
            && ring.classical_sunset == 0
            && ring.pq_verifier_active == 0,
        "verifier mode was changed: withdrawals may be blocked".into(),
    );
    check(
        roots.contains_root(&ring.current_root),
        "current root is missing from the root buffer".into(),
    );
    check(
        ring.pending_authority == [0u8; 32],
        format!(
            "control of the ring is being offered to {}",
            b58(&ring.pending_authority)
        ),
    );
    if let Some(expected) = &args.expect_authority {
        check(
            ring.upgrade_authority == parse_pubkey32(expected)?,
            format!(
                "ring authority is {}, expected {expected}",
                b58(&ring.upgrade_authority)
            ),
        );
    }
    let upgrader_text = upgrader.map_or("none".to_string(), |k| b58(&k));
    if let Some(expected) = &args.expect_upgrade_authority {
        let expected_key = match expected.as_str() {
            "none" => None,
            key => Some(parse_pubkey32(key)?),
        };
        check(
            upgrader == expected_key,
            format!("program upgrade authority is {upgrader_text}, expected {expected}"),
        );
    }

    // Early enough to have another ring ready before this one stops taking deposits.
    check(
        ring.next_leaf_index < WITHDRAWALS_ONLY_FROM_LEAF / 2,
        format!(
            "{} of {} transactions used; after that the ring only pays out. Prepare its successor",
            ring.next_leaf_index / pipe_privacy_ring::DEFAULT_N_OUT as u64,
            WITHDRAWALS_ONLY_FROM_LEAF / pipe_privacy_ring::DEFAULT_N_OUT as u64
        ),
    );

    let mut vaults = Vec::new();
    for (i, mint) in args.mints.iter().enumerate() {
        let vault = decode_vault_account(account(3 + 2 * i, "vault")?)?;
        let tokens = account(4 + 2 * i, "vault token account")?;
        ensure!(tokens.len() >= 165, "vault token account is malformed");
        let balance = u64::from_le_bytes(tokens[64..72].try_into().expect("8 bytes"));
        let frozen = tokens[108] == 2;
        // Anybody can send tokens to the vault, so it may hold more than it owes.
        check(
            balance >= vault.tracked_balance,
            format!(
                "vault {mint} holds {balance} but owes {}",
                vault.tracked_balance
            ),
        );
        check(
            vault.total_shielded.wrapping_sub(vault.total_unshielded) == vault.tracked_balance,
            format!("vault {mint}: deposits minus withdrawals is not what it owes"),
        );
        check(
            !frozen,
            format!("vault {mint}: the mint's issuer froze the vault"),
        );
        check(
            vault.max_total != u64::MAX,
            format!("vault {mint} has no deposit cap"),
        );
        check(
            vault.guardian != [0u8; 32],
            format!("vault {mint} has no guardian to pause deposits"),
        );
        vaults.push(json!({
            "mint": mint,
            "holds": balance,
            "owes": vault.tracked_balance,
            "deposited_total": vault.total_shielded,
            "withdrawn_total": vault.total_unshielded,
            "max_deposit": vault.max_deposit,
            "max_total": vault.max_total,
            "deposits_paused": vault.deposits_paused != 0,
            "guardian": b58(&vault.guardian),
        }));
    }

    let mut edges = Vec::new();
    for (url, status) in edge_reports {
        match status {
            Ok((root, problem)) => {
                check(
                    roots.contains_root(&root),
                    format!("edge {url} serves a tree that is not on chain"),
                );
                if let Some(p) = problem {
                    check(false, format!("edge {url}: {p}"));
                }
                edges.push(json!({"url": url, "reachable": true}));
            }
            Err(e) => {
                check(false, format!("edge {url}: {e}"));
                edges.push(json!({"url": url, "reachable": false}));
            }
        }
    }

    emit_json(
        json!({
            "action": "admin_audit",
            "ok": problems.is_empty(),
            "problems": problems,
            "ring_authority": b58(&ring.upgrade_authority),
            "program_upgrade_authority": upgrader_text,
            "vk_sha256": hex::encode(ring.vk_hash),
            "transfers": ring.next_leaf_index / pipe_privacy_ring::DEFAULT_N_OUT as u64,
            "transfers_until_withdrawals_only":
                WITHDRAWALS_ONLY_FROM_LEAF.saturating_sub(ring.next_leaf_index)
                    / pipe_privacy_ring::DEFAULT_N_OUT as u64,
            "vaults": vaults,
            "edges": edges,
        }),
        json_flag,
    )?;
    ensure!(
        problems.is_empty(),
        "audit found {} problem(s): {}",
        problems.len(),
        problems.join("; ")
    );
    Ok(())
}

/// Root an Edge PoP serves, and what is wrong with the PoP, if anything.
async fn edge_status(
    http: &reqwest::Client,
    url: &str,
    vk_hash: &[u8; 32],
) -> Result<([u8; 32], Option<String>)> {
    let base = format!("{}/_pipe/privacy/v1", url.trim_end_matches('/'));
    let get = |path: &str| http.get(format!("{base}/{path}")).send();
    let cap: Value = get("capability").await?.error_for_status()?.json().await?;
    let notes = get("notes?bucket=0").await?.error_for_status()?;
    let notes: Value = notes.json().await?;
    let root = notes["head_root_hex"].as_str().unwrap_or_default();
    let root: [u8; 32] = hex::decode(root)?
        .try_into()
        .map_err(|_| anyhow!("malformed root"))?;
    let problem = if cap["vk_sha256"].as_str() != Some(hex::encode(vk_hash).as_str()) {
        Some("uses another verifying key")
    } else if cap["l1_stalled"].as_bool() == Some(true) {
        Some("sees no new Solana blocks")
    } else if cap["l1_index_current"].as_bool() != Some(true) {
        Some("has not caught up with L1")
    } else if cap["l1_relay_stuck"].as_bool() == Some(true) {
        Some("has transactions that do not settle")
    } else {
        None
    };
    Ok((root, problem.map(str::to_string)))
}
