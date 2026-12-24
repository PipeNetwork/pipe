use crate::{
    account,
    auth::ControlClient,
    config::{ConfigStore, Profile},
    crypto, output, payments,
    s3::S3Client,
    sync,
};
use anyhow::{anyhow, Context, Result};
use clap::{Args, Parser, Subcommand};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use uuid::Uuid;

#[derive(Parser, Debug)]
#[command(name = "pipe", version, about = "Pipe platform command-line client")]
pub struct Cli {
    #[arg(
        long,
        global = true,
        env = "PIPE_CLI_CONFIG",
        help = "Path to the profile configuration"
    )]
    pub config: Option<String>,
    #[arg(
        long,
        global = true,
        help = "Named profile (defaults to the active profile)"
    )]
    pub profile: Option<String>,
    #[arg(long, global = true, help = "Print machine-readable JSON")]
    pub json: bool,
    #[arg(long, global = true, value_enum, conflicts_with = "json")]
    pub output: Option<output::Mode>,
    #[arg(long, global = true)]
    pub no_input: bool,
    #[arg(
        long,
        global = true,
        help = "Confirm resource deletion and payment submission without prompting"
    )]
    pub yes: bool,
    #[arg(
        long,
        global = true,
        help = "Explicitly export newly issued credential secrets"
    )]
    pub show_secret: bool,
    #[arg(long, global = true, env = "PIPE_CONTROL_API_URL")]
    pub control_api_url: Option<String>,
    #[arg(
        long,
        global = true,
        conflicts_with = "if_none_match",
        help = "Require this opaque object ETag"
    )]
    pub if_match: Option<String>,
    #[arg(
        long,
        global = true,
        conflicts_with = "if_match",
        help = "Require a different ETag, or '*' to require absence"
    )]
    pub if_none_match: Option<String>,
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Operate a separately enrolled private storage node.
    #[cfg(feature = "private-storage")]
    Node {
        #[command(subcommand)]
        command: crate::private_storage::NodeCommands,
    },
    Auth {
        #[command(subcommand)]
        command: AuthCommands,
    },
    /// Shortcut for `auth login`.
    Login {
        #[arg(
            long,
            default_value = "account.read org.read billing.read storage.read usage.read hosting.read kv.read durable.read"
        )]
        scope: String,
        #[arg(long)]
        no_browser: bool,
        #[arg(long)]
        wallet: Option<String>,
        #[arg(long, requires = "wallet")]
        legacy_wallet: bool,
        #[arg(long)]
        device_label: Option<String>,
    },
    /// Configure the default profile, sign in, and discover the storage endpoint.
    #[cfg_attr(feature = "private-storage", command(hide = true))]
    Init {
        #[arg(
            long,
            default_value = "account.read billing.read billing.write storage.read usage.read solana.read solana.write"
        )]
        scope: String,
        #[arg(long)]
        no_browser: bool,
        #[arg(long)]
        wallet: Option<String>,
        #[arg(long, requires = "wallet")]
        legacy_wallet: bool,
        #[arg(long)]
        device_label: Option<String>,
    },
    /// Shortcut for `auth logout`.
    Logout,
    /// Show the authenticated CLI context.
    Whoami,
    Profile {
        #[command(subcommand)]
        command: ProfileCommands,
    },
    Config {
        #[command(subcommand)]
        command: ConfigCommands,
    },
    Account {
        #[command(subcommand)]
        command: Option<crate::customer::Account>,
    },
    Org {
        #[command(subcommand)]
        command: crate::customer::Org,
    },
    Billing {
        #[command(subcommand)]
        command: crate::customer::Billing,
    },
    /// Resolve canonical identity and available infrastructure contexts.
    Context,
    Credentials {
        #[command(subcommand)]
        command: crate::platform::CredentialCommands,
    },
    /// Report explicit supported, enabled and authorized capabilities.
    Doctor {
        /// Write a private redacted diagnostic report; never uploads it.
        #[arg(long)]
        export: Option<PathBuf>,
    },
    Api {
        #[command(subcommand)]
        command: crate::platform::ApiCommands,
    },
    /// Manage isolated anonymous Solana Privacy Ring wallet, sync, and multi-hop transfers.
    Privacy {
        #[command(subcommand)]
        command: crate::privacy::Commands,
    },
    /// Customer KV management.
    Kv {
        #[command(subcommand)]
        command: crate::platform::KvCommands,
    },
    /// Paid customer Durable Objects management.
    Durable {
        #[command(subcommand)]
        command: crate::platform::DurableCommands,
    },
    Hosting {
        #[command(subcommand)]
        command: crate::platform::HostingCommands,
    },
    /// Deploy and invoke paid customer sBPF edge programs (Lean 4 verified EDSL or ELF upload).
    Programs {
        #[command(subcommand)]
        command: crate::programs::Commands,
    },
    /// Upload and publish models in your Models workspace, or pull public models over P2P.
    Models {
        #[command(subcommand)]
        command: crate::platform::ModelCommands,
    },
    /// Public open-weight BitTorrent seeding, pulling, canonical packing, and serverless DHT operations.
    Bt {
        #[command(subcommand)]
        command: crate::bt::Commands,
    },
    /// Pipe inference marketplace discovery, node status/earnings/audits, and account linking.
    Inference {
        #[command(subcommand)]
        command: crate::inference::Commands,
    },
    Storage {
        #[command(subcommand)]
        command: StorageCommands,
    },
    /// Current customer storage pricing; product pricing is also available in each product command.
    Pricing,
    Credits,
    Usage {
        #[arg(long)]
        from: Option<u64>,
        #[arg(long)]
        to: Option<u64>,
    },
    Payments {
        #[command(subcommand)]
        command: PaymentCommands,
    },
    #[cfg_attr(feature = "private-storage", command(hide = true))]
    S3 {
        #[command(subcommand)]
        command: S3Commands,
    },
    #[cfg_attr(feature = "private-storage", command(hide = true))]
    Bucket {
        #[command(subcommand)]
        command: BucketCommands,
    },
    #[cfg_attr(feature = "private-storage", command(hide = true))]
    Object {
        #[command(subcommand)]
        command: ObjectCommands,
    },
    #[cfg_attr(feature = "private-storage", command(hide = true))]
    UploadFile {
        local_file: String,
        destination: String,
        #[arg(long)]
        encrypt: bool,
        #[arg(
            long = "password-file",
            requires = "encrypt",
            help = "Read encryption password from a private file; requires --encrypt"
        )]
        password: Option<String>,
        #[arg(long, help = "Resume a previously created multipart upload")]
        upload_id: Option<String>,
    },
    #[cfg_attr(feature = "private-storage", command(hide = true))]
    DownloadFile {
        remote: String,
        local_file: String,
        #[arg(long)]
        decrypt: bool,
        #[arg(
            long = "password-file",
            requires = "decrypt",
            help = "Read decryption password from a private file; requires --decrypt"
        )]
        password: Option<String>,
        #[arg(long)]
        range: Option<String>,
    },
    #[cfg_attr(feature = "private-storage", command(hide = true))]
    UploadDirectory {
        local_directory: String,
        bucket: String,
        #[arg(default_value = "")]
        prefix: String,
    },
    #[cfg_attr(feature = "private-storage", command(hide = true))]
    DownloadDirectory {
        bucket: String,
        prefix: String,
        local_directory: String,
    },
    #[cfg_attr(feature = "private-storage", command(hide = true))]
    Sync {
        source: String,
        destination: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum StorageCommands {
    #[cfg(feature = "private-storage")]
    #[command(flatten)]
    Private(crate::private_storage::CustomerCommands),
    #[cfg(all(feature = "p2p-lab", unix, not(feature = "private-storage")))]
    #[command(flatten)]
    Native(pipe_storage::client::Command),
    #[command(flatten)]
    Workspace(crate::storage_workspace::Commands),
    /// Configure a secure S3 credential for the selected storage profile.
    #[cfg_attr(
        not(any(all(feature = "p2p-lab", unix), feature = "private-storage")),
        command(visible_alias = "init")
    )]
    #[cfg_attr(feature = "private-storage", command(hide = true))]
    Setup(StorageSetupArgs),
    #[cfg_attr(feature = "private-storage", command(hide = true))]
    Bucket {
        #[command(subcommand)]
        command: BucketCommands,
    },
    #[cfg_attr(feature = "private-storage", command(hide = true))]
    Object {
        #[command(subcommand)]
        command: ObjectCommands,
    },
    #[cfg_attr(feature = "private-storage", command(hide = true))]
    S3 {
        #[command(subcommand)]
        command: S3Commands,
    },
}

#[derive(Subcommand, Debug)]
pub enum AuthCommands {
    /// Sign in using the existing Pipe website account.
    Browser {
        #[arg(long, default_value = "Pipe CLI")]
        device_label: String,
        #[arg(
            long,
            default_value = "account.read org.read billing.read storage.read usage.read hosting.read kv.read durable.read"
        )]
        scope: String,
        #[arg(long)]
        no_browser: bool,
    },
    Login {
        #[arg(
            long,
            default_value = "account.read org.read billing.read storage.read usage.read hosting.read kv.read durable.read"
        )]
        scope: String,
        #[arg(long)]
        no_browser: bool,
        #[arg(long)]
        wallet: Option<String>,
        /// Use the preserved storage-only wallet authentication endpoints.
        #[arg(long, requires = "wallet")]
        legacy_wallet: bool,
        #[arg(long)]
        device_label: Option<String>,
    },
    Logout,
    /// Show local session status without printing tokens.
    Status,
    Sessions {
        #[arg(long)]
        revoke: Option<Uuid>,
    },
}

#[derive(Subcommand, Debug)]
pub enum ProfileCommands {
    Create {
        name: String,
        #[arg(long)]
        control_api_url: Option<String>,
        #[arg(long, hide = cfg!(feature = "private-storage"))]
        s3_endpoint: Option<String>,
        #[arg(long, default_value = "us-east-1")]
        region: String,
        #[arg(long, hide = cfg!(feature = "private-storage"))]
        bucket: Option<String>,
        #[arg(long)]
        prefix: Option<String>,
    },
    Use {
        name: String,
    },
    #[command(visible_alias = "get")]
    Show {
        name: Option<String>,
    },
    #[command(visible_alias = "update")]
    Set {
        name: Option<String>,
        #[arg(long)]
        control_api_url: Option<String>,
        #[arg(long, hide = cfg!(feature = "private-storage"))]
        s3_endpoint: Option<String>,
        #[arg(long)]
        region: Option<String>,
        #[arg(long, hide = cfg!(feature = "private-storage"))]
        bucket: Option<String>,
        #[arg(long)]
        prefix: Option<String>,
        #[arg(long, hide = cfg!(feature = "private-storage"))]
        clear_bucket: bool,
        #[arg(long)]
        clear_prefix: bool,
        #[arg(long, hide = cfg!(feature = "private-storage"))]
        clear_s3_endpoint: bool,
    },
    List,
}

#[derive(Subcommand, Debug)]
pub enum ConfigCommands {
    Show,
    /// Create a private checksummed profile/configuration backup.
    Backup {
        destination: PathBuf,
    },
    /// Restore configuration while preserving all current secrets and journals.
    Rollback {
        backup: PathBuf,
    },
    Migrate {
        #[arg(long)]
        legacy_path: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum PaymentCommands {
    Config,
    CreateX402 {
        amount: String,
        #[arg(long)]
        idempotency_key: Option<Uuid>,
    },
    SubmitX402 {
        invoice_id: String,
        #[arg(long)]
        payload_file: String,
    },
    Create {
        amount: String,
        #[arg(long)]
        payer: Option<String>,
        #[arg(long)]
        idempotency_key: Option<Uuid>,
    },
    Status {
        invoice_id: String,
    },
    Pay {
        invoice_id: String,
    },
    Submit {
        invoice_id: String,
        #[arg(long)]
        transaction: Option<String>,
        #[arg(long)]
        signature: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
pub enum S3Commands {
    /// Configure a secure S3 credential for the selected profile.
    Setup(StorageSetupArgs),
    /// List your buckets, or the files and folders at an S3 location.
    #[command(name = "ls", visible_alias = "list")]
    List {
        location: Option<String>,
        #[command(flatten)]
        options: crate::s3_listing::ListOptions,
    },
    /// Copy one object, or a directory with `--recursive`.
    #[command(name = "cp", visible_alias = "copy")]
    Copy {
        source: String,
        destination: String,
        #[arg(long)]
        recursive: bool,
    },
    /// Synchronize a local directory and an S3 prefix.
    Sync {
        source: String,
        destination: String,
    },
    /// Delete one object, or every object under a prefix with `--recursive`.
    #[command(name = "rm", visible_alias = "delete")]
    Remove {
        remote: String,
        #[arg(long)]
        recursive: bool,
    },
    /// Create a bucket.
    #[command(name = "mb", visible_alias = "make-bucket")]
    MakeBucket {
        bucket: String,
    },
    /// Delete an empty bucket.
    #[command(name = "rb", visible_alias = "remove-bucket")]
    RemoveBucket {
        bucket: String,
    },
    /// Inspect a bucket or object.
    #[command(name = "head", visible_alias = "stat")]
    Head {
        remote: String,
    },
    Multipart {
        #[command(subcommand)]
        command: MultipartCommands,
    },
    #[command(visible_alias = "credentials")]
    Credential {
        #[command(subcommand)]
        command: CredentialCommands,
    },
    Endpoint,
}

#[derive(Args, Clone, Debug)]
pub struct StorageSetupArgs {
    /// Print the authorization URL instead of opening a browser when new permissions are needed.
    #[arg(long)]
    no_browser: bool,
    /// Grant write access in addition to read/list access.
    #[arg(long)]
    write: bool,
    /// Limit the credential to this bucket; defaults to the profile bucket.
    #[arg(long)]
    bucket: Option<String>,
    /// Limit the credential to this object prefix; defaults to the profile prefix.
    #[arg(long)]
    prefix: Option<String>,
    /// Select a linked storage identity when the account has more than one.
    #[arg(long, value_name = "WALLET")]
    wallet: Option<String>,
    /// Credential lifetime in seconds (60 seconds to 30 days).
    #[arg(long, default_value_t = 7 * 24 * 60 * 60)]
    expires_in: u64,
    /// Label recorded with the credential.
    #[arg(long, default_value = "pipe-cli-auto")]
    label: String,
}

#[derive(Subcommand, Debug)]
pub enum MultipartCommands {
    List { bucket: String },
    Parts { remote: String, upload_id: String },
    Complete { remote: String, upload_id: String },
    Abort { remote: String, upload_id: String },
}

#[derive(Subcommand, Debug)]
pub enum CredentialCommands {
    Rotate {
        access_key_id: String,
    },
    Use {
        access_key_id: String,
    },
    Import {
        access_key_id: String,
    },
    Create {
        #[arg(long)]
        wallet: Option<String>,
        #[arg(long, default_value = "cli")]
        label: String,
        #[arg(long = "bucket")]
        buckets: Vec<String>,
        #[arg(long, default_value = "")]
        prefix: String,
        #[arg(long = "permission")]
        permissions: Vec<String>,
        #[arg(long)]
        expires_at: Option<u64>,
    },
    List,
    Revoke {
        access_key_id: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum BucketCommands {
    Create {
        bucket: String,
    },
    #[command(visible_alias = "ls")]
    List,
    #[command(visible_alias = "stat")]
    Head {
        bucket: String,
    },
    #[command(visible_alias = "rm")]
    Delete {
        bucket: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum ObjectCommands {
    Put {
        local_file: String,
        destination: String,
        #[arg(long)]
        encrypt: bool,
        #[arg(
            long = "password-file",
            requires = "encrypt",
            help = "Read encryption password from a private file; requires --encrypt"
        )]
        password: Option<String>,
        #[arg(long, help = "Resume a previously created multipart upload")]
        upload_id: Option<String>,
    },
    Get {
        remote: String,
        local_file: String,
        #[arg(long)]
        decrypt: bool,
        #[arg(
            long = "password-file",
            requires = "decrypt",
            help = "Read decryption password from a private file; requires --decrypt"
        )]
        password: Option<String>,
        #[arg(long)]
        range: Option<String>,
    },
    #[command(visible_alias = "stat")]
    Head { remote: String },
    #[command(visible_alias = "rm")]
    Delete { remote: String },
    List {
        bucket: String,
        #[arg(default_value = "")]
        prefix: String,
    },
}

// A private build must stay isolated even before a policy is installed.
// The ordinary build also refuses S3 when a private profile is selected.
fn legacy_storage(command: &Commands) -> bool {
    match command {
        Commands::Storage { command } => match command {
            #[cfg(feature = "private-storage")]
            StorageCommands::Private(_) => false,
            _ => true,
        },
        Commands::Profile {
            command:
                ProfileCommands::Create {
                    s3_endpoint,
                    bucket,
                    ..
                }
                | ProfileCommands::Set {
                    s3_endpoint,
                    bucket,
                    ..
                },
        } => s3_endpoint.is_some() || bucket.is_some(),
        Commands::S3 { .. }
        | Commands::Bucket { .. }
        | Commands::Object { .. }
        | Commands::UploadFile { .. }
        | Commands::DownloadFile { .. }
        | Commands::UploadDirectory { .. }
        | Commands::DownloadDirectory { .. }
        | Commands::Sync { .. }
        | Commands::Init { .. } => true,
        _ => false,
    }
}

pub async fn run(mut cli: Cli) -> Result<()> {
    let selected = [
        "PIPE_STORAGE_POLICY",
        "PIPE_STORAGE_HOME",
        "PIPE_STORAGE_PASSPHRASE_FILE",
        "PIPE_STORAGE_RELAY_ONLY",
    ]
    .iter()
    .any(|name| std::env::var_os(name).is_some());
    if (cfg!(feature = "private-storage") || selected) && legacy_storage(&cli.command) {
        anyhow::bail!("legacy storage is on hold for private profiles. Use a private-storage build and pipe storage login");
    }
    #[cfg(all(feature = "p2p-lab", unix, not(feature = "private-storage")))]
    if let Commands::Storage {
        command: StorageCommands::Native(command),
    } = &cli.command
    {
        return pipe_storage::client::run(command).await;
    }
    output::configure(cli.output, cli.no_input, cli.show_secret);
    cli.json |= matches!(cli.output, Some(output::Mode::Json | output::Mode::Jsonl));
    if destructive(&cli.command) && !cli.yes {
        output::require_input()?;
        eprint!("This command deletes a resource or submits a payment. Type yes to continue: ");
        use std::io::Write;
        std::io::stderr().flush()?;
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        anyhow::ensure!(answer.trim() == "yes", "command cancelled");
    }

    #[cfg(feature = "private-storage")]
    if let Commands::Node { command } = &cli.command {
        return Box::pin(crate::private_storage::node(command)).await;
    }
    match &cli.command {
        Commands::Profile { command } => return profile_command(&cli, command).await,
        Commands::Config { command } => return config_command(&cli, command),
        _ => {}
    }
    // Privacy Ring commands are strictly isolated: never load Pipe profiles, tokens, or OS keyring.
    if let Commands::Privacy { command } = cli.command {
        return Box::pin(crate::privacy::run(command, cli.json)).await;
    }
    // Public BitTorrent, Inference (except `link`), and `pipe models pull` never require Pipe login.
    if matches!(
        &cli.command,
        Commands::Bt { .. }
            | Commands::Models {
                command: crate::models::Commands::Pull(_),
            }
    ) || matches!(&cli.command, Commands::Inference { command } if crate::inference::is_public(command))
    {
        let api_url_explicit = cli.control_api_url.is_some() || cli.profile.is_some();
        let api_url = crate::bt::resolve_api_url(
            cli.control_api_url.as_deref(),
            cli.config.as_deref(),
            cli.profile.as_deref(),
        );
        return match cli.command {
            Commands::Bt { command } => {
                Box::pin(crate::bt::run(
                    command,
                    api_url,
                    api_url_explicit,
                    cli.config.as_deref(),
                    cli.profile.as_deref(),
                    cli.json,
                ))
                .await
            }
            Commands::Inference { command } => {
                Box::pin(crate::inference::run_public(command, api_url, cli.json)).await
            }
            Commands::Models {
                command: crate::models::Commands::Pull(args),
            } => {
                Box::pin(crate::bt::run_pull(
                    *args,
                    api_url,
                    cli.config.as_deref(),
                    cli.profile.as_deref(),
                    cli.json,
                ))
                .await
            }
            _ => unreachable!(),
        };
    }
    let (mut store, name, profile) = context(&cli)?;
    let mut client = ControlClient::new(
        profile.clone(),
        format!("{}:{}", store.path.display(), name),
    )?;
    client.if_match = cli.if_match;
    client.if_none_match = cli.if_none_match;
    client.progress = !cli.json;
    let _command_lock = client.secrets.command_lock()?;
    match cli.command {
        #[cfg(feature = "private-storage")]
        Commands::Node { .. } => unreachable!("node dispatch precedes customer login"),
        Commands::Credentials { command } => {
            crate::platform::credentials(&client, command, cli.json).await
        }
        Commands::Context => output::print(&client.get("/v1/cli/context").await?, cli.json),
        Commands::Doctor { export } => {
            crate::doctor::run(&client, export.as_deref(), cli.json).await
        }
        Commands::Api { command } => crate::platform::api(&client, command, cli.json).await,
        Commands::Kv { command } => crate::platform::kv(&client, command, cli.json).await,
        Commands::Durable { command } => crate::platform::durable(&client, command, cli.json).await,
        Commands::Hosting { command } => crate::platform::hosting(&client, command, cli.json).await,
        Commands::Programs { command } => crate::programs::run(&client, command, cli.json).await,
        Commands::Models { command } => crate::platform::models(&client, command, cli.json).await,
        Commands::Storage { command } => match command {
            #[cfg(feature = "private-storage")]
            StorageCommands::Private(command) => {
                Box::pin(crate::private_storage::customer(client, command, cli.json)).await
            }
            #[cfg(all(feature = "p2p-lab", unix, not(feature = "private-storage")))]
            StorageCommands::Native(_) => unreachable!("handled before profile access"),
            StorageCommands::Workspace(command) => {
                crate::storage_workspace::run(&client, command, cli.json, &mut store, &name).await
            }
            StorageCommands::Setup(args) => {
                let (_, selected) = store.profile(Some(&name))?;
                setup_s3_credential(
                    &client,
                    &name,
                    &selected,
                    args,
                    cli.json,
                    false,
                    Some(&mut store),
                )
                .await
            }
            StorageCommands::Bucket { command } => {
                bucket_command(&client, &mut store, &name, &profile, command, cli.json).await
            }
            StorageCommands::Object { command } => {
                object_command(&client, &store, &name, &profile, command, cli.json).await
            }
            StorageCommands::S3 { command } => {
                s3_command(&client, &mut store, &name, command, cli.json).await
            }
        },
        Commands::Auth { command } => auth_command(&client, command, cli.json).await,
        Commands::Login {
            scope,
            no_browser,
            wallet,
            legacy_wallet,
            device_label,
        } => {
            auth_command(
                &client,
                AuthCommands::Login {
                    scope,
                    no_browser,
                    wallet,
                    legacy_wallet,
                    device_label,
                },
                cli.json,
            )
            .await
        }
        Commands::Init {
            scope,
            no_browser,
            wallet,
            legacy_wallet,
            device_label,
        } => {
            init_command(
                &client,
                &mut store,
                &name,
                AuthCommands::Login {
                    scope,
                    no_browser,
                    wallet,
                    legacy_wallet,
                    device_label,
                },
                cli.json,
            )
            .await
        }
        Commands::Logout => auth_command(&client, AuthCommands::Logout, cli.json).await,
        Commands::Whoami => output::print(&client.get("/v1/cli/context").await?, cli.json),
        Commands::Account { command: None } => {
            output::print(&account::account(&client).await?, cli.json)
        }
        Commands::Account {
            command: Some(command),
        } => crate::customer::account(&client, command, cli.json).await,
        Commands::Org { command } => crate::customer::org(&client, command, cli.json).await,
        Commands::Billing { command } => crate::customer::billing(&client, command, cli.json).await,
        Commands::Pricing => {
            crate::platform::api(
                &client,
                crate::platform::ApiCommands::Call {
                    operation: "getStoragePricing".into(),
                    paths: vec![],
                    query: vec![],
                },
                cli.json,
            )
            .await
        }
        Commands::Credits => {
            let value = account::account(&client).await?;
            let payment_config = payments::config(&client).await?;
            let simplified = json!({"owner_wallet":value["owner_wallet"],"identities":value["identities"],"payments":value["payments"],"payment_config":payment_config});
            output::print(&simplified, cli.json)
        }
        Commands::Usage { from, to } => {
            output::print(&account::usage(&client, from, to).await?, cli.json)
        }
        Commands::Payments { command } => payment_command(&client, command, cli.json).await,
        Commands::S3 { command } => s3_command(&client, &mut store, &name, command, cli.json).await,
        Commands::Bucket { command } => {
            bucket_command(&client, &mut store, &name, &profile, command, cli.json).await
        }
        Commands::Object { command } => {
            object_command(&client, &store, &name, &profile, command, cli.json).await
        }
        Commands::UploadFile {
            local_file,
            destination,
            encrypt,
            password,
            upload_id,
        } => {
            put_file_command(
                &client,
                &store,
                &name,
                &profile,
                &local_file,
                &destination,
                encrypt,
                password.as_deref(),
                upload_id.as_deref(),
                cli.json,
            )
            .await
        }
        Commands::DownloadFile {
            remote,
            local_file,
            decrypt,
            password,
            range,
        } => {
            get_file_command(
                &client,
                &store,
                &name,
                &profile,
                &remote,
                &local_file,
                decrypt,
                password.as_deref(),
                range.as_deref(),
                cli.json,
            )
            .await
        }
        Commands::UploadDirectory {
            local_directory,
            bucket,
            prefix,
        } => {
            let s3 = s3_client(
                &client,
                &store,
                &name,
                &profile,
                S3Access::Write,
                Some(&bucket),
            )
            .await?;
            let count =
                sync::upload_directory(&s3, Path::new(&local_directory), &bucket, &prefix).await?;
            output::print(
                &json!({"uploaded":count,"bucket":bucket,"prefix":prefix}),
                cli.json,
            )
        }
        Commands::DownloadDirectory {
            bucket,
            prefix,
            local_directory,
        } => {
            let s3 = s3_client(
                &client,
                &store,
                &name,
                &profile,
                S3Access::ReadOnly,
                Some(&bucket),
            )
            .await?;
            let count =
                sync::download_directory(&s3, &bucket, &prefix, Path::new(&local_directory))
                    .await?;
            output::print(
                &json!({"downloaded":count,"bucket":bucket,"prefix":prefix}),
                cli.json,
            )
        }
        Commands::Sync {
            source,
            destination,
        } => {
            sync_command(
                &client,
                &store,
                &name,
                &profile,
                &source,
                &destination,
                cli.json,
            )
            .await
        }
        Commands::Inference {
            command: crate::inference::Commands::Link(args),
        } => crate::inference::run_link(&client, args, cli.json).await,
        Commands::Profile { .. }
        | Commands::Config { .. }
        | Commands::Bt { .. }
        | Commands::Privacy { .. }
        | Commands::Inference { .. } => unreachable!(),
    }
}

fn context(cli: &Cli) -> Result<(ConfigStore, String, Profile)> {
    let store = ConfigStore::load(cli.config.as_deref())?;
    let (name, mut profile) = store.profile(cli.profile.as_deref())?;
    if let Some(url) = &cli.control_api_url {
        profile.control_api_url = url.clone();
        profile.validate()?;
    }
    Ok((store, name, profile))
}

async fn auth_command(
    client: &ControlClient,
    command: AuthCommands,
    json_output: bool,
) -> Result<()> {
    match command {
        AuthCommands::Browser {
            device_label,
            scope,
            no_browser,
        } => output::print(
            &crate::device::login(client, &device_label, &scope, no_browser).await?,
            json_output,
        ),
        AuthCommands::Login {
            wallet,
            legacy_wallet,
            device_label,
            scope,
            no_browser,
        } => {
            let result = login_value(
                client,
                AuthCommands::Login {
                    wallet,
                    legacy_wallet,
                    device_label,
                    scope,
                    no_browser,
                },
            )
            .await?;
            output::print(&result, json_output)
        }
        AuthCommands::Logout => output::print(&client.logout().await?, json_output),
        AuthCommands::Status => {
            let session = client.session()?;
            let automation = std::env::var_os("PIPE_CLI_TOKEN").is_some();
            let value = if let Some(session) = session {
                json!({
                    "authenticated": true,
                    "credential_kind": if session.access_token.starts_with("pcli_a_") { "platform_session" } else { "website_session" },
                    "owner_wallet": session.owner_wallet,
                    "account_id": session.account_id,
                    "session_id": session.session_id,
                    "scope": session.scope,
                    "expires_in": session.expires_in,
                    "refresh_expires_in": session.refresh_expires_in,
                })
            } else {
                json!({
                    "authenticated": automation,
                    "credential_kind": if automation { "automation" } else { "none" },
                })
            };
            output::print(&value, json_output)
        }
        AuthCommands::Sessions { revoke } => {
            let value = if let Some(id) = revoke {
                client
                    .delete(&format!("{}/sessions/{id}", client.auth_base()?))
                    .await?
            } else {
                client
                    .get(&format!("{}/sessions", client.auth_base()?))
                    .await?
            };
            output::print(&value, json_output)
        }
    }
}

async fn login_value(client: &ControlClient, command: AuthCommands) -> Result<Value> {
    let AuthCommands::Login {
        wallet,
        legacy_wallet,
        device_label,
        scope,
        no_browser,
    } = command
    else {
        unreachable!("login_value only accepts AuthCommands::Login")
    };
    if let Some(wallet) = wallet {
        if legacy_wallet {
            return client.login(Some(&wallet), device_label.as_deref()).await;
        }
        return crate::wallet_auth::login(
            client,
            &wallet,
            device_label.as_deref().unwrap_or("Pipe CLI"),
            &scope,
        )
        .await;
    }
    crate::device::login(
        client,
        device_label.as_deref().unwrap_or("Pipe CLI"),
        &scope,
        no_browser,
    )
    .await
}

async fn init_command(
    client: &ControlClient,
    store: &mut ConfigStore,
    profile_name: &str,
    login: AuthCommands,
    json_output: bool,
) -> Result<()> {
    let login_result = login_value(client, login).await?;
    let storage = account::endpoint(client).await?;
    let profile = store
        .file
        .profiles
        .get_mut(profile_name)
        .ok_or_else(|| anyhow!("profile '{profile_name}' does not exist"))?;
    profile.control_api_url = client.profile.control_api_url.clone();
    if let Some(endpoint) = storage.get("endpoint").and_then(Value::as_str) {
        profile.s3_endpoint = Some(endpoint.to_owned());
    }
    if let Some(region) = storage.get("region").and_then(Value::as_str) {
        profile.region = region.to_owned();
    }
    profile.validate()?;
    store.save()?;
    output::print(
        &json!({
            "initialized": true,
            "profile": profile_name,
            "login": login_result,
            "storage": storage,
        }),
        json_output,
    )
}

async fn payment_command(
    client: &ControlClient,
    command: PaymentCommands,
    json_output: bool,
) -> Result<()> {
    match command {
        PaymentCommands::Config => output::print(&payments::config(client).await?, json_output),
        PaymentCommands::CreateX402 {
            amount,
            idempotency_key,
        } => output::print(
            &payments::create_x402(client, parse_usdc(&amount)?, idempotency_key).await?,
            json_output,
        ),
        PaymentCommands::SubmitX402 {
            invoice_id,
            payload_file,
        } => output::print(
            &payments::submit_x402(client, &invoice_id, Path::new(&payload_file)).await?,
            json_output,
        ),
        PaymentCommands::Pay { invoice_id } => {
            output::print(&payments::pay(client, &invoice_id).await?, json_output)
        }
        PaymentCommands::Create {
            amount,
            payer,
            idempotency_key,
        } => {
            let atoms = parse_usdc(&amount)?;
            output::print(
                &payments::create(client, atoms, payer.as_deref(), idempotency_key).await?,
                json_output,
            )
        }
        PaymentCommands::Status { invoice_id } => {
            output::print(&payments::status(client, &invoice_id).await?, json_output)
        }
        PaymentCommands::Submit {
            invoice_id,
            transaction,
            signature,
        } => output::print(
            &payments::submit(
                client,
                &invoice_id,
                transaction.as_deref(),
                signature.as_deref(),
            )
            .await?,
            json_output,
        ),
    }
}

async fn s3_command(
    client: &ControlClient,
    store: &mut ConfigStore,
    name: &str,
    command: S3Commands,
    json_output: bool,
) -> Result<()> {
    if !matches!(
        &command,
        S3Commands::Endpoint
            | S3Commands::Credential { .. }
            | S3Commands::Setup(_)
            | S3Commands::List { .. }
    ) {
        ensure_s3_endpoint(client, store, name).await?;
    }
    match command {
        S3Commands::Setup(args) => {
            let (_, profile) = store.profile(Some(name))?;
            setup_s3_credential(
                client,
                name,
                &profile,
                args,
                json_output,
                false,
                Some(store),
            )
            .await
        }
        S3Commands::List { location, options } => {
            if let Some(location) = location.filter(|value| value != "s3://") {
                // Unlike cp/sync, ls has no local-path ambiguity: a bare name
                // is a bucket, independent of the profile's default bucket.
                let remote = format!(
                    "s3://{}",
                    location.strip_prefix("s3://").unwrap_or(&location)
                );
                let (_, profile) = store.profile(Some(name))?;
                let (bucket, prefix) = remote_prefix(&profile, &remote)?;
                ensure_s3_endpoint(client, store, name).await?;
                let (_, profile) = store.profile(Some(name))?;
                let s3 = s3_client(
                    client,
                    store,
                    name,
                    &profile,
                    S3Access::ReadOnly,
                    Some(&bucket),
                )
                .await?;
                crate::s3_listing::objects(&s3, &bucket, &prefix, &options, json_output)
                    .await
                    .map_err(|error| explain_s3_bucket_error(error, &bucket))
            } else {
                let (_, profile) = store.profile(Some(name))?;
                bucket_command(
                    client,
                    store,
                    name,
                    &profile,
                    BucketCommands::List,
                    json_output,
                )
                .await
            }
        }
        S3Commands::Copy {
            source,
            destination,
            recursive,
        } => {
            let (_, profile) = store.profile(Some(name))?;
            s3_copy_command(
                client,
                store,
                name,
                &profile,
                &source,
                &destination,
                recursive,
                json_output,
            )
            .await
        }
        S3Commands::Sync {
            source,
            destination,
        } => {
            let (_, profile) = store.profile(Some(name))?;
            sync_command(
                client,
                store,
                name,
                &profile,
                &source,
                &destination,
                json_output,
            )
            .await
        }
        S3Commands::Remove { remote, recursive } => {
            let (_, profile) = store.profile(Some(name))?;
            s3_remove_command(
                client,
                store,
                name,
                &profile,
                &remote,
                recursive,
                json_output,
            )
            .await
        }
        S3Commands::MakeBucket { bucket } => {
            let (_, profile) = store.profile(Some(name))?;
            bucket_command(
                client,
                store,
                name,
                &profile,
                BucketCommands::Create { bucket },
                json_output,
            )
            .await
        }
        S3Commands::RemoveBucket { bucket } => {
            let (_, profile) = store.profile(Some(name))?;
            bucket_command(
                client,
                store,
                name,
                &profile,
                BucketCommands::Delete { bucket },
                json_output,
            )
            .await
        }
        S3Commands::Head { remote } => {
            let (_, profile) = store.profile(Some(name))?;
            let location = remote.strip_prefix("s3://").unwrap_or(&remote);
            if location
                .split_once('/')
                .is_some_and(|(_, key)| !key.is_empty())
            {
                object_command(
                    client,
                    store,
                    name,
                    &profile,
                    ObjectCommands::Head { remote },
                    json_output,
                )
                .await
            } else {
                bucket_command(
                    client,
                    store,
                    name,
                    &profile,
                    BucketCommands::Head { bucket: remote },
                    json_output,
                )
                .await
            }
        }
        S3Commands::Multipart { command } => {
            let (_, profile) = store.profile(Some(name))?;
            let (access, bucket_hint) = match &command {
                MultipartCommands::List { bucket } => (S3Access::ReadOnly, Some(bucket.clone())),
                MultipartCommands::Parts { remote, .. } => {
                    let (bucket, _) = remote_location(&profile, remote)?;
                    (S3Access::ReadOnly, Some(bucket))
                }
                MultipartCommands::Complete { remote, .. }
                | MultipartCommands::Abort { remote, .. } => {
                    let (bucket, _) = remote_location(&profile, remote)?;
                    (S3Access::Write, Some(bucket))
                }
            };
            let s3 = s3_client(
                client,
                store,
                name,
                &profile,
                access,
                bucket_hint.as_deref(),
            )
            .await?;
            match command {
                MultipartCommands::List { bucket } => {
                    output::print(&s3.list_multipart_uploads(&bucket).await?, json_output)
                }
                MultipartCommands::Parts { remote, upload_id } => {
                    let (bucket, key) = remote_location(&profile, &remote)?;
                    output::print(
                        &s3.list_parts(&bucket, &key, &upload_id).await?,
                        json_output,
                    )
                }
                MultipartCommands::Complete { remote, upload_id } => {
                    let (bucket, key) = remote_location(&profile, &remote)?;
                    let parts = s3.list_parts(&bucket, &key, &upload_id).await?;
                    s3.complete_multipart_upload(&bucket, &key, &upload_id, &parts)
                        .await?;
                    output::print(
                        &json!({"completed":true,"upload_id":upload_id}),
                        json_output,
                    )
                }
                MultipartCommands::Abort { remote, upload_id } => {
                    let (bucket, key) = remote_location(&profile, &remote)?;
                    s3.abort_multipart_upload(&bucket, &key, &upload_id).await?;
                    output::print(&json!({"aborted":true,"upload_id":upload_id}), json_output)
                }
            }
        }
        S3Commands::Endpoint => {
            let mut value = account::endpoint(client).await?;
            if let Some(endpoint) = value.get("endpoint").and_then(Value::as_str) {
                if let Some(profile) = store.file.profiles.get_mut(name) {
                    profile.s3_endpoint = Some(endpoint.to_owned());
                    if let Some(region) = value.get("region").and_then(Value::as_str) {
                        profile.region = region.to_owned();
                    }
                    profile.validate()?;
                    store.save()?;
                    value["configured"] = json!(true);
                }
            }
            output::print(&value, json_output)
        }
        S3Commands::Credential { command } => match command {
            CredentialCommands::Import { access_key_id } => {
                validate_access_key(&access_key_id)?;
                output::require_input()?;
                let secret =
                    zeroize::Zeroizing::new(rpassword::prompt_password("S3 secret access key: ")?);
                if secret.is_empty() {
                    return Err(anyhow!("S3 secret cannot be empty"));
                }
                client.save_active_s3_credential(&access_key_id, &secret)?;
                output::print(
                    &json!({"access_key_id":access_key_id,"imported":true}),
                    json_output,
                )
            }
            CredentialCommands::Use { access_key_id } => {
                validate_access_key(&access_key_id)?;
                let secret = client.s3_secret(&access_key_id)?;
                client.save_active_s3_credential(&access_key_id, &secret)?;
                output::print(
                    &json!({"access_key_id":access_key_id,"active":true}),
                    json_output,
                )
            }
            CredentialCommands::Rotate { access_key_id } => {
                rotate_credential(client, &access_key_id, json_output).await
            }
            CredentialCommands::List => {
                output::print(&account::credentials(client).await?, json_output)
            }
            CredentialCommands::Revoke { access_key_id } => {
                validate_access_key(&access_key_id)?;
                let value = account::revoke_credential(client, &access_key_id).await?;
                client.delete_s3_credential(&access_key_id)?;
                output::print(&value, json_output)
            }
            CredentialCommands::Create {
                wallet,
                label,
                buckets,
                prefix,
                mut permissions,
                expires_at,
            } => {
                let wallet = match wallet {
                    Some(wallet) => wallet,
                    None => client.current_wallet()?,
                };
                if permissions.is_empty() {
                    permissions = vec!["read".into(), "write".into(), "list".into()];
                }
                let value = account::create_credential(
                    client,
                    &wallet,
                    &label,
                    &buckets,
                    &prefix,
                    &permissions,
                    expires_at,
                )
                .await?;
                store_credential(client, &value)?;
                output::print_credential(&value, json_output)
            }
        },
    }
}

#[allow(clippy::too_many_arguments)]
async fn s3_copy_command(
    client: &ControlClient,
    store: &ConfigStore,
    name: &str,
    profile: &Profile,
    source: &str,
    destination: &str,
    recursive: bool,
    json_output: bool,
) -> Result<()> {
    let source_path = Path::new(source);
    let source_is_local = source_path.exists();
    let destination_is_remote = looks_like_remote(destination);
    let source_is_remote = looks_like_remote(source);
    anyhow::ensure!(
        source_is_local != source_is_remote,
        "copy requires one local path and one S3 location; use s3://bucket/key for clarity"
    );

    if source_is_local {
        anyhow::ensure!(
            destination_is_remote,
            "copy destination must be an S3 location; use s3://bucket/key for clarity"
        );
        if source_path.is_dir() {
            anyhow::ensure!(recursive, "copying a directory requires --recursive");
            let destination = remote_prefix(profile, destination)?;
            let s3 = s3_client(
                client,
                store,
                name,
                profile,
                S3Access::Write,
                Some(&destination.0),
            )
            .await?;
            let count =
                sync::upload_directory(&s3, source_path, &destination.0, &destination.1).await?;
            output::print(
                &json!({"uploaded":count,"bucket":destination.0,"prefix":destination.1}),
                json_output,
            )
        } else {
            anyhow::ensure!(
                source_path.is_file(),
                "copy source must be a regular file or directory"
            );
            let destination = remote_copy_destination(
                profile,
                destination,
                source_path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .ok_or_else(|| anyhow!("copy source must have a valid filename"))?,
            )?;
            let destination = destination_string(destination.0, destination.1);
            put_file_command(
                client,
                store,
                name,
                profile,
                source,
                &destination,
                false,
                None,
                None,
                json_output,
            )
            .await
        }
    } else {
        anyhow::ensure!(
            !destination.starts_with("s3://"),
            "copy requires one local path and one S3 location"
        );
        if recursive {
            let (bucket, prefix) = remote_prefix(profile, source)?;
            let s3 = s3_client(
                client,
                store,
                name,
                profile,
                S3Access::ReadOnly,
                Some(&bucket),
            )
            .await?;
            let count =
                sync::download_directory(&s3, &bucket, &prefix, Path::new(destination)).await?;
            output::print(
                &json!({"downloaded":count,"bucket":bucket,"prefix":prefix}),
                json_output,
            )
        } else {
            let output_path = if Path::new(destination).is_dir() {
                let (_, key) = remote_location(profile, source)?;
                let filename = Path::new(&key)
                    .file_name()
                    .ok_or_else(|| anyhow!("S3 object has no filename"))?;
                Path::new(destination).join(filename)
            } else {
                PathBuf::from(destination)
            };
            get_file_command(
                client,
                store,
                name,
                profile,
                source,
                output_path
                    .to_str()
                    .ok_or_else(|| anyhow!("destination path is not valid UTF-8"))?,
                false,
                None,
                None,
                json_output,
            )
            .await
        }
    }
}

async fn s3_remove_command(
    client: &ControlClient,
    store: &ConfigStore,
    name: &str,
    profile: &Profile,
    remote: &str,
    recursive: bool,
    json_output: bool,
) -> Result<()> {
    if recursive {
        let (bucket, prefix) = remote_prefix(profile, remote)?;
        let s3 = s3_client(client, store, name, profile, S3Access::Write, Some(&bucket)).await?;
        let objects = s3.list_all_objects(&bucket, Some(&prefix)).await?;
        for object in &objects {
            s3.delete_object(&bucket, &object.key).await?;
        }
        output::print(
            &json!({"bucket":bucket,"prefix":prefix,"deleted":objects.len()}),
            json_output,
        )
    } else {
        let (bucket, key) = remote_location(profile, remote)?;
        let s3 = s3_client(client, store, name, profile, S3Access::Write, Some(&bucket)).await?;
        s3.delete_object(&bucket, &key).await?;
        output::print(
            &json!({"bucket":bucket,"key":key,"deleted":true}),
            json_output,
        )
    }
}

fn looks_like_remote(value: &str) -> bool {
    if let Some(value) = value.strip_prefix("s3://") {
        let bucket = value.split('/').next().unwrap_or_default();
        return (3..=63).contains(&bucket.len());
    }
    let value = value.strip_prefix("s3://").unwrap_or(value);
    let Some((bucket, key)) = value.split_once('/') else {
        return false;
    };
    !key.is_empty() && (3..=63).contains(&bucket.len()) && !Path::new(value).exists()
}

fn destination_string(bucket: String, key: String) -> String {
    format!("s3://{bucket}/{key}")
}

/// Resolve the familiar copy-to-bucket spelling. A destination with
/// no object key, or with a trailing slash, is a prefix and receives the
/// source filename. A non-trailing key remains an explicit object name.
fn remote_copy_destination(
    profile: &Profile,
    value: &str,
    source_filename: &str,
) -> Result<(String, String)> {
    let (bucket, key) = remote_prefix(profile, value)?;
    if key.is_empty() || key.ends_with('/') {
        return Ok((bucket, format!("{key}{source_filename}")));
    }
    Ok((bucket, key))
}

async fn bucket_command(
    client: &ControlClient,
    store: &mut ConfigStore,
    name: &str,
    profile: &Profile,
    command: BucketCommands,
    json_output: bool,
) -> Result<()> {
    let command = match command {
        BucketCommands::Create { bucket } => BucketCommands::Create {
            bucket: normalize_bucket_name(&bucket)?,
        },
        BucketCommands::Head { bucket } => BucketCommands::Head {
            bucket: normalize_bucket_name(&bucket)?,
        },
        BucketCommands::Delete { bucket } => BucketCommands::Delete {
            bucket: normalize_bucket_name(&bucket)?,
        },
        BucketCommands::List => BucketCommands::List,
    };
    if matches!(&command, BucketCommands::List) {
        // The public S3 gateway deliberately does not implement the global
        // ListBuckets wire operation. Resolve the account-owned inventory from
        // the control plane instead, so a logged-in user can see every bucket
        // without first choosing one or creating a bucket-scoped key.
        match account::storage_buckets(client).await {
            Ok(value) if value["available"].as_bool().unwrap_or(true) => {
                return crate::s3_listing::buckets(&value, json_output);
            }
            Ok(_) => {}
            Err(error)
                if error
                    .downcast_ref::<crate::error::ApiError>()
                    .is_some_and(|api| {
                        matches!(
                            api.status,
                            reqwest::StatusCode::NOT_FOUND
                                | reqwest::StatusCode::SERVICE_UNAVAILABLE
                        )
                    })
                    && !platform_cli_auth(client)? => {}
            Err(error) => return Err(error),
        }
    }
    let list_bucket = if matches!(&command, BucketCommands::List) && profile.bucket.is_none() {
        if client.active_s3_access_key()?.is_some() {
            Some(active_s3_bucket(client).await?)
        } else {
            None
        }
    } else {
        profile.bucket.clone()
    };
    let (access, bucket_hint) = match &command {
        BucketCommands::Create { bucket } | BucketCommands::Delete { bucket } => {
            (S3Access::Write, Some(bucket.as_str()))
        }
        BucketCommands::Head { bucket } => (S3Access::ReadOnly, Some(bucket.as_str())),
        BucketCommands::List => (S3Access::ReadOnly, list_bucket.as_deref()),
    };
    let s3 = s3_client(client, store, name, profile, access, bucket_hint).await?;
    match command {
        BucketCommands::Create { bucket } => {
            s3.create_bucket(&bucket).await?;
            output::print(&json!({"bucket":bucket,"created":true}), json_output)
        }
        BucketCommands::Head { bucket } => {
            s3.head_bucket(&bucket)
                .await
                .map_err(|error| explain_s3_bucket_error(error, &bucket))?;
            output::print(&json!({"bucket":bucket,"exists":true}), json_output)
        }
        BucketCommands::Delete { bucket } => {
            s3.delete_bucket(&bucket).await?;
            output::print(&json!({"bucket":bucket,"deleted":true}), json_output)
        }
        BucketCommands::List => {
            let bucket = list_bucket.ok_or_else(|| {
                anyhow!(
                    "Pipe's gateway does not support ListBuckets; specify a bucket or configure profile.bucket"
                )
            })?;
            s3.head_bucket(&bucket)
                .await
                .map_err(|error| explain_s3_bucket_error(error, &bucket))?;
            if profile.bucket.is_none() {
                save_s3_profile_defaults(store, name, &bucket, None)?;
            }
            crate::s3_listing::buckets(&json!({"items":[bucket]}), json_output)
        }
    }
}

fn platform_cli_auth(client: &ControlClient) -> Result<bool> {
    if std::env::var_os("PIPE_CLI_TOKEN").is_some() {
        return Ok(true);
    }
    Ok(client
        .session()?
        .is_some_and(|session| session.access_token.starts_with("pcli_a_")))
}

fn explain_s3_bucket_error(error: anyhow::Error, bucket: &str) -> anyhow::Error {
    let Some(s3) = error.downcast_ref::<crate::s3::S3Error>() else {
        return error;
    };
    if s3.status == reqwest::StatusCode::NOT_FOUND {
        return anyhow!(
            "bucket '{bucket}' was not found at the configured S3 gateway; check `pipe profile show`, use an existing bucket, or create it with `pipe s3 mb {bucket}` ({s3})"
        );
    }
    if s3.status == reqwest::StatusCode::FORBIDDEN {
        return anyhow!(
            "access to bucket '{bucket}' was denied by the configured S3 gateway; check the credential bucket scope and run `pipe s3 setup --write --bucket {bucket}` if this bucket should be writable ({s3})"
        );
    }
    error
}

async fn active_s3_bucket(client: &ControlClient) -> Result<String> {
    let access_key = client
        .active_s3_access_key()?
        .ok_or_else(|| anyhow!("no active S3 credential"))?;
    let credentials = account::credentials(client).await?;
    specific_s3_bucket(&credentials, &access_key)
}

fn specific_s3_bucket(credentials: &Value, access_key: &str) -> Result<String> {
    let item = credentials["items"]
        .as_array()
        .and_then(|items| {
            items
                .iter()
                .find(|item| item["access_key_id"] == access_key && item["revoked_at"].is_null())
        })
        .ok_or_else(|| {
            anyhow!("the active S3 credential is no longer listed; create a new credential")
        })?;
    let buckets = item["buckets"]
        .as_array()
        .ok_or_else(|| anyhow!("the active S3 credential omitted its bucket scope"))?;
    let bucket = buckets
        .iter()
        .filter_map(Value::as_str)
        .find(|bucket| *bucket != "*")
        .ok_or_else(|| {
            anyhow!("the active S3 credential has no specific bucket; specify s3://BUCKET/")
        })?;
    if buckets
        .iter()
        .filter_map(Value::as_str)
        .any(|value| value != bucket)
    {
        return Err(anyhow!(
            "the active S3 credential covers multiple buckets; specify s3://BUCKET/"
        ));
    }
    Ok(bucket.to_owned())
}

async fn object_command(
    client: &ControlClient,
    store: &ConfigStore,
    name: &str,
    profile: &Profile,
    command: ObjectCommands,
    json_output: bool,
) -> Result<()> {
    match command {
        ObjectCommands::Put {
            local_file,
            destination,
            encrypt,
            password,
            upload_id,
        } => {
            put_file_command(
                client,
                store,
                name,
                profile,
                &local_file,
                &destination,
                encrypt,
                password.as_deref(),
                upload_id.as_deref(),
                json_output,
            )
            .await
        }
        ObjectCommands::Get {
            remote,
            local_file,
            decrypt,
            password,
            range,
        } => {
            get_file_command(
                client,
                store,
                name,
                profile,
                &remote,
                &local_file,
                decrypt,
                password.as_deref(),
                range.as_deref(),
                json_output,
            )
            .await
        }
        ObjectCommands::Head { remote } => {
            let (bucket, key) = remote_location(profile, &remote)?;
            let s3 = s3_client(
                client,
                store,
                name,
                profile,
                S3Access::ReadOnly,
                Some(&bucket),
            )
            .await?;
            output::print(&s3.head_object(&bucket, &key).await?, json_output)
        }
        ObjectCommands::Delete { remote } => {
            let (bucket, key) = remote_location(profile, &remote)?;
            let s3 =
                s3_client(client, store, name, profile, S3Access::Write, Some(&bucket)).await?;
            s3.delete_object(&bucket, &key).await?;
            output::print(
                &json!({"bucket":bucket,"key":key,"deleted":true}),
                json_output,
            )
        }
        ObjectCommands::List { bucket, prefix } => {
            let s3 = s3_client(
                client,
                store,
                name,
                profile,
                S3Access::ReadOnly,
                Some(&bucket),
            )
            .await?;
            let mut token = None;
            let mut seen = std::collections::HashSet::new();
            loop {
                let (items, next) = s3
                    .list_objects(&bucket, Some(&prefix), token.as_deref())
                    .await
                    .map_err(|error| explain_s3_bucket_error(error, &bucket))?;
                output::print(&json!({"items":items,"next":next}), json_output)?;
                match next {
                    Some(next) if seen.insert(next.clone()) => token = Some(next),
                    Some(_) => return Err(anyhow!("S3 returned a repeated continuation token")),
                    None => break,
                }
            }
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn put_file_command(
    client: &ControlClient,
    store: &ConfigStore,
    name: &str,
    profile: &Profile,
    local: &str,
    destination: &str,
    encrypt: bool,
    password: Option<&str>,
    upload_id: Option<&str>,
    json_output: bool,
) -> Result<()> {
    if password.is_some() && !encrypt {
        return Err(anyhow!(
            "--password-file requires --encrypt; refusing to upload plaintext"
        ));
    }
    let (bucket, key) = remote_location(profile, destination)?;
    let s3 = s3_client(client, store, name, profile, S3Access::Write, Some(&bucket)).await?;
    let mut path = PathBuf::from(local);
    let mut temporary = None;
    if encrypt {
        // Keep the exact randomized ciphertext across interruption and resume.
        let source = std::fs::canonicalize(local)?;
        let identity = crate::sigv4::sha256_hex(
            serde_json::to_string(&(source, &bucket, &key, &profile.s3_endpoint))?.as_bytes(),
        );
        let directory = client.secrets.state_directory().join("encrypted-uploads");
        std::fs::create_dir_all(&directory)?;
        let spool = directory.join(format!("{identity}.enc"));
        let manifest = directory.join(format!("{identity}.json"));
        if upload_id.is_some() {
            let local_hash_path = PathBuf::from(local);
            let digest = tokio::task::spawn_blocking(move || hash_local(&local_hash_path))
                .await
                .map_err(|e| anyhow!("local file hash task failed: {e}"))??;
            let saved: Value =
                serde_json::from_slice(&std::fs::read(&manifest).map_err(|_| {
                    anyhow!(
                        "encrypted resume requires the original ciphertext spool in this profile"
                    )
                })?)?;
            if saved["source_hash"] != digest || !spool.is_file() {
                return Err(anyhow!(
                    "local file changed or encrypted resume spool is missing"
                ));
            }
        } else {
            // Prompt BEFORE hashing & encrypting so a file modified while waiting for password
            // input cannot produce a stale `source_hash` paired with newer ciphertext.
            let password = password_value(password, "Encryption password: ")?;
            let local_enc_path = PathBuf::from(local);
            let spool_enc_path = spool.clone();
            let digest = tokio::task::spawn_blocking(move || -> Result<String> {
                let before = std::fs::metadata(&local_enc_path)?;
                let digest = hash_local(&local_enc_path)?;
                crypto::encrypt_file(&local_enc_path, &spool_enc_path, &password)?;
                let after = std::fs::metadata(&local_enc_path)?;
                if before.len() != after.len() || before.modified().ok() != after.modified().ok() {
                    let _ = std::fs::remove_file(&spool_enc_path);
                    return Err(anyhow!("local file changed while encrypting"));
                }
                Ok(digest)
            })
            .await
            .map_err(|e| anyhow!("encrypt file task failed: {e}"))??;
            if let Err(err) = crate::keyring::atomic_private_write(
                &manifest,
                &serde_json::to_vec(&json!({"source_hash":digest}))?,
            ) {
                let _ = std::fs::remove_file(&spool);
                return Err(err);
            }
        }
        path = spool.clone();
        temporary = Some((spool, manifest));
    }
    let upload_result = s3
        .put_file_resumable(&bucket, &key, &path, None, upload_id)
        .await;
    match &upload_result {
        Ok(_) => {
            if let Some((spool, manifest)) = temporary {
                std::fs::remove_file(spool)?;
                std::fs::remove_file(manifest)?;
            }
        }
        Err(err) => {
            // Clean up non-resumable encrypted spools (small single-PUT failures or failures
            // before a multipart `upload_id` was created) so multi-GiB ciphertext does not leak.
            if upload_id.is_none() {
                if let Some((spool, manifest)) = temporary {
                    let spool_len = std::fs::metadata(&spool).map(|m| m.len()).unwrap_or(0);
                    let resumable = spool_len >= 8 * 1024 * 1024
                        && format!("{err:#}").contains("resume with --upload-id ");
                    if !resumable {
                        let _ = std::fs::remove_file(spool);
                        let _ = std::fs::remove_file(manifest);
                    }
                }
            }
        }
    }
    upload_result.map_err(|error| explain_s3_write_error(error, &bucket))?;
    output::print(
        &json!({"bucket":bucket,"key":key,"uploaded":true}),
        json_output,
    )
}

#[allow(clippy::too_many_arguments)]
async fn get_file_command(
    client: &ControlClient,
    store: &ConfigStore,
    name: &str,
    profile: &Profile,
    remote: &str,
    local: &str,
    decrypt: bool,
    password: Option<&str>,
    range: Option<&str>,
    json_output: bool,
) -> Result<()> {
    if password.is_some() && !decrypt {
        return Err(anyhow!("--password-file requires --decrypt"));
    }
    let (bucket, key) = remote_location(profile, remote)?;
    let s3 = s3_client(
        client,
        store,
        name,
        profile,
        S3Access::ReadOnly,
        Some(&bucket),
    )
    .await?;
    let parsed_range = parse_range(range)?;
    if decrypt && parsed_range.is_some() {
        return Err(anyhow!(
            "local encryption requires a complete object; omit --range when using --decrypt"
        ));
    }
    let target = PathBuf::from(local);
    let mut temporary = None;
    let output_path = if decrypt {
        let stage_dir = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let temp = tempfile::NamedTempFile::new_in(stage_dir)?.into_temp_path();
        let path = temp.to_path_buf();
        temporary = Some(temp);
        path
    } else {
        target.clone()
    };
    let bytes = match s3
        .get_to_file(&bucket, &key, &output_path, parsed_range)
        .await
    {
        Ok(bytes) => bytes,
        Err(error) => {
            if let Some(path) = temporary.as_ref() {
                let _ = std::fs::remove_file(path);
            }
            return Err(error);
        }
    };
    if decrypt {
        let password = password_value(password, "Decryption password: ")?;
        let temp_path = temporary.unwrap();
        let src_dec = temp_path.to_path_buf();
        let dst_dec = target.clone();
        let decrypt_result = tokio::task::spawn_blocking(move || {
            crypto::decrypt_file(&src_dec, &dst_dec, &password)
        })
        .await
        .map_err(|e| anyhow!("decrypt file task failed: {e}"))?;
        let _ = std::fs::remove_file(&temp_path);
        decrypt_result?;
    }
    output::print(
        &json!({"bucket":bucket,"key":key,"path":local,"bytes":bytes,"downloaded":true}),
        json_output,
    )
}

fn password_value(file: Option<&str>, prompt: &str) -> Result<zeroize::Zeroizing<String>> {
    use std::io::Read as _;
    const MAX_PASSWORD_FILE_BYTES: u64 = 4096;
    let value = match file {
        Some(file) => {
            let path = Path::new(file);
            let md = std::fs::symlink_metadata(path)
                .with_context(|| format!("inspect password file {}", path.display()))?;
            if md.file_type().is_symlink() || !md.is_file() {
                return Err(anyhow!(
                    "password file '{}' must be a regular non-symlink file",
                    path.display()
                ));
            }
            if md.len() > MAX_PASSWORD_FILE_BYTES {
                return Err(anyhow!(
                    "password file '{}' exceeds {} byte limit",
                    path.display(),
                    MAX_PASSWORD_FILE_BYTES
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if md.permissions().mode() & 0o077 != 0 {
                    return Err(anyhow!(
                        "password file '{}' permissions must be 0600 (currently {:04o})",
                        path.display(),
                        md.permissions().mode() & 0o777
                    ));
                }
            }
            let handle = std::fs::File::open(path)
                .with_context(|| format!("open password file {}", path.display()))?;
            let fmd = handle.metadata()?;
            if !fmd.is_file() || fmd.len() > MAX_PASSWORD_FILE_BYTES {
                return Err(anyhow!(
                    "password file '{}' must be a regular file within size limit",
                    path.display()
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if fmd.dev() != md.dev() || fmd.ino() != md.ino() {
                    return Err(anyhow!(
                        "password file '{}' changed while opening",
                        path.display()
                    ));
                }
            }
            let mut raw = zeroize::Zeroizing::new(Vec::new());
            handle
                .take(MAX_PASSWORD_FILE_BYTES + 1)
                .read_to_end(&mut raw)?;
            if raw.len() as u64 > MAX_PASSWORD_FILE_BYTES {
                return Err(anyhow!(
                    "password file '{}' exceeds {} byte limit",
                    path.display(),
                    MAX_PASSWORD_FILE_BYTES
                ));
            }
            let text = zeroize::Zeroizing::new(
                String::from_utf8(std::mem::take(&mut *raw))
                    .context("password file must be valid UTF-8")?,
            );
            zeroize::Zeroizing::new(text.trim_end_matches(['\r', '\n']).to_owned())
        }
        None => {
            output::require_input()?;
            zeroize::Zeroizing::new(rpassword::prompt_password(prompt)?)
        }
    };
    if value.is_empty() {
        return Err(anyhow!("password cannot be empty"));
    }
    Ok(value)
}

fn hash_local(path: &Path) -> Result<String> {
    use std::io::Read;
    let mut file = std::fs::File::open(path)?;
    let mut hash = blake3::Hasher::new();
    let mut buffer = vec![0; 64 * 1024];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    Ok(hash.finalize().to_hex().to_string())
}

fn validate_access_key(key: &str) -> Result<()> {
    if key.is_empty()
        || key.len() > 128
        || !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(anyhow!("invalid S3 access key ID"));
    }
    Ok(())
}

fn store_credential(client: &ControlClient, value: &Value) -> Result<()> {
    let access = value["access_key_id"]
        .as_str()
        .ok_or_else(|| anyhow!("credential response omitted access key ID"))?;
    validate_access_key(access)?;
    let secret = value["secret_access_key"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("credential response omitted secret"))?;
    client.save_active_s3_credential(access, secret)
}

async fn rotate_credential(client: &ControlClient, access: &str, json_output: bool) -> Result<()> {
    validate_access_key(access)?;
    let credentials = account::credentials(client).await?;
    let prior = credentials["items"]
        .as_array()
        .and_then(|items| {
            items
                .iter()
                .find(|item| item["access_key_id"] == access && item["revoked_at"].is_null())
        })
        .ok_or_else(|| anyhow!("active S3 credential was not found"))?;
    let wallet = prior["wallet"]
        .as_str()
        .ok_or_else(|| anyhow!("credential wallet missing"))?;
    let buckets: Vec<String> = serde_json::from_value(prior["buckets"].clone())?;
    let permissions: Vec<String> = serde_json::from_value(prior["permissions"].clone())?;
    let mut new = account::create_credential(
        client,
        wallet,
        prior["label"].as_str().unwrap_or("cli"),
        &buckets,
        prior["key_prefix"].as_str().unwrap_or(""),
        &permissions,
        None,
    )
    .await?;
    store_credential(client, &new)?;
    match account::revoke_credential(client, access).await {
        Ok(_) => {
            client.delete_s3_credential(access)?;
            new["previous_revoked"] = json!(true);
        }
        Err(_) => {
            new["previous_revoked"] = json!(false);
            eprintln!("new credential is stored and active; revocation of {access} failed; retry 'pipe s3 credential revoke {access}'");
            output::print_credential(&new, json_output)?;
            return Err(anyhow!(
                "credential rotation requires revocation of the previous key"
            ));
        }
    }
    output::print_credential(&new, json_output)
}

async fn sync_command(
    client: &ControlClient,
    store: &ConfigStore,
    name: &str,
    profile: &Profile,
    source: &str,
    destination: &str,
    json_output: bool,
) -> Result<()> {
    if Path::new(source).is_dir() {
        let (bucket, prefix) = remote_prefix(profile, destination)?;
        let s3 = s3_client(client, store, name, profile, S3Access::Write, Some(&bucket)).await?;
        let count = sync::sync_upload(
            &s3,
            Path::new(source),
            &bucket,
            &prefix,
            client.secrets.state_directory(),
        )
        .await?;
        output::print(&json!({"uploaded":count}), json_output)
    } else {
        if !source.starts_with("s3://") {
            return Err(anyhow!(
                "sync source must be an existing local directory or s3://bucket/prefix"
            ));
        }
        let (bucket, prefix) = remote_prefix(profile, source)?;
        let s3 = s3_client(
            client,
            store,
            name,
            profile,
            S3Access::ReadOnly,
            Some(&bucket),
        )
        .await?;
        let count = sync::sync_download(
            &s3,
            &bucket,
            &prefix,
            Path::new(destination),
            client.secrets.state_directory(),
        )
        .await?;
        output::print(&json!({"downloaded":count}), json_output)
    }
}

async fn s3_client(
    client: &ControlClient,
    _store: &ConfigStore,
    name: &str,
    profile: &Profile,
    access_mode: S3Access,
    bucket_hint: Option<&str>,
) -> Result<S3Client> {
    let configured = match client.active_s3_credential() {
        Ok(value) => value,
        Err(error)
            if matches!(access_mode, S3Access::ReadOnly)
                && error.to_string().starts_with("secret for S3 credential") =>
        {
            None
        }
        Err(error) => return Err(error),
    };
    let (access, secret) = match configured {
        Some(pair) => pair,
        None if matches!(access_mode, S3Access::ReadOnly) => {
            let args = automatic_setup_args(profile, bucket_hint);
            setup_s3_credential(client, name, profile, args, false, true, None).await?;
            client
                .active_s3_credential()?
                .ok_or_else(|| anyhow!("automatic storage setup did not activate a credential"))?
        }
        None => return Err(write_credential_help(profile, bucket_hint)),
    };
    S3Client::from_parts(profile, &access, secret)?
        .with_conditions(client.if_match.clone(), client.if_none_match.clone())
        .map(|s3| {
            s3.with_progress(client.progress)
                .with_state_directory(client.secrets.state_directory().join("uploads"))
        })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum S3Access {
    ReadOnly,
    Write,
}

fn automatic_setup_args(profile: &Profile, _bucket_hint: Option<&str>) -> StorageSetupArgs {
    // Interactive reads use one short-lived wildcard read/list session. The
    // server bounds that wildcard to the authenticated account; no bucket is
    // required on the local profile and explicit write setup remains scoped.
    StorageSetupArgs {
        no_browser: false,
        write: false,
        bucket: None,
        prefix: profile.prefix.clone(),
        wallet: None,
        expires_in: 7 * 24 * 60 * 60,
        label: "pipe-cli-auto".into(),
    }
}

fn write_credential_help(profile: &Profile, bucket_hint: Option<&str>) -> anyhow::Error {
    let bucket = bucket_hint
        .or(profile.bucket.as_deref())
        .map(|value| format!(" --bucket {value}"))
        .unwrap_or_default();
    anyhow!(
        "no active S3 credential; run 'pipe s3 setup --write{bucket}' to explicitly enable storage writes"
    )
}

fn explain_s3_write_error(error: anyhow::Error, bucket: &str) -> anyhow::Error {
    if error.downcast_ref::<crate::s3::MutationUnknown>().is_some() {
        return error;
    }
    let denied = error
        .downcast_ref::<crate::s3::S3Error>()
        .is_some_and(|s3| s3.status == reqwest::StatusCode::FORBIDDEN && s3.code == "AccessDenied");
    if denied {
        error.context(format!("S3 write access is denied for bucket '{bucket}'; check the credential's write permission, bucket and prefix scope. Run `pipe s3 setup --write --bucket {bucket}` to configure write access"))
    } else {
        error
    }
}

async fn setup_s3_credential(
    client: &ControlClient,
    name: &str,
    profile: &Profile,
    args: StorageSetupArgs,
    json_output: bool,
    automatic: bool,
    mut store: Option<&mut ConfigStore>,
) -> Result<()> {
    anyhow::ensure!(
        (60..=30 * 24 * 60 * 60).contains(&args.expires_in),
        "credential expiry must be between 60 seconds and 30 days"
    );
    let bucket = args
        .bucket
        .or_else(|| (!automatic).then(|| profile.bucket.clone()).flatten());
    if args.write && bucket.is_none() {
        return Err(anyhow!(
            "write access must be scoped; pass '--bucket BUCKET' to pipe s3 setup --write"
        ));
    }
    if let Some(bucket) = bucket.as_deref() {
        anyhow::ensure!(
            (3..=63).contains(&bucket.len())
                && bucket
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && !bucket.starts_with('-')
                && !bucket.ends_with('-'),
            "bucket must be a valid S3 bucket name"
        );
    }
    let explicit_prefix = args.prefix.is_some();
    let prefix = args
        .prefix
        .or_else(|| profile.prefix.clone())
        .unwrap_or_default();
    if let Some(bucket) = bucket.as_deref() {
        if let Some(id) = bucket.strip_prefix("pipe-bucket-") {
            let id = Uuid::parse_str(id).context("invalid managed bucket name")?;
            let resource = client
                .get(&format!("/v1/customer/storage/buckets/{id}"))
                .await?;
            anyhow::ensure!(
                resource["name"] == bucket,
                "managed bucket identity differs"
            );
            if let Some(wallet) = &args.wallet {
                anyhow::ensure!(
                    resource["wallet"].as_str() == Some(wallet),
                    "the selected wallet is not this bucket's funding identity"
                );
            }
            // Managed team keys use live membership and the bucket's existing payer.
            // A member need not own or import the organization's funding wallet.
            client
                .authorize_storage_key_management(args.no_browser)
                .await?;
            let value = crate::storage_workspace::setup_key(
                client,
                id,
                &args.label,
                &prefix,
                args.write,
                args.expires_in,
            )
            .await?;
            if let Some(store) = store.take() {
                save_s3_profile_defaults(
                    store,
                    name,
                    bucket,
                    explicit_prefix.then_some(prefix.as_str()),
                )?;
            }
            if automatic {
                eprintln!("Managed bucket credential saved securely for profile '{name}'.");
                return Ok(());
            }
            return output::print_credential(&value, json_output);
        }
    }
    if args.write {
        client.authorize_storage_writes(args.no_browser).await?;
    }
    let wallet = if let Some(wallet) = args.wallet.clone() {
        wallet
    } else if std::env::var_os("PIPE_CLI_TOKEN").is_some() {
        let context = client
            .get("/v1/cli/context")
            .await
            .map_err(|error| anyhow!("automation context could not be resolved: {error}"))?;
        context["principal"]["owner_wallet"]
            .as_str()
            .or_else(|| context["owner_wallet"].as_str())
            .ok_or_else(|| anyhow!("automation context did not include an owner wallet"))?
            .to_owned()
    } else {
        let owner = client.current_wallet().map_err(|error| {
            anyhow!(
                "storage setup needs the account wallet context; run 'pipe auth login' again with storage.write if write access is required ({error})"
            )
        })?;
        let account = account::account(client).await.map_err(|error| {
            anyhow!("could not resolve linked storage identities for {owner}: {error}")
        })?;
        select_storage_wallet(&owner, &account)?
    };
    let mut permissions = vec!["read".to_owned(), "list".to_owned()];
    if args.write {
        permissions.push("write".to_owned());
    }
    let expires_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| anyhow!("system clock is before Unix epoch"))?
        .as_secs()
        .checked_add(args.expires_in)
        .ok_or_else(|| anyhow!("credential expiry overflow"))?;
    let wallet_for_error = wallet.clone();
    let bucket_scope = bucket.clone().into_iter().collect::<Vec<_>>();
    let value = if args.write {
        account::create_credential(
            client,
            &wallet,
            &args.label,
            &bucket_scope,
            &prefix,
            &permissions,
            Some(expires_at),
        )
        .await
    } else {
        account::create_storage_session(
            client,
            &wallet,
            &args.label,
            &bucket_scope,
            &prefix,
            Some(expires_at),
        )
        .await
    }
    .map_err(|error| {
        let message = format!("could not create the storage credential for linked identity {wallet_for_error}: {error}");
        error.context(message)
    })?;
    store_credential(client, &value)?;
    if let Some(store) = store.take() {
        if let Some(bucket) = bucket.as_deref() {
            save_s3_profile_defaults(
                store,
                name,
                bucket,
                explicit_prefix.then_some(prefix.as_str()),
            )?;
        }
    }
    if automatic {
        eprintln!(
            "Storage credential saved securely for profile '{name}' ({} access across the account, expires in {}).",
            if args.write {
                "read/list/write"
            } else {
                "read/list"
            },
            format_duration(args.expires_in)
        );
        Ok(())
    } else {
        output::print_credential(&value, json_output)
    }
}

pub(crate) fn save_s3_profile_defaults(
    store: &mut ConfigStore,
    name: &str,
    bucket: &str,
    prefix: Option<&str>,
) -> Result<()> {
    let profile = store
        .file
        .profiles
        .get_mut(name)
        .ok_or_else(|| anyhow!("profile '{name}' does not exist"))?;
    profile.bucket = Some(bucket.to_owned());
    if let Some(prefix) = prefix {
        profile.prefix = Some(prefix.to_owned());
    }
    profile.validate()?;
    store.save()
}

fn select_storage_wallet(owner: &str, account: &Value) -> Result<String> {
    let identities = account["identities"]
        .as_array()
        .ok_or_else(|| anyhow!("account response omitted linked storage identities"))?;
    let wallets: Vec<&str> = identities
        .iter()
        .filter_map(|identity| identity["wallet"].as_str())
        .filter(|wallet| !wallet.is_empty())
        .collect();
    if wallets.is_empty() {
        return Err(anyhow!(
            "no linked storage identity is available; link a storage wallet before creating an S3 credential"
        ));
    }
    if wallets.contains(&owner) {
        return Ok(owner.to_owned());
    }
    if wallets.len() == 1 {
        return Ok(wallets[0].to_owned());
    }
    let funded: Vec<&str> = identities
        .iter()
        .filter(|identity| {
            identity["wallet"]
                .as_str()
                .is_some_and(|wallet| wallets.contains(&wallet) && wallet != owner)
                && identity["available_atoms"]
                    .as_str()
                    .and_then(|amount| amount.parse::<u128>().ok())
                    .is_some_and(|amount| amount > 0)
        })
        .filter_map(|identity| identity["wallet"].as_str())
        .collect();
    if funded.len() == 1 {
        return Ok(funded[0].to_owned());
    }
    Err(anyhow!(
        "multiple linked storage identities are available; rerun with --wallet WALLET (available: {})",
        wallets.join(", ")
    ))
}

fn format_duration(seconds: u64) -> String {
    if seconds.is_multiple_of(24 * 60 * 60) {
        format!("{} days", seconds / (24 * 60 * 60))
    } else if seconds.is_multiple_of(60 * 60) {
        format!("{} hours", seconds / (60 * 60))
    } else {
        format!("{} seconds", seconds)
    }
}

async fn ensure_s3_endpoint(
    client: &ControlClient,
    store: &mut ConfigStore,
    name: &str,
) -> Result<()> {
    let (_, profile) = store.profile(Some(name))?;
    if profile.s3_endpoint.is_some() {
        return Ok(());
    }
    let value = account::endpoint(client).await?;
    let endpoint = value
        .get("endpoint")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow!("storage endpoint was not returned by the control plane"))?;
    let profile = store
        .file
        .profiles
        .get_mut(name)
        .ok_or_else(|| anyhow!("profile '{name}' does not exist"))?;
    profile.s3_endpoint = Some(endpoint.to_owned());
    if let Some(region) = value.get("region").and_then(Value::as_str) {
        profile.region = region.to_owned();
    }
    profile.validate()?;
    store.save()?;
    Ok(())
}

fn remote_location(profile: &Profile, value: &str) -> Result<(String, String)> {
    if value.starts_with("s3://") {
        let (bucket, key) = remote_prefix(profile, value)?;
        anyhow::ensure!(
            !key.is_empty(),
            "an object key is required after s3://{bucket}/"
        );
        return Ok((bucket, key));
    }
    let value = value.strip_prefix("s3://").unwrap_or(value);
    let (bucket, key) = if let Some((bucket, key)) = value.split_once('/') {
        (bucket.to_owned(), key.to_owned())
    } else {
        (
            profile.bucket.clone().ok_or_else(|| {
                anyhow!("destination must be bucket/key or profile.bucket must be set")
            })?,
            sync::join_key(profile.prefix.as_deref().unwrap_or(""), value),
        )
    };
    if bucket.len() < 3 || bucket.len() > 63 || key.is_empty() {
        return Err(anyhow!("object location must be bucket/key"));
    }
    Ok((bucket, key))
}

fn remote_prefix(profile: &Profile, value: &str) -> Result<(String, String)> {
    if let Some(value) = value.strip_prefix("s3://") {
        let (bucket, prefix) = value.split_once('/').unwrap_or((value, ""));
        if bucket.len() < 3 || bucket.len() > 63 {
            return Err(anyhow!("remote location requires a bucket"));
        }
        return Ok((bucket.to_owned(), prefix.to_owned()));
    }
    remote_location(profile, value)
}

fn normalize_bucket_name(value: &str) -> Result<String> {
    let value = value.strip_prefix("s3://").unwrap_or(value);
    let value = value.strip_suffix('/').unwrap_or(value);
    if value.is_empty() || value.contains('/') || !(3..=63).contains(&value.len()) {
        return Err(anyhow!("bucket must be a valid bucket name"));
    }
    Ok(value.to_owned())
}
fn parse_range(value: Option<&str>) -> Result<Option<(u64, u64)>> {
    let Some(value) = value else { return Ok(None) };
    let (a, b) = value
        .split_once('-')
        .ok_or_else(|| anyhow!("range must be START-END"))?;
    let start: u64 = a.parse()?;
    let end: u64 = b.parse()?;
    if end
        .checked_sub(start)
        .and_then(|v| v.checked_add(1))
        .is_none_or(|len| len > crate::s3::MAX_RANGE_BYTES)
    {
        return Err(anyhow!("range must be at most 32 MiB"));
    }
    Ok(Some((start, end)))
}
fn parse_usdc(value: &str) -> Result<u64> {
    let value = value.trim().trim_start_matches('$');
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    if whole.is_empty()
        || !whole.bytes().all(|b| b.is_ascii_digit())
        || fraction.len() > 6
        || !fraction.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(anyhow!(
            "amount must be a non-negative USDC value with at most 6 decimals"
        ));
    }
    let whole: u64 = whole.parse()?;
    let fraction = format!("{fraction:0<6}").parse::<u64>().unwrap_or(0);
    whole
        .checked_mul(1_000_000)
        .and_then(|v| v.checked_add(fraction))
        .ok_or_else(|| anyhow!("amount is too large"))
}

async fn profile_command(cli: &Cli, command: &ProfileCommands) -> Result<()> {
    let mut store = ConfigStore::load(cli.config.as_deref())?;
    match command {
        ProfileCommands::Create {
            name,
            control_api_url,
            s3_endpoint,
            region,
            bucket,
            prefix,
        } => {
            if store.file.profiles.contains_key(name) {
                return Err(anyhow!("profile '{name}' already exists"));
            }
            let mut profile = Profile::new(
                control_api_url
                    .clone()
                    .unwrap_or_else(|| crate::config::default_api_url().into()),
            );
            profile.s3_endpoint = s3_endpoint.clone();
            profile.region = region.clone();
            profile.bucket = bucket.clone();
            profile.prefix = prefix.clone();
            profile.validate()?;
            store.file.profiles.insert(name.clone(), profile);
            store.save()?;
            output::print(&json!({"profile":name,"created":true}), cli.json)
        }
        ProfileCommands::Use { name } => {
            if !store.file.profiles.contains_key(name) {
                return Err(anyhow!("profile '{name}' does not exist"));
            }
            store.file.active_profile = Some(name.clone());
            store.save()?;
            output::print(&json!({"profile":name,"active":true}), cli.json)
        }
        ProfileCommands::Show { name } => {
            let selected = store.active_name(name.as_deref());
            let profile = store
                .file
                .profiles
                .get(&selected)
                .ok_or_else(|| anyhow!("profile '{selected}' does not exist"))?;
            profile.validate()?;
            output::print(
                &json!({"active":store.file.active_profile.as_deref() == Some(selected.as_str()),"profile":selected,"settings":profile}),
                cli.json,
            )
        }
        ProfileCommands::Set {
            name,
            control_api_url,
            s3_endpoint,
            region,
            bucket,
            prefix,
            clear_bucket,
            clear_prefix,
            clear_s3_endpoint,
        } => {
            anyhow::ensure!(
                control_api_url.is_some()
                    || s3_endpoint.is_some()
                    || region.is_some()
                    || bucket.is_some()
                    || prefix.is_some()
                    || *clear_bucket
                    || *clear_prefix
                    || *clear_s3_endpoint,
                "profile set requires at least one setting"
            );
            let selected = store.active_name(name.as_deref());
            let profile = store
                .file
                .profiles
                .get(&selected)
                .cloned()
                .ok_or_else(|| anyhow!("profile '{selected}' does not exist"))?;
            let mut updated = profile;
            if let Some(value) = control_api_url {
                updated.control_api_url = value.clone();
            }
            if let Some(value) = s3_endpoint {
                updated.s3_endpoint = Some(value.clone());
            }
            if let Some(value) = region {
                updated.region = value.clone();
            }
            if let Some(value) = bucket {
                updated.bucket = Some(value.clone());
            }
            if let Some(value) = prefix {
                updated.prefix = Some(value.clone());
            }
            if *clear_bucket {
                updated.bucket = None;
            }
            if *clear_prefix {
                updated.prefix = None;
            }
            if *clear_s3_endpoint {
                updated.s3_endpoint = None;
            }
            updated.validate()?;
            store.file.profiles.insert(selected.clone(), updated);
            store.save()?;
            output::print(&json!({"profile":selected,"updated":true}), cli.json)
        }
        ProfileCommands::List => {
            let items = store.file.profiles.keys().collect::<Vec<_>>();
            output::print(
                &json!({"active":store.file.active_profile,"profiles":items}),
                cli.json,
            )
        }
    }
}
fn config_command(cli: &Cli, command: &ConfigCommands) -> Result<()> {
    let mut store = ConfigStore::load(cli.config.as_deref())?;
    match command {
        ConfigCommands::Show => output::print(&store.file, cli.json),
        ConfigCommands::Backup { destination } => {
            store.backup(destination)?;
            output::print(
                &json!({"backup":destination,"journals":"preserved","secrets":"preserved"}),
                cli.json,
            )
        }
        ConfigCommands::Rollback { backup } => {
            if !cli.yes {
                return Err(anyhow!("configuration rollback requires --yes"));
            }
            let previous = store.rollback(backup)?;
            output::print(
                &json!({"restored":true,"previous_configuration":previous,"journals":"preserved","secrets":"preserved"}),
                cli.json,
            )
        }
        ConfigCommands::Migrate { legacy_path } => {
            let path = legacy_path.clone().map(PathBuf::from).unwrap_or_else(|| {
                dirs::home_dir()
                    .unwrap_or_else(|| PathBuf::from("."))
                    .join(".pipe-cli.json")
            });
            let backup = store.migrate_legacy(&path)?;
            output::print(&json!({"migrated":true,"backup":backup}), cli.json)
        }
    }
}

fn destructive(command: &Commands) -> bool {
    #[cfg(feature = "private-storage")]
    if let Commands::Storage {
        command: StorageCommands::Private(c),
    } = command
    {
        return c.destructive();
    }
    if let Commands::Storage {
        command: StorageCommands::Workspace(c),
    } = command
    {
        return crate::storage_workspace::needs_confirmation(c);
    }
    if let Commands::Account {
        command: Some(command),
    } = command
    {
        return crate::customer::account_confirmation(command);
    }
    if let Commands::Billing { command } = command {
        return crate::customer::billing_confirmation(command);
    }
    if let Commands::Org { command } = command {
        return crate::customer::org_confirmation(command);
    }
    if let Commands::Hosting { command } = command {
        return crate::hosting::needs_confirmation(command);
    }
    if let Commands::Programs { command } = command {
        return crate::programs::needs_confirmation(command);
    }
    if let Commands::Durable { command } = command {
        return crate::durable::needs_confirmation(command);
    }
    if let Commands::Kv { command } = command {
        return crate::kv::needs_confirmation(command);
    }
    if let Commands::Bt { command } = command {
        return crate::bt::needs_confirmation(command);
    }
    if let Commands::Models {
        command: crate::models::Commands::Pull(args),
    } = command
    {
        return args.turbo;
    }
    matches!(
        command,
        Commands::Bucket {
            command: BucketCommands::Delete { .. },
        } | Commands::Object {
            command: ObjectCommands::Delete { .. },
        } | Commands::Storage {
            command: StorageCommands::Bucket {
                command: BucketCommands::Delete { .. },
            },
        } | Commands::Storage {
            command: StorageCommands::Object {
                command: ObjectCommands::Delete { .. },
            },
        } | Commands::S3 {
            command: S3Commands::Remove { .. }
                | S3Commands::RemoveBucket { .. }
                | S3Commands::Credential {
                    command: CredentialCommands::Revoke { .. },
                },
        } | Commands::Storage {
            command: StorageCommands::S3 {
                command: S3Commands::Remove { .. }
                    | S3Commands::RemoveBucket { .. }
                    | S3Commands::Credential {
                        command: CredentialCommands::Revoke { .. },
                    },
            },
        } | Commands::Payments {
            command: PaymentCommands::Pay { .. }
                | PaymentCommands::Submit { .. }
                | PaymentCommands::SubmitX402 { .. },
        } | Commands::Credentials {
            command: crate::platform::CredentialCommands::Revoke { .. },
        }
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn current_command_surface_parses() {
        for args in [
            &["pipe", "auth", "login"][..],
            &["pipe", "login"][..],
            &["pipe", "logout"][..],
            &["pipe", "whoami"][..],
            &["pipe", "auth", "status"][..],
            &["pipe", "profile", "create", "personal"][..],
            &["pipe", "profile", "show"][..],
            &["pipe", "profile", "set", "--bucket", "bucket"][..],
            &["pipe", "s3", "setup", "--bucket", "bucket"][..],
            &["pipe", "s3", "setup", "--write", "--bucket", "bucket"][..],
            &[
                "pipe",
                "s3",
                "setup",
                "--bucket",
                "bucket",
                "--wallet",
                "storage-wallet",
            ][..],
            &["pipe", "storage", "setup", "--bucket", "bucket"][..],
            #[cfg(not(any(all(feature = "p2p-lab", unix), feature = "private-storage")))]
            &["pipe", "storage", "init", "--bucket", "bucket"][..],
            &["pipe", "s3", "credential", "list"][..],
            &["pipe", "s3", "credentials", "list"][..],
            &["pipe", "s3", "ls"][..],
            &["pipe", "s3", "ls", "s3://bucket/prefix"][..],
            &["pipe", "s3", "list"][..],
            &["pipe", "s3", "cp", "file", "s3://bucket/key"][..],
            &["pipe", "s3", "sync", "./local", "s3://bucket/prefix"][..],
            &["pipe", "s3", "rm", "s3://bucket/key"][..],
            &["pipe", "s3", "mb", "bucket"][..],
            &["pipe", "s3", "rb", "bucket"][..],
            &["pipe", "s3", "stat", "s3://bucket/key"][..],
            &["pipe", "bucket", "ls"][..],
            &["pipe", "bucket", "rm", "bucket"][..],
            &["pipe", "object", "rm", "bucket/key"][..],
            &["pipe", "object", "put", "file", "bucket/key"][..],
            &["pipe", "upload-file", "file", "bucket/key"][..],
        ] {
            Cli::try_parse_from(args).expect("current command should parse");
        }
    }

    #[test]
    fn s3_setup_does_not_require_redundant_confirmation() {
        for args in [
            &["pipe", "s3", "setup", "--bucket", "bucket"][..],
            &["pipe", "s3", "setup", "--write", "--bucket", "bucket"][..],
            &["pipe", "storage", "setup", "--bucket", "bucket"][..],
        ] {
            let cli = Cli::try_parse_from(args).expect("setup command should parse");
            assert!(!destructive(&cli.command));
        }
    }

    #[test]
    fn legacy_commands_are_rejected() {
        for args in [
            &["pipe", "new-user", "name"][..],
            &["pipe", "sync-deposits"][..],
            &["pipe", "check-token"][..],
            &["pipe", "create-public-link", "key"][..],
        ] {
            assert!(
                Cli::try_parse_from(args).is_err(),
                "legacy command unexpectedly accepted: {args:?}"
            );
        }
    }

    #[test]
    fn active_profile_is_used_without_explicit_override() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("config.json");
        let mut store = ConfigStore::load(file.to_str()).unwrap();
        store
            .file
            .profiles
            .insert("work".into(), Profile::new("https://example.test"));
        store.file.active_profile = Some("work".into());
        store.save().unwrap();
        let cli =
            Cli::try_parse_from(["pipe", "--config", file.to_str().unwrap(), "account"]).unwrap();
        assert_eq!(context(&cli).unwrap().1, "work");
    }

    #[test]
    fn storage_setup_selects_the_linked_identity() {
        let account = json!({
            "identities": [
                {"wallet":"storage-wallet","available_atoms":"1000000"}
            ]
        });
        assert_eq!(
            select_storage_wallet("owner-wallet", &account).unwrap(),
            "storage-wallet"
        );

        let owner_account = json!({
            "identities": [
                {"wallet":"other-wallet","available_atoms":"1000000"},
                {"wallet":"owner-wallet","available_atoms":"0"}
            ]
        });
        assert_eq!(
            select_storage_wallet("owner-wallet", &owner_account).unwrap(),
            "owner-wallet"
        );

        let ambiguous = json!({
            "identities": [
                {"wallet":"one","available_atoms":"1000000"},
                {"wallet":"two","available_atoms":"1000000"}
            ]
        });
        assert!(select_storage_wallet("owner-wallet", &ambiguous)
            .unwrap_err()
            .to_string()
            .contains("--wallet WALLET"));
    }

    #[test]
    fn storage_setup_remembers_bucket_and_active_bucket_is_unambiguous() {
        let root = tempfile::tempdir().unwrap();
        let config = root.path().join("config.json");
        let mut store = ConfigStore::load(config.to_str()).unwrap();
        save_s3_profile_defaults(&mut store, "default", "test", Some("backups/")).unwrap();
        let (_, profile) = store.profile(Some("default")).unwrap();
        assert_eq!(profile.bucket.as_deref(), Some("test"));
        assert_eq!(profile.prefix.as_deref(), Some("backups/"));

        let credentials = json!({
            "items": [{
                "access_key_id": "LTTEST",
                "revoked_at": null,
                "buckets": ["test"]
            }]
        });
        assert_eq!(specific_s3_bucket(&credentials, "LTTEST").unwrap(), "test");
        let broad = json!({
            "items": [{
                "access_key_id": "LTTEST",
                "revoked_at": null,
                "buckets": ["*"]
            }]
        });
        assert!(specific_s3_bucket(&broad, "LTTEST").is_err());
    }

    #[test]
    fn automatic_reads_use_an_account_wide_read_scope() {
        let profile = Profile::new("https://example.test");
        let args = automatic_setup_args(&profile, Some("existing-bucket"));
        assert!(!args.write);
        assert!(args.bucket.is_none());
        assert_eq!(args.label, "pipe-cli-auto");
    }

    #[test]
    fn range_arithmetic_cannot_overflow() {
        assert!(parse_range(Some("0-18446744073709551615")).is_err());
        assert!(parse_range(Some("4-3")).is_err());
        assert_eq!(
            parse_range(Some("0-33554431")).unwrap(),
            Some((0, 33554431))
        );
    }

    #[test]
    fn remote_keys_preserve_trailing_slashes_and_s3_scheme() {
        let mut profile = Profile::new("https://example.test");
        profile.bucket = Some("default".into());
        profile.prefix = Some("root".into());
        assert_eq!(
            remote_location(&profile, "s3://bucket/a/").unwrap(),
            ("bucket".into(), "a/".into())
        );
        assert_eq!(
            remote_location(&profile, "one").unwrap(),
            ("default".into(), "root/one".into())
        );
    }

    #[test]
    fn s3_copy_accepts_bucket_prefix_destinations() {
        let profile = Profile::new("https://example.test");
        assert_eq!(
            remote_copy_destination(&profile, "s3://test/", "pipe").unwrap(),
            ("test".into(), "pipe".into())
        );
        assert_eq!(
            remote_copy_destination(&profile, "s3://test/backups/", "pipe").unwrap(),
            ("test".into(), "backups/pipe".into())
        );
        assert_eq!(
            remote_copy_destination(&profile, "s3://test/object", "pipe").unwrap(),
            ("test".into(), "object".into())
        );
        assert_eq!(
            remote_copy_destination(&profile, "s3://test", "pipe").unwrap(),
            ("test".into(), "pipe".into())
        );
        assert!(looks_like_remote("s3://test"));
        assert!(looks_like_remote("s3://test/"));
        assert_eq!(normalize_bucket_name("s3://test/").unwrap(), "test");
        assert!(normalize_bucket_name("s3://test/object").is_err());
    }

    #[test]
    fn read_only_write_denials_explain_how_to_enable_uploads() {
        let error = anyhow::Error::new(crate::s3::S3Error {
            status: reqwest::StatusCode::FORBIDDEN,
            code: "AccessDenied".into(),
            message: "Forbidden".into(),
        });
        let error = explain_s3_write_error(error, "test");
        let message = error.to_string();
        assert!(message.contains("write permission"));
        assert!(message.contains("pipe s3 setup --write --bucket test"));
        assert_eq!(crate::error::classification(&error), ("authorization", 4));
        assert_eq!(crate::error::document(&error)["error"]["http_status"], 403);
        let unknown = explain_s3_write_error(error.context(crate::s3::MutationUnknown), "test");
        assert_eq!(
            crate::error::classification(&unknown),
            ("unknown_outcome", 8)
        );
        assert!(unknown.downcast_ref::<crate::s3::S3Error>().is_some());
    }

    #[test]
    fn turbo_pull_requires_confirmation_across_bt_and_models_commands() {
        let bt_turbo = Cli::try_parse_from([
            "pipe",
            "--yes",
            "bt",
            "pull",
            "Qwen/Qwen3-32B-GGUF",
            "--quant",
            "Q4_K_M",
            "--turbo",
            "--max-spend",
            "2.00",
        ])
        .unwrap();
        assert!(bt_turbo.yes);
        assert!(destructive(&bt_turbo.command));

        let models_turbo = Cli::try_parse_from([
            "pipe",
            "models",
            "pull",
            "Qwen/Qwen3-32B-GGUF",
            "--turbo",
            "--max-spend",
            "2.00",
        ])
        .unwrap();
        assert!(!models_turbo.yes);
        assert!(destructive(&models_turbo.command));

        let models_free =
            Cli::try_parse_from(["pipe", "models", "pull", "Qwen/Qwen3-32B-GGUF"]).unwrap();
        assert!(!destructive(&models_free.command));
    }
}
