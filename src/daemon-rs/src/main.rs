//! `daemon-rs` — Librevault daemon binary.
//!
//! | Subcommand | Description |
//! |---|---|
//! | `run` | Start the daemon: spawn all configured buckets + P2P swarm. |
//! | `make-snapshot` | Index the current directory into `.librevault/`. |
//! | `list-datastreams` | Dump datastream keys from `.librevault/index.rdb`. |
//! | `list-snapshots` | Dump snapshot keys from `.librevault/index.rdb`. |
//! | `identity generate [--force]` | Create or replace the persistent peer keypair. |
//! | `identity print-peer-id` | Print the libp2p PeerId from the stored keypair. |
//! | `add bucket <path>` | Generate a new secret and register a folder. |
//! | `add key <key> --folder <path>` | Register a folder with an existing secret. |
//!
//! The `--config <file>` global flag overrides the default config file location,
//! which allows simulating multiple independent peers on one machine.
//!
//! Global daemon state lives in the platform config directory
//! (`com.Librevault.Librevault Client`):
//! - `identity.bin` — libp2p keypair.
//! - `config.toml` — daemon configuration (see [`settings`]).
//!
//! Per-folder sync state lives inside each folder at `.librevault/`:
//! - `index.rdb/` — RocksDB (snapshots, objects, datastreams).
//! - `state.db3` — SQLite (materialized chunk locations).

use std::fs::File;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Mutex;
use std::time::Duration;

use clap::{Parser, Subcommand};
use directories::ProjectDirs;
use librevault_core::secret::Secret;
use rocksdb::{DBCompressionType, IteratorMode, Options, PrefixRange, ReadOptions, DB};
use tokio::time::sleep;
use tracing::info;
use tracing_subscriber::EnvFilter;
use scanner::bucket::{BucketConfig, BucketHandle, spawn_bucket};
use scanner::identity::IdentityKeeper;
use scanner::p2p::{self, FolderConfig};

mod settings;
use settings::{BucketEntry, ConfigManager};

// const BANNER: &str = r#"
//    __    __ _                                _ __
//   / /   /_/ /_  ____ _____ _  __ ___  __  __/ / /_
//  / /   __/ /_ \/ ___/ ___/ / / / __ \/ / / / / __/
// / /___/ / /_/ / /  / ___/\ \/ / /_/ / /_/ / / /___
// \____/_/\____/_/  /____/  \__/_/ /_/\____/_/\____/
// "#;

#[derive(Debug, Parser)]
#[command(name = "librevault", about = "Librevault peer-to-peer file sync daemon")]
struct Cli {
    /// Path to the config file (overrides the default platform config dir location).
    /// Useful for running multiple independent peers on the same machine.
    #[arg(long, global = true)]
    config: Option<PathBuf>,

    /// Write structured log output to this file instead of stderr.
    /// The file is written without ANSI colour codes.
    #[arg(long, global = true)]
    log_file: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Start the daemon: load config, spawn all configured buckets and the P2P swarm.
    Run,
    /// Index the current directory and write a snapshot to `.librevault/`.
    MakeSnapshot,
    /// Dump all datastream keys from the current directory's `.librevault/index.rdb`.
    ListDatastreams,
    /// Dump all snapshot keys from the current directory's `.librevault/index.rdb`.
    ListSnapshots,
    /// Manage the persistent libp2p identity keypair.
    #[command(subcommand)]
    Identity(IdentityCmd),
    /// Add a folder to the sync configuration.
    #[command(subcommand)]
    Add(AddCmd),
}

#[derive(Debug, Subcommand)]
enum IdentityCmd {
    /// Generate a new keypair (fails if one already exists unless `--force`).
    Generate {
        #[arg(short, long, default_value_t = false)]
        force: bool,
    },
    /// Print the libp2p PeerId derived from the stored keypair.
    PrintPeerId,
}

#[derive(Debug, Subcommand)]
enum AddCmd {
    /// Register a folder and generate a new secret key for it.
    Bucket {
        /// Path to the folder to synchronise.
        path: PathBuf,
    },
    /// Register a folder using an existing secret key.
    Key {
        /// The secret key string (e.g. "A2...").
        key: String,
        /// Path to the folder to synchronise.
        #[arg(short, long)]
        folder: PathBuf,
    },
}

#[tokio::main]
async fn main() {
    let args = Cli::parse();

    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info"));

    if let Some(ref log_path) = args.log_file {
        let file = File::create(log_path)
            .unwrap_or_else(|e| panic!("Cannot open log file {log_path:?}: {e}"));
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_ansi(false)
            .with_writer(Mutex::new(file))
            .init();
    } else {
        tracing_subscriber::fmt()
            .with_env_filter(filter)
            .init();
    }

    //print!("{BANNER}");
    print!("LIBREVAULT RS DAEMON");

    let project_dirs = ProjectDirs::from("com", "Librevault", "Librevault Client").unwrap();
    let default_config_file = project_dirs.config_dir().join("config.toml");
    std::fs::create_dir_all(project_dirs.config_dir()).expect("Could not create config directory");

    info!("Librevault v{}", env!("CARGO_PKG_VERSION"));

    let config_file = args.config.unwrap_or(default_config_file);

    // Identity lives alongside the config file so each --config path gets its own peer ID.
    let identity_path = config_file
        .parent()
        .unwrap_or(project_dirs.config_dir())
        .join("identity.bin");

    info!("Config file: {:?}", config_file);

    match args.command {
        Commands::Run => {
            let settings = ConfigManager::new(&config_file).expect("Failed to load config");
            let cfg = settings.config();

            info!("Starting daemon with {} bucket(s)", cfg.buckets.len());

            let keeper = IdentityKeeper::new(&identity_path);
            let id_keys = keeper.get();

            let folder_configs: Vec<FolderConfig> = cfg
                .buckets
                .iter()
                .filter_map(|entry| {
                    Secret::from_str(&entry.secret)
                        .map(|secret| FolderConfig {
                            root_path: entry.path.clone(),
                            secret,
                            meta_store: None,
                            dss: None,
                            chunk_store: None,
                        })
                        .map_err(|e| {
                            tracing::warn!("Invalid secret for {:?}: {e:?}", entry.path);
                            e
                        })
                        .ok()
                })
                .collect();

            let p2p = p2p::spawn_p2p(id_keys, folder_configs);
            let p2p_cmd_tx = p2p.cmd_tx();

            // Dial bootstrap peers (§3.8a).
            for addr_str in &cfg.p2p.bootstrap {
                if let Ok(addr) = scanner::p2p::Multiaddr::from_str(addr_str) {
                    info!("Dialing bootstrap peer: {addr}");
                    p2p.dial(addr).await;
                } else {
                    // Try parsing as host:port -> /ip4/host/tcp/port or /dns/host/tcp/port
                    let parts: Vec<&str> = addr_str.split(':').collect();
                    if parts.len() == 2 {
                        if let Ok(port) = parts[1].parse::<u16>() {
                            let host = parts[0];
                            let proto = if host.parse::<std::net::Ipv4Addr>().is_ok() { "ip4" } else { "dns" };
                            let addr_str = format!("/{}/{}/tcp/{}", proto, host, port);
                            if let Ok(addr) = scanner::p2p::Multiaddr::from_str(&addr_str) {
                                info!("Dialing bootstrap peer (dns): {addr}");
                                p2p.dial(addr).await;
                                continue;
                            }
                        }
                    }
                    tracing::warn!("Invalid bootstrap address: {addr_str}");
                }
            }

            let mut buckets: Vec<BucketHandle> = Vec::new();
            for entry in &cfg.buckets {
                info!("Spawning bucket: {:?}", entry.path);
                let secret = Secret::from_str(&entry.secret).ok();
                let handle = spawn_bucket(
                    entry.path.clone(),
                    BucketConfig::default(),
                    Some(p2p_cmd_tx.clone()),
                    secret,
                ).await.expect("failed to spawn bucket");
                buckets.push(handle);
            }
            let _p2p = p2p;
            let _buckets = buckets;

            tokio::select! {
                _ = tokio::signal::ctrl_c() => {
                    info!("Ctrl-C received, shutting down");
                }
            }
        }

        Commands::MakeSnapshot => {
            let bucket = spawn_bucket(
                Path::new(".").to_path_buf(),
                BucketConfig::default(),
                None,
                None,
            ).await.expect("failed to spawn bucket");
            bucket.reindex_all().await;
            sleep(Duration::from_secs(60 * 10)).await;
        }

        Commands::ListDatastreams => {
            let rdb_path = Path::new(".").join(".librevault").join("index.rdb");
            let db = open_index_rdb(&rdb_path);
            dump_prefix(&db, "bucket.datastream:");
        }

        Commands::ListSnapshots => {
            let rdb_path = Path::new(".").join(".librevault").join("index.rdb");
            let db = open_index_rdb(&rdb_path);
            dump_prefix(&db, "bucket.snapshot:");
        }

        Commands::Identity(IdentityCmd::Generate { force }) => {
            if identity_path.exists() && !force {
                panic!("Identity already exists at {identity_path:?}; pass --force to overwrite");
            }
            let keeper = IdentityKeeper::new(&identity_path);
            let _ = keeper.generate();
        }

        Commands::Identity(IdentityCmd::PrintPeerId) => {
            let keeper = IdentityKeeper::new(&identity_path);
            let keypair = keeper.try_get().unwrap();
            println!("{}", keypair.public().to_peer_id());
        }

        Commands::Add(add_cmd) => {
            let mut settings = ConfigManager::new(&config_file).expect("Failed to load config");
            match add_cmd {
                AddCmd::Bucket { path } => {
                    let abs_path = make_absolute(&path);
                    if is_already_registered(settings.config(), &abs_path) {
                        eprintln!("Already registered: {:?}", abs_path);
                        std::process::exit(1);
                    }
                    let secret = Secret::random();
                    let secret_str = secret.to_string();
                    let read_key = secret.derive('B').unwrap().to_string();
                    settings.config_mut().buckets.push(BucketEntry {
                        path: abs_path.clone(),
                        secret: secret_str.clone(),
                    });
                    settings.save(&config_file).expect("Failed to save config");
                    println!("Registered:    {}", abs_path.display());
                    println!("Read-write key: {secret_str}");
                    println!("Read-only key:  {read_key}");
                    println!("Restart the daemon to start syncing.");
                }
                AddCmd::Key { key, folder } => {
                    Secret::from_str(&key).unwrap_or_else(|e| {
                        eprintln!("Invalid secret key: {e:?}");
                        std::process::exit(1);
                    });
                    let abs_path = make_absolute(&folder);
                    if is_already_registered(settings.config(), &abs_path) {
                        eprintln!("Already registered: {:?}", abs_path);
                        std::process::exit(1);
                    }
                    settings.config_mut().buckets.push(BucketEntry {
                        path: abs_path.clone(),
                        secret: key,
                    });
                    settings.save(&config_file).expect("Failed to save config");
                    println!("Registered:    {}", abs_path.display());
                    println!("Restart the daemon to start syncing.");
                }
            }
        }
    }
}

fn make_absolute(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().unwrap().join(path)
    }
}

fn is_already_registered(config: &settings::RootConfig, path: &Path) -> bool {
    config.buckets.iter().any(|b| b.path == path)
}

fn open_index_rdb(path: &Path) -> DB {
    let mut opts = Options::default();
    opts.set_compression_type(DBCompressionType::Zstd);
    opts.create_if_missing(true);
    DB::open(&opts, path).unwrap()
}

fn dump_prefix(db: &DB, prefix: &str) {
    let mut read_opts = ReadOptions::default();
    read_opts.set_prefix_same_as_start(true);
    read_opts.set_iterate_range(PrefixRange(prefix));
    let iter = db.iterator_opt(
        IteratorMode::From(prefix.as_bytes(), rocksdb::Direction::Forward),
        read_opts,
    );
    for item in iter {
        let key = item.unwrap().0;
        println!("{:?}", String::from_utf8(key.into_vec()));
    }
}
