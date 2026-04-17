//! Daemon configuration types and [`ConfigManager`].
//!
//! Configuration is loaded via [Figment]: built-in defaults are merged with
//! values from `config.toml` in the platform config directory.
//!
//! [Figment]: https://docs.rs/figment

use figment::providers::{Format, Serialized, Toml};
use figment::Figment;
use serde::{Deserialize, Serialize};
use std::error::Error;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use tracing::debug;

/// One entry in the `[[buckets]]` TOML list.
///
/// This is the bootstrap-only seed format (Phase 1.9). On first startup these
/// entries are imported into `registry.db3` and the TOML key is subsequently
/// ignored (Phase 4.1).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct BucketEntry {
    /// Absolute path to the folder being synchronised.
    pub path: PathBuf,
    /// Folder secret string (e.g. `"A2..."`). Stored but not yet validated at
    /// config-load time; validation happens when the bucket is spawned (Phase 2).
    pub secret: String,
}

/// P2P network configuration.
#[derive(Serialize, Deserialize, Clone)]
pub struct P2PConfig {
    /// Socket addresses to listen on.  Defaults to `0.0.0.0:0` and `[::]:0`
    /// (random port on all interfaces).
    pub bind: Vec<SocketAddr>,
}

/// Root configuration for the daemon.
#[derive(Serialize, Deserialize)]
pub struct RootConfig {
    /// Human-readable name shown to peers (default: `"Librevault"`).
    pub client_name: String,
    /// Bootstrap list of folders to synchronise.
    pub buckets: Vec<BucketEntry>,
    /// P2P networking settings.
    pub p2p: P2PConfig,
}

impl Default for RootConfig {
    fn default() -> Self {
        RootConfig {
            client_name: "Librevault".to_string(),
            buckets: vec![],
            p2p: P2PConfig {
                bind: vec!["0.0.0.0:0".parse().unwrap(), "[::]:0".parse().unwrap()],
            },
        }
    }
}

/// Loads and holds the daemon configuration.
pub struct ConfigManager {
    config: RootConfig,
}

impl ConfigManager {
    /// Load configuration from `<config_base>/config.toml`, falling back to
    /// [`RootConfig::default`] for any missing keys.
    pub(crate) fn new(config_base: &Path) -> Result<ConfigManager, Box<dyn Error>> {
        fs::create_dir_all(config_base)?;

        let config_file = config_base.join("config.toml");
        debug!("Reading config file from: {}", config_file.display());

        let config = Figment::from(Serialized::defaults(RootConfig::default()))
            .merge(Toml::file(config_file))
            .extract()?;

        Ok(ConfigManager { config })
    }

    /// Return a reference to the loaded configuration.
    pub(crate) fn config(&self) -> &RootConfig {
        &self.config
    }
}
