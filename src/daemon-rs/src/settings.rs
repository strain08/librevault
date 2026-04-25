//! Daemon configuration types and [`ConfigManager`].
//!
//! Configuration is loaded via [Figment]: built-in defaults are merged with
//! values from the given TOML file path.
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
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct BucketEntry {
    /// Absolute path to the folder being synchronised.
    pub path: PathBuf,
    /// Folder secret string (e.g. `"A2..."`).
    pub secret: String,
}

/// P2P network configuration.
#[derive(Serialize, Deserialize, Clone)]
pub struct P2PConfig {
    /// Socket addresses to listen on.  Defaults to `0.0.0.0:0` and `[::]:0`.
    pub bind: Vec<SocketAddr>,
    /// Bootstrap peers list (Multiaddrs or host:port).
    pub bootstrap: Vec<String>,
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
                bootstrap: vec![],
            },
        }
    }
}

/// Loads and holds the daemon configuration.
pub struct ConfigManager {
    config: RootConfig,
}

impl ConfigManager {
    /// Load configuration from `config_file`, falling back to
    /// [`RootConfig::default`] for any missing keys.
    pub(crate) fn new(config_file: &Path) -> Result<ConfigManager, Box<dyn Error>> {
        if let Some(dir) = config_file.parent() {
            fs::create_dir_all(dir)?;
        }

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

    /// Return a mutable reference to the loaded configuration.
    pub(crate) fn config_mut(&mut self) -> &mut RootConfig {
        &mut self.config
    }

    /// Serialise the current configuration back to `config_file`.
    pub(crate) fn save(&self, config_file: &Path) -> Result<(), Box<dyn Error>> {
        if let Some(dir) = config_file.parent() {
            fs::create_dir_all(dir)?;
        }
        fs::write(config_file, toml::to_string_pretty(&self.config)?)?;
        Ok(())
    }
}
