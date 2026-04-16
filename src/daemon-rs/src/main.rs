//! `daemon-rs` — Librevault daemon entry point.
//!
//! This crate is a thin shell that:
//! 1. Prints the startup banner.
//! 2. Initializes structured logging via `tracing-subscriber`.
//! 3. Resolves the platform config directory and creates it if absent.
//! 4. Loads [`settings::ConfigManager`] from `config.toml`.
//! 5. Runs the Tokio event loop until Ctrl-C.
//!
//! Most daemon logic lives in the `scanner` crate; this binary will wire
//! scanner, p2p, and future components together as development progresses.

use directories::ProjectDirs;
use std::sync::Arc;
use tracing::{debug, info};

mod settings;

use settings::ConfigManager;

#[tokio::main]
async fn main() {
    const BANNER: &str = r#"
   __    __ _                                _ __
  / /   /_/ /_  ____ _____ _  __ ___  __  __/ / /_
 / /   __/ /_ \/ ___/ ___/ / / / __ \/ / / / / __/
/ /___/ / /_/ / /  / ___/\ \/ / /_/ / /_/ / / /___
\____/_/\____/_/  /____/  \__/_/ /_/\____/_/\____/
"#;
    print!("{BANNER}");

    tracing_subscriber::fmt::init();

    info!("Librevault v{}", env!("CARGO_PKG_VERSION"));

    let project_dirs = ProjectDirs::from("com", "librevault", "librevault").unwrap();
    let config_dir = project_dirs.config_dir();
    debug!("Config directory: {:?}", &config_dir);
    std::fs::create_dir_all(config_dir).expect("Could not create config directory");

    let _settings = Arc::new(ConfigManager::new(config_dir).unwrap());

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {},
    }
}
