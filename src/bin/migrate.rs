//! CLI tool to migrate concon data to the current schema version.
//!
//! Usage: ./target/release/migrate [--rebase-user-iris]
//!
//! Reads concon.toml for the data directory and the base URL, creates a
//! backup, and runs all pending migrations. With `--rebase-user-iris` it
//! instead re-runs the user-identity rewrite of migration 2→3 on a store
//! that is already current — after `server.base_url` changed (a host move),
//! so that user IRIs (`<base_url>/_users/<uuid>`) follow it (issue #18).
//! Stop the server first: the stores are opened directly.

use std::path::Path;

use oxigraph::store::Store;

use concon::config::Config;
use concon::migration;

fn main() {
    tracing_subscriber::fmt::init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let rebase = match args.as_slice() {
        [] => false,
        [flag] if flag == "--rebase-user-iris" => true,
        _ => {
            eprintln!("Usage: migrate [--rebase-user-iris]");
            std::process::exit(2);
        }
    };

    let config = Config::load_from("concon.toml").unwrap_or_else(|e| {
        eprintln!("Error: {e}");
        std::process::exit(1);
    });
    // The same rule as the server: required unless a development setup.
    let base_url = config.base_url().unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1);
    });
    let data_dir = config.store.data_dir.as_str();
    let system_path = Path::new(data_dir).join("system");

    if !system_path.exists() {
        eprintln!(
            "Error: System store not found at {}. Is the data directory correct?",
            system_path.display()
        );
        std::process::exit(1);
    }

    let store = match Store::open(&system_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error: Failed to open system store: {}", e);
            std::process::exit(1);
        }
    };

    let version = migration::get_schema_version(&store);
    println!("Current schema version: {}", version);
    println!(
        "Target schema version:  {}",
        migration::CURRENT_SCHEMA_VERSION
    );
    println!("Base URL:               {base_url}");

    if rebase {
        match migration::rebase_user_iris(data_dir, &store, &base_url) {
            Ok(report) => {
                println!("User IRIs rebased under {base_url}/_users/: {report}");
            }
            Err(e) => {
                eprintln!("Rebase failed: {}", e);
                eprintln!("Your data backup is intact. Check the backup directory.");
                std::process::exit(1);
            }
        }
        return;
    }

    if version == migration::CURRENT_SCHEMA_VERSION {
        println!("Already up to date. Nothing to do.");
        return;
    }

    match migration::migrate(data_dir, &store, &base_url) {
        Ok(()) => {
            println!("Migration completed successfully.");
        }
        Err(e) => {
            eprintln!("Migration failed: {}", e);
            eprintln!("Your data backup is intact. Check the backup directory.");
            std::process::exit(1);
        }
    }
}
