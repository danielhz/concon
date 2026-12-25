use std::path::PathBuf;
use std::sync::Arc;

use crate::auth::SessionStore;
use crate::store::StoreManager;

/// Shared application state available to all route handlers.
#[derive(Clone)]
pub struct AppState {
    pub store_manager: Arc<StoreManager>,
    pub session_store: Arc<SessionStore>,
    pub templates: Arc<minijinja::Environment<'static>>,
    pub files_dir: PathBuf,
    pub grobid_url: String,
    /// Optional write-only ingest token (from the `CONCON_INGEST_TOKEN` env var,
    /// never committed). When set, an `Authorization: Bearer <token>` authorizes
    /// the ingest write endpoints without reusing a user account — for the
    /// non-interactive loader. `None` disables bearer auth.
    pub ingest_token: Option<String>,
    /// Whether the session cookie carries the `Secure` attribute (see
    /// `server.secure_cookies` in `concon.toml`). `true` everywhere except
    /// local plain-HTTP development.
    pub secure_cookies: bool,
    /// The public URL concon is served at (`server.base_url`, normalised: no
    /// trailing slash). User IRIs are minted under it (issue #18).
    pub base_url: String,
}

/// The base URL of the in-memory test state ([`AppState::new`]).
pub const TEST_BASE_URL: &str = "http://localhost:3000";

/// Read the optional write-only ingest token from the environment.
fn ingest_token_from_env() -> Option<String> {
    std::env::var("CONCON_INGEST_TOKEN")
        .ok()
        .filter(|s| !s.is_empty())
}

impl AppState {
    /// Create AppState with in-memory stores (for tests).
    pub fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let store_manager = StoreManager::new_in_memory()?;

        let mut env = minijinja::Environment::new();
        env.set_loader(minijinja::path_loader("templates"));

        Ok(Self {
            store_manager: Arc::new(store_manager),
            session_store: Arc::new(SessionStore::new()),
            templates: Arc::new(env),
            files_dir: PathBuf::new(),
            grobid_url: String::new(),
            ingest_token: ingest_token_from_env(),
            secure_cookies: true,
            base_url: TEST_BASE_URL.to_string(),
        })
    }

    /// Create AppState with persistent stores on disk.
    pub fn new_persistent(
        data_dir: &str,
        files_dir: &str,
        grobid_url: &str,
        secure_cookies: bool,
        base_url: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let store_manager = StoreManager::new_persistent(data_dir)?;

        let mut env = minijinja::Environment::new();
        env.set_loader(minijinja::path_loader("templates"));

        let files_path = PathBuf::from(files_dir);
        std::fs::create_dir_all(&files_path)?;

        Ok(Self {
            store_manager: Arc::new(store_manager),
            session_store: Arc::new(SessionStore::new()),
            templates: Arc::new(env),
            files_dir: files_path,
            grobid_url: grobid_url.to_string(),
            ingest_token: ingest_token_from_env(),
            secure_cookies,
            base_url: base_url.to_string(),
        })
    }
}
