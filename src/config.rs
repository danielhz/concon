use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::auth;

const DEFAULT_CONFIG_PATH: &str = "concon.toml";
const DEFAULT_SYSTEM_DATA_PATH: &str = "system.ttl";

#[derive(Debug, Deserialize, Serialize)]
pub struct Config {
    pub server: ServerConfig,
    pub store: StoreConfig,
    #[serde(default)]
    pub grobid: GrobidConfig,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct GrobidConfig {
    #[serde(default = "default_grobid_url")]
    pub url: String,
}

fn default_grobid_url() -> String {
    "http://localhost:8070".into()
}

impl Default for GrobidConfig {
    fn default() -> Self {
        Self {
            url: default_grobid_url(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    /// The public URL concon is served at (`https://kg.example.org`), chosen
    /// once per deployment: user IRIs are minted under it
    /// (`<base_url>/_users/<uuid>`, issue #18), so changing it changes the
    /// identifiers of every user (see `migrate --rebase-user-iris`). Required,
    /// except that a development setup (`secure_cookies = false`) may omit it
    /// and gets `http://<host>:<port>`; see [`Config::base_url`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    /// Mark the session cookie `Secure` so browsers only send it over HTTPS.
    /// Defaults to `true` (concon is deployed behind TLS); set to `false` only
    /// for local development over plain `http://`, where a `Secure` cookie
    /// would never be sent back and login would appear not to work.
    #[serde(default = "default_secure_cookies")]
    pub secure_cookies: bool,
}

fn default_secure_cookies() -> bool {
    true
}

#[derive(Debug, Deserialize, Serialize)]
pub struct StoreConfig {
    pub system_data: String,
    pub data_dir: String,
    #[serde(default = "default_files_dir")]
    pub files_dir: String,
}

fn default_files_dir() -> String {
    "data/files".into()
}

/// The message printed when `[server] base_url` is missing from a
/// production configuration: it names the setting and shows the line to add.
pub const BASE_URL_MISSING: &str = "[server] base_url is not set in concon.toml. \
Add the public URL concon is served at, for example:\n\n\
[server]\n\
base_url = \"https://kg.example.org\"\n\n\
Choose it once: user IRIs are minted under it (<base_url>/_users/<uuid>), so a \
later change renames every user (see `migrate --rebase-user-iris` in docs/deployment.org). \
A development setup with `secure_cookies = false` may omit it and gets http://<host>:<port>.";

/// Check and normalise a base URL: `http://` or `https://`, a valid IRI, no
/// query or fragment; trailing slashes are dropped so `<base_url>/_users/…`
/// joins cleanly. Returns the normalised form.
pub fn normalize_base_url(raw: &str) -> Result<String, String> {
    let url = raw.trim().trim_end_matches('/');
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(format!(
            "[server] base_url {raw:?} must start with http:// or https://"
        ));
    }
    if url.contains('?') || url.contains('#') {
        return Err(format!(
            "[server] base_url {raw:?} must not contain a query or a fragment"
        ));
    }
    if url.len() == url.find("://").map_or(0, |i| i + 3) {
        return Err(format!("[server] base_url {raw:?} has no host"));
    }
    oxigraph::model::NamedNode::new(url)
        .map_err(|e| format!("[server] base_url {raw:?} is not a valid IRI: {e}"))?;
    Ok(url.to_string())
}

impl Config {
    /// The base URL user IRIs are minted under: `server.base_url`, normalised;
    /// or, when it is absent and `secure_cookies = false` (a development
    /// setup), `http://<host>:<port>`. Absent in a production configuration is
    /// an error whose message says exactly what to add.
    pub fn base_url(&self) -> Result<String, String> {
        match &self.server.base_url {
            Some(url) => normalize_base_url(url),
            None if !self.server.secure_cookies => {
                let host = match self.server.host.as_str() {
                    "0.0.0.0" | "::" | "[::]" => "localhost",
                    h => h,
                };
                Ok(format!("http://{host}:{}", self.server.port))
            }
            None => Err(BASE_URL_MISSING.to_string()),
        }
    }

    /// Parse a configuration file; unlike [`load_or_create`] it never writes
    /// one. For the maintenance binaries, which must not invent a config.
    pub fn load_from(path: &str) -> Result<Config, String> {
        let contents = std::fs::read_to_string(path).map_err(|e| {
            format!("Cannot read {path}: {e}. Run this from the application directory.")
        })?;
        toml::from_str(&contents).map_err(|e| format!("Failed to parse {path}: {e}"))
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            server: ServerConfig {
                host: "0.0.0.0".into(),
                port: 3000,
                base_url: None,
                secure_cookies: default_secure_cookies(),
            },
            store: StoreConfig {
                system_data: DEFAULT_SYSTEM_DATA_PATH.into(),
                data_dir: "data".into(),
                files_dir: default_files_dir(),
            },
            grobid: GrobidConfig::default(),
        }
    }
}

/// Load the config file, or create a default one if it doesn't exist.
pub fn load_or_create() -> Result<Config, Box<dyn std::error::Error>> {
    let path = Path::new(DEFAULT_CONFIG_PATH);

    if path.exists() {
        let contents = std::fs::read_to_string(path)?;
        let config: Config = toml::from_str(&contents)?;
        Ok(config)
    } else {
        let config = Config::default();
        let contents = toml::to_string_pretty(&config)?;
        std::fs::write(path, &contents)?;
        tracing::info!("Created default config file: {}", DEFAULT_CONFIG_PATH);
        Ok(config)
    }
}

/// Ensure the system data Turtle file exists; create it with a default admin
/// user if it doesn't. The admin gets an opaque user IRI under `base_url`
/// (`<base_url>/_users/<uuid>`, issue #18), like every user.
pub fn ensure_system_data(path: &str, base_url: &str) -> Result<(), Box<dyn std::error::Error>> {
    if Path::new(path).exists() {
        return Ok(());
    }

    let admin_user = std::env::var("MLIPE_ADMIN_USER").unwrap_or_else(|_| "admin".into());
    let admin_pass = std::env::var("MLIPE_ADMIN_PASS").unwrap_or_else(|_| "admin".into());
    // The admin username is interpolated into the Turtle seed below, as an IRI
    // path tail and as a literal: `is_valid_username` admits only characters
    // that need no escaping in either position.
    if !auth::is_valid_username(&admin_user) {
        return Err(format!(
            "MLIPE_ADMIN_USER '{admin_user}' is not a valid username \
             (ASCII letters, digits, '_', '-', '.', '@'; no leading '.'; at most {} bytes)",
            auth::MAX_USERNAME_LEN
        )
        .into());
    }
    let password_hash = auth::hash_password(&admin_pass);
    let admin_iri = auth::mint_user_iri(base_url)?;
    // Stamp the current schema version so a fresh store starts at it; a seed
    // without this defaults to v1 and the startup version check would panic.
    let version = crate::migration::CURRENT_SCHEMA_VERSION;

    let ttl = format!(
        r#"@prefix mlipe: <https://mlipe.2mia.org/ontology#> .

<https://mlipe.2mia.org/system> mlipe:schemaVersion {version} .

<https://mlipe.2mia.org/teams/root> a mlipe:Team ;
    mlipe:teamName "root" ;
    mlipe:hasMember <{admin_iri}> ;
    mlipe:hasAdmin <{admin_iri}> .

<{admin_iri}> a mlipe:User ;
    mlipe:username "{admin_user}" ;
    mlipe:passwordHash "{password_hash}" .
"#,
        admin_iri = admin_iri.as_str(),
    );

    std::fs::write(path, &ttl)?;
    tracing::info!(
        "Created default system data file: {} (admin user: '{}')",
        path,
        admin_user,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Config;

    /// `cp concon.example.toml concon.toml` must start without edits: the
    /// example must parse into a complete `Config` (it previously omitted the
    /// required `store.data_dir`).
    #[test]
    fn example_config_parses() {
        let contents = std::fs::read_to_string("concon.example.toml")
            .expect("concon.example.toml present at the crate root");
        let _: Config = toml::from_str(&contents).expect("example config parses into Config");
    }

    /// `secure_cookies` is opt-out: a config that omits it gets `true`, and an
    /// explicit `false` (local HTTP development) is honoured.
    #[test]
    fn secure_cookies_defaults_to_true() {
        let minimal = r#"
            [server]
            host = "127.0.0.1"
            port = 3000
            [store]
            system_data = "system.ttl"
            data_dir = "data"
        "#;
        let cfg: Config = toml::from_str(minimal).unwrap();
        assert!(cfg.server.secure_cookies);

        let dev = minimal.replace("port = 3000", "port = 3000\nsecure_cookies = false");
        let cfg: Config = toml::from_str(&dev).unwrap();
        assert!(!cfg.server.secure_cookies);
    }

    /// A freshly-seeded system store must report the current schema version, so
    /// a first-time deploy starts without the version-mismatch panic.
    #[test]
    fn seeded_system_data_is_at_current_schema_version() {
        let path = std::env::temp_dir().join(format!("concon-seed-{}.ttl", std::process::id()));
        let p = path.to_str().unwrap();
        let _ = std::fs::remove_file(p);
        super::ensure_system_data(p, "https://kg.example.org").expect("seed system data");
        let store = oxigraph::store::Store::new().unwrap();
        store
            .load_from_reader(oxigraph::io::RdfFormat::Turtle, std::fs::read(p).unwrap().as_slice())
            .expect("seed is valid turtle");
        assert_eq!(
            crate::migration::get_schema_version(&store),
            crate::migration::CURRENT_SCHEMA_VERSION
        );
        // The admin's IRI is opaque and under the base URL (issue #18).
        let admin = crate::auth::user_by_username(&store, "admin").expect("admin seeded");
        let id = admin
            .iri
            .strip_prefix("https://kg.example.org/_users/")
            .expect("admin IRI under <base_url>/_users/");
        assert!(crate::store::is_uuid(id), "{}", admin.iri);
        assert!(!admin.iri.contains("admin"));
        let _ = std::fs::remove_file(p);
    }

    /// `base_url` is required in production and defaults only for a
    /// development configuration; it is normalised (no trailing slash) and
    /// checked (scheme, no query/fragment).
    #[test]
    fn base_url_is_required_unless_development() {
        let minimal = r#"
            [server]
            host = "127.0.0.1"
            port = 3000
            [store]
            system_data = "system.ttl"
            data_dir = "data"
        "#;
        let cfg: Config = toml::from_str(minimal).unwrap();
        let err = cfg.base_url().unwrap_err();
        assert!(
            err.contains("base_url = \"https://kg.example.org\""),
            "{err}"
        );
        assert_eq!(err, super::BASE_URL_MISSING);

        let dev = minimal.replace("port = 3000", "port = 3000\nsecure_cookies = false");
        let cfg: Config = toml::from_str(&dev).unwrap();
        assert_eq!(cfg.base_url().unwrap(), "http://127.0.0.1:3000");
        let dev_any = dev.replace("127.0.0.1", "0.0.0.0");
        let cfg: Config = toml::from_str(&dev_any).unwrap();
        assert_eq!(cfg.base_url().unwrap(), "http://localhost:3000");

        let prod = minimal.replace(
            "port = 3000",
            "port = 3000\nbase_url = \"https://kg.example.org/\"",
        );
        let cfg: Config = toml::from_str(&prod).unwrap();
        assert_eq!(cfg.base_url().unwrap(), "https://kg.example.org");

        for bad in [
            "kg.example.org",
            "ftp://x",
            "https://",
            "https://x/?a=1",
            "https://x#f",
            "https://a b",
        ] {
            assert!(super::normalize_base_url(bad).is_err(), "{bad}");
        }
        assert_eq!(
            super::normalize_base_url(" https://x.org/concon// ").unwrap(),
            "https://x.org/concon"
        );
    }
}
