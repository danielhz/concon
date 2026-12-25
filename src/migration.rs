use std::collections::HashMap;
use std::path::{Path, PathBuf};

use oxigraph::model::{GraphNameRef, NamedNode, NamedOrBlankNode, Quad, QuadRef, Term};
use oxigraph::sparql::QueryResults;
use oxigraph::store::Store;

use crate::auth;
use crate::store::{ANNOTATIONS_GRAPH, DCTERMS_CREATOR, MLIPE_NS, sparql_query, sparql_update};

/// The schema version expected by this build of the application.
pub const CURRENT_SCHEMA_VERSION: u32 = 3;

const SYSTEM_IRI: &str = "https://mlipe.2mia.org/system";

/// Read the schema version from the system store.
/// Returns 1 if no version triple exists (pre-versioning data).
pub fn get_schema_version(store: &Store) -> u32 {
    let query = format!(
        r#"
        PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
        SELECT ?v WHERE {{
            <{SYSTEM_IRI}> mlipe:schemaVersion ?v .
        }}
        LIMIT 1
        "#,
    );

    if let Ok(QueryResults::Solutions(solutions)) = sparql_query(store, &query) {
        for solution in solutions.flatten() {
            if let Some(val) = solution.get("v") {
                let s = auth::strip_literal(&val.to_string());
                if let Ok(v) = s.parse::<u32>() {
                    return v;
                }
            }
        }
    }
    1
}

/// Check that the system store schema version matches what the app expects.
/// Returns Ok if compatible, Err with instructions if not.
pub fn check_schema_version(store: &Store) -> Result<(), String> {
    let version = get_schema_version(store);
    if version == CURRENT_SCHEMA_VERSION {
        Ok(())
    } else if version < CURRENT_SCHEMA_VERSION {
        Err(format!(
            "Data schema version {} is older than expected version {}. \
             Run `./target/release/migrate` to upgrade.",
            version, CURRENT_SCHEMA_VERSION
        ))
    } else {
        Err(format!(
            "Data schema version {} is newer than expected version {}. \
             Upgrade the application to a newer version.",
            version, CURRENT_SCHEMA_VERSION
        ))
    }
}

/// Copy the entire data directory to a timestamped backup.
/// Returns the path to the backup directory.
pub fn backup_data(data_dir: &str) -> Result<PathBuf, String> {
    let src = Path::new(data_dir);
    if !src.exists() {
        return Err(format!("Data directory '{}' does not exist", data_dir));
    }

    let timestamp = chrono::Utc::now().format("%Y%m%dT%H%M%SZ");
    let mut backup_name = format!("{}.backup-{}", data_dir, timestamp);
    // Two runs within one second (a migration followed by a rebase) must
    // not merge into one backup directory.
    let mut n = 1;
    while Path::new(&backup_name).exists() {
        n += 1;
        backup_name = format!("{}.backup-{}-{}", data_dir, timestamp, n);
    }
    let dest = Path::new(&backup_name);

    copy_dir_recursive(src, dest)
        .map_err(|e| format!("Failed to create backup at '{}': {}", backup_name, e))?;

    Ok(dest.to_path_buf())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        let result = if file_type.is_dir() {
            copy_dir_recursive(&src_path, &dst_path)
        } else {
            std::fs::copy(&src_path, &dst_path).map(|_| ())
        };
        match result {
            Ok(()) => {}
            // A store that was just closed may still be dropping obsolete
            // files (RocksDB cleans up in the background): a file listed a
            // moment ago and gone now was not part of the data.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                tracing::debug!(
                    "backup: {} vanished while copying; skipped",
                    src_path.display()
                );
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Run all pending migrations from the current version to
/// CURRENT_SCHEMA_VERSION. `base_url` is the configured `server.base_url`
/// (migration 2→3 mints user IRIs under it).
pub fn migrate(data_dir: &str, store: &Store, base_url: &str) -> Result<(), String> {
    let mut version = get_schema_version(store);

    if version == CURRENT_SCHEMA_VERSION {
        tracing::info!(
            "Schema is already at version {}, nothing to migrate",
            version
        );
        return Ok(());
    }

    if version > CURRENT_SCHEMA_VERSION {
        return Err(format!(
            "Schema version {} is newer than expected {}. Cannot downgrade.",
            version, CURRENT_SCHEMA_VERSION
        ));
    }

    tracing::info!("Current schema version: {}", version);
    tracing::info!("Target schema version: {}", CURRENT_SCHEMA_VERSION);

    // Create backup before any changes
    let backup_path = backup_data(data_dir)?;
    tracing::info!("Backup created at: {}", backup_path.display());

    // Run migrations in order
    while version < CURRENT_SCHEMA_VERSION {
        let next = version + 1;
        tracing::info!("Migrating {} → {} ...", version, next);

        match version {
            1 => migrate_v1_to_v2(data_dir, store)?,
            2 => {
                let report = migrate_v2_to_v3(data_dir, store, base_url)?;
                tracing::info!("  {report}");
            }
            _ => return Err(format!("No migration defined for {} → {}", version, next)),
        }

        set_schema_version(store, next)?;
        version = next;
        tracing::info!("Migration to version {} complete", version);
    }

    Ok(())
}

fn set_schema_version(store: &Store, version: u32) -> Result<(), String> {
    // Remove old version triple if any
    let delete = format!(
        r#"
        PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
        DELETE WHERE {{
            <{SYSTEM_IRI}> mlipe:schemaVersion ?old .
        }}
        "#,
    );
    let _ = sparql_update(store, &delete);

    // Insert new version
    let insert = format!(
        r#"
        PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
        INSERT DATA {{
            <{SYSTEM_IRI}> mlipe:schemaVersion {version} .
        }}
        "#,
    );
    sparql_update(store, &insert).map_err(|e| e.to_string())
}

/// Migration 1→2: Qualify dataset names with owning team path.
///
/// - Reads all datasets and their owning teams from the system store
/// - Resolves each team to a path (e.g., "root", "materials", "materials/atomistic")
/// - Renames mlipe:datasetName from "foo" to "root/foo" (or appropriate team path)
/// - Moves disk directories accordingly
fn migrate_v1_to_v2(data_dir: &str, store: &Store) -> Result<(), String> {
    // Get all datasets with their names and owning teams
    let query = r#"
        PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
        SELECT ?ds ?name ?team ?teamName WHERE {
            ?ds a mlipe:Dataset ;
                mlipe:datasetName ?name .
            ?team mlipe:ownsDataset ?ds ;
                  mlipe:teamName ?teamName .
        }
    "#;

    let mut renames: Vec<(String, String, String)> = Vec::new(); // (ds_iri, old_name, new_name)

    if let Ok(QueryResults::Solutions(solutions)) = sparql_query(store, query) {
        for solution in solutions.flatten() {
            let ds_iri = solution
                .get("ds")
                .map(|v| v.to_string())
                .unwrap_or_default();
            let old_name = solution
                .get("name")
                .map(|v| auth::strip_literal(&v.to_string()))
                .unwrap_or_default();
            let team_iri = solution
                .get("team")
                .map(|v| v.to_string())
                .unwrap_or_default();

            // Resolve team path from IRI
            let team_path = resolve_team_path_from_iri(store, &team_iri);

            let new_name = format!("{}/{}", team_path, old_name);

            if old_name != new_name {
                renames.push((ds_iri, old_name, new_name));
            }
        }
    }

    let datasets_dir = Path::new(data_dir).join("datasets");

    for (ds_iri, old_name, new_name) in &renames {
        tracing::info!("  Renaming dataset '{}' → '{}'", old_name, new_name);

        // Move disk directory
        let old_path = datasets_dir.join(old_name);
        let new_path = datasets_dir.join(new_name);
        if old_path.exists() {
            if let Some(parent) = new_path.parent() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    format!("Failed to create directory {}: {}", parent.display(), e)
                })?;
            }
            std::fs::rename(&old_path, &new_path).map_err(|e| {
                format!(
                    "Failed to move {} → {}: {}",
                    old_path.display(),
                    new_path.display(),
                    e
                )
            })?;
        }

        // Update dataset name in system store
        let ds_iri_clean = ds_iri.trim_matches(|c| c == '<' || c == '>');
        let update = format!(
            r#"
            PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
            DELETE {{ <{ds_iri_clean}> mlipe:datasetName "{old_name}" }}
            INSERT {{ <{ds_iri_clean}> mlipe:datasetName "{new_name}" }}
            WHERE {{ <{ds_iri_clean}> mlipe:datasetName "{old_name}" }}
            "#,
        );
        sparql_update(store, &update)
            .map_err(|e| format!("Failed to update dataset name: {}", e))?;
    }

    tracing::info!("  Migrated {} dataset(s)", renames.len());
    Ok(())
}

/// Resolve a team IRI to its path by walking parent teams.
/// E.g., root team → "root", a child team → "root/materials".
/// For migration purposes, we build the path from team names.
fn resolve_team_path_from_iri(store: &Store, team_iri: &str) -> String {
    let iri = team_iri.trim_matches(|c| c == '<' || c == '>');
    let mut segments = Vec::new();

    let mut current_iri = iri.to_string();
    loop {
        // Get team name and parent
        let query = format!(
            r#"
            PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
            SELECT ?name ?parent WHERE {{
                <{current_iri}> mlipe:teamName ?name .
                OPTIONAL {{ <{current_iri}> mlipe:hasParentTeam ?parent }}
            }}
            LIMIT 1
            "#,
        );

        let mut name = None;
        let mut parent = None;

        if let Ok(QueryResults::Solutions(solutions)) = sparql_query(store, &query) {
            for solution in solutions.flatten() {
                name = solution
                    .get("name")
                    .map(|v| auth::strip_literal(&v.to_string()));
                parent = solution.get("parent").map(|v| {
                    v.to_string()
                        .trim_matches(|c| c == '<' || c == '>')
                        .to_string()
                });
            }
        }

        match name {
            Some(n) => segments.push(n),
            None => break,
        }

        match parent {
            Some(p) => current_iri = p,
            None => break, // reached root
        }
    }

    segments.reverse();
    segments.join("/")
}

// ───────────────────────── 2 → 3: stable user identity (issue #18) ─────────────────────────

/// What a user-identity migration ([`migrate_v2_to_v3`], [`rebase_user_iris`])
/// changed. Every count is zero on a second run.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UserIdentityReport {
    /// Users that got a new IRI under the base URL (the old one kept as
    /// `mlipe:formerIri`).
    pub users_rebased: usize,
    /// System-store quads rewritten to the new IRIs (memberships, admin
    /// roles, `hasRole`, …), the user's own triples included.
    pub system_quads_rewritten: usize,
    /// Datasets whose annotations graph was visited.
    pub datasets_visited: usize,
    /// `dcterms:creator` values rewritten in annotations graphs: username
    /// literals turned into user IRIs, and former IRIs into current ones.
    pub note_authors_rewritten: usize,
    /// Usernames found on notes that matched no account and were reserved
    /// (a `mlipe:DeletedUser` record), so those notes read "deleted user".
    pub reserved_usernames: Vec<String>,
    /// File catalogs visited.
    pub catalogs_visited: usize,
    /// Catalog quads rewritten (`mlipe:uploadedBy` and any other reference).
    pub catalog_quads_rewritten: usize,
}

impl std::fmt::Display for UserIdentityReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "users rebased: {}; system quads rewritten: {}; datasets visited: {}; \
             note authors rewritten: {}; usernames reserved: {} ({}); \
             catalogs visited: {}; catalog quads rewritten: {}",
            self.users_rebased,
            self.system_quads_rewritten,
            self.datasets_visited,
            self.note_authors_rewritten,
            self.reserved_usernames.len(),
            self.reserved_usernames.join(", "),
            self.catalogs_visited,
            self.catalog_quads_rewritten
        )
    }
}

fn mlipe(local: &str) -> NamedNode {
    NamedNode::new_unchecked(format!("{MLIPE_NS}{local}"))
}

/// Migration 2→3 (issue #18): users get opaque IRIs under the base URL, and
/// every reference to a user names the user IRI.
///
/// - every account (active or deleted) whose IRI is not under
///   `<base_url>/_users/` gets a fresh `<base_url>/_users/<uuid>`; all its
///   system-store quads (its own triples, team memberships, admin roles,
///   role grants) are rewritten and the old IRI is kept as
///   `mlipe:formerIri`;
/// - in every dataset's annotations graph, `dcterms:creator "<username>"`
///   becomes `dcterms:creator <user IRI>`; a username that matches no account
///   is reserved as a deleted user first, so the note reads "deleted user";
///   a creator that is a former IRI becomes the current one;
/// - in every team's file catalog, every reference to a former IRI
///   (`mlipe:uploadedBy`) becomes the current one.
///
/// Idempotent: a second run finds nothing to rename or rewrite. Logs what it
/// changed. The same steps serve [`rebase_user_iris`] after a base-URL
/// change; the data graphs of datasets are never touched.
fn migrate_v2_to_v3(
    data_dir: &str,
    store: &Store,
    base_url: &str,
) -> Result<UserIdentityReport, String> {
    rewrite_user_identity(data_dir, store, base_url)
}

/// Re-run the user-identity rewrite on a store that is already at the
/// current schema version — after `server.base_url` changed (a host move),
/// so that user IRIs follow it. Backs up `data_dir` first, like a migration.
pub fn rebase_user_iris(
    data_dir: &str,
    store: &Store,
    base_url: &str,
) -> Result<UserIdentityReport, String> {
    let version = get_schema_version(store);
    if version != CURRENT_SCHEMA_VERSION {
        return Err(format!(
            "Schema version {version} is not the current {CURRENT_SCHEMA_VERSION}: run the \
             migration first (`migrate` without options)"
        ));
    }
    let backup_path = backup_data(data_dir)?;
    tracing::info!("Backup created at: {}", backup_path.display());
    let report = rewrite_user_identity(data_dir, store, base_url)?;
    tracing::info!("{report}");
    Ok(report)
}

/// The on-disk driver of [`rewrite_user_identity_in`]: opens every dataset
/// registered in the system store and every file catalog under
/// `<data_dir>/catalogs`.
fn rewrite_user_identity(
    data_dir: &str,
    store: &Store,
    base_url: &str,
) -> Result<UserIdentityReport, String> {
    let datasets_dir = Path::new(data_dir).join("datasets");
    let mut datasets = Vec::new();
    for name in dataset_names(store) {
        let path = datasets_dir.join(&name);
        if !path.exists() {
            tracing::warn!(
                "  dataset '{name}' has no store at {}; skipped",
                path.display()
            );
            continue;
        }
        let ds = Store::open(&path).map_err(|e| format!("Failed to open dataset '{name}': {e}"))?;
        datasets.push((name, ds));
    }
    let mut catalogs = Vec::new();
    let mut dirs = vec![Path::new(data_dir).join("catalogs")];
    while let Some(dir) = dirs.pop() {
        if !dir.is_dir() {
            continue;
        }
        if dir.join("CURRENT").is_file() {
            // A RocksDB store: a team's catalog (keyed by its path).
            let cat = Store::open(&dir)
                .map_err(|e| format!("Failed to open catalog at {}: {e}", dir.display()))?;
            catalogs.push((dir.display().to_string(), cat));
            continue;
        }
        for entry in std::fs::read_dir(&dir).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            if entry.path().is_dir() {
                dirs.push(entry.path());
            }
        }
    }
    rewrite_user_identity_in(store, base_url, &datasets, &catalogs)
}

/// The qualified names of the datasets registered in the system store.
fn dataset_names(store: &Store) -> Vec<String> {
    let q = r#"PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
        SELECT ?name WHERE { ?ds a mlipe:Dataset ; mlipe:datasetName ?name } ORDER BY ?name"#;
    let mut names = Vec::new();
    if let Ok(QueryResults::Solutions(sols)) = sparql_query(store, q) {
        for sol in sols.flatten() {
            if let Some(Term::Literal(l)) = sol.get("name") {
                names.push(l.value().to_string());
            }
        }
    }
    names
}

/// The user-identity rewrite over given stores (so it can run in memory):
/// the system store, the datasets (name, store) and the catalogs (label,
/// store). See [`migrate_v2_to_v3`].
pub fn rewrite_user_identity_in(
    system: &Store,
    base_url: &str,
    datasets: &[(String, Store)],
    catalogs: &[(String, Store)],
) -> Result<UserIdentityReport, String> {
    let mut report = UserIdentityReport::default();

    // 1. Users: mint IRIs under the base URL for every account that is not
    //    there yet, and rewrite the system store.
    let prefix = format!("{}{}", base_url.trim_end_matches('/'), auth::USERS_PATH);
    let to_rebase: Vec<NamedNode> = user_nodes(system)
        .into_iter()
        .filter(|u| !u.as_str().starts_with(&prefix))
        .collect();
    if !to_rebase.is_empty() {
        let p_former = mlipe("formerIri");
        let g = GraphNameRef::DefaultGraph;
        let mut tx = system.start_transaction().map_err(|e| e.to_string())?;
        for old in &to_rebase {
            let new = auth::mint_user_iri(base_url)?;
            let as_subject: Vec<Quad> = tx
                .quads_for_pattern(Some(old.as_ref().into()), None, None, None)
                .collect::<Result<_, _>>()
                .map_err(|e| e.to_string())?;
            let as_object: Vec<Quad> = tx
                .quads_for_pattern(None, None, Some(old.as_ref().into()), None)
                .collect::<Result<_, _>>()
                .map_err(|e| e.to_string())?;
            for q in &as_subject {
                tx.remove(q);
                tx.insert(QuadRef::new(&new, &q.predicate, &q.object, &q.graph_name));
            }
            for q in &as_object {
                tx.remove(q);
                tx.insert(QuadRef::new(&q.subject, &q.predicate, &new, &q.graph_name));
            }
            tx.insert(QuadRef::new(&new, &p_former, old, g));
            report.system_quads_rewritten += as_subject.len() + as_object.len();
            report.users_rebased += 1;
            tracing::info!("  user <{}> → <{}>", old.as_str(), new.as_str());
        }
        tx.commit().map_err(|e| e.to_string())?;
    }

    // 2. Notes: creators by name become creators by IRI; former IRIs become
    //    current ones.
    let former = former_iri_map(system);
    let mut names: HashMap<String, NamedNode> = HashMap::new();
    for (name, ds) in datasets {
        report.datasets_visited += 1;
        let graph = NamedNode::new_unchecked(ANNOTATIONS_GRAPH);
        let p_creator = NamedNode::new_unchecked(DCTERMS_CREATOR);
        let creators: Vec<Quad> = ds
            .quads_for_pattern(
                None,
                Some(p_creator.as_ref()),
                None,
                Some(graph.as_ref().into()),
            )
            .collect::<Result<_, _>>()
            .map_err(|e| format!("dataset '{name}': {e}"))?;
        let mut tx = ds
            .start_transaction()
            .map_err(|e| format!("dataset '{name}': {e}"))?;
        let mut changed = 0;
        for q in &creators {
            let target = match &q.object {
                Term::Literal(l) => {
                    let username = l.value();
                    let node = match names.get(username) {
                        Some(n) => n.clone(),
                        None => {
                            let existed = auth::user_by_username(system, username).is_some();
                            let n = auth::reserve_username(system, base_url, username)?;
                            if !existed {
                                report.reserved_usernames.push(username.to_string());
                                tracing::info!(
                                    "  note author {username:?} matches no account: reserved as a deleted user <{}>",
                                    n.as_str()
                                );
                            }
                            names.insert(username.to_string(), n.clone());
                            n
                        }
                    };
                    Some(node)
                }
                Term::NamedNode(n) => former.get(n.as_str()).cloned(),
                _ => None,
            };
            if let Some(new) = target {
                tx.remove(q);
                tx.insert(QuadRef::new(&q.subject, &q.predicate, &new, &q.graph_name));
                changed += 1;
            }
        }
        tx.commit().map_err(|e| format!("dataset '{name}': {e}"))?;
        if changed > 0 {
            tracing::info!("  dataset '{name}': {changed} note author(s) rewritten");
        }
        report.note_authors_rewritten += changed;
    }
    report.reserved_usernames.sort();

    // 3. Catalogs: every reference to a former IRI becomes the current one.
    for (label, cat) in catalogs {
        report.catalogs_visited += 1;
        let mut changed = 0;
        let mut tx = cat
            .start_transaction()
            .map_err(|e| format!("catalog {label}: {e}"))?;
        for (old, new) in &former {
            let old_node = NamedNode::new_unchecked(old);
            let as_object: Vec<Quad> = tx
                .quads_for_pattern(None, None, Some(old_node.as_ref().into()), None)
                .collect::<Result<_, _>>()
                .map_err(|e| e.to_string())?;
            let as_subject: Vec<Quad> = tx
                .quads_for_pattern(Some(old_node.as_ref().into()), None, None, None)
                .collect::<Result<_, _>>()
                .map_err(|e| e.to_string())?;
            for q in &as_object {
                tx.remove(q);
                tx.insert(QuadRef::new(&q.subject, &q.predicate, new, &q.graph_name));
            }
            for q in &as_subject {
                tx.remove(q);
                tx.insert(QuadRef::new(new, &q.predicate, &q.object, &q.graph_name));
            }
            changed += as_object.len() + as_subject.len();
        }
        tx.commit().map_err(|e| format!("catalog {label}: {e}"))?;
        if changed > 0 {
            tracing::info!("  catalog {label}: {changed} quad(s) rewritten");
        }
        report.catalog_quads_rewritten += changed;
    }

    Ok(report)
}

/// Every named node carrying a `mlipe:username` (active and deleted
/// accounts), sorted for stable logs.
fn user_nodes(system: &Store) -> Vec<NamedNode> {
    let mut nodes: Vec<NamedNode> = system
        .quads_for_pattern(None, Some(mlipe("username").as_ref()), None, None)
        .filter_map(Result::ok)
        .filter_map(|q| match q.subject {
            NamedOrBlankNode::NamedNode(n) => Some(n),
            _ => None,
        })
        .collect();
    nodes.sort();
    nodes.dedup();
    nodes
}

/// `former IRI → current user node`, from every `mlipe:formerIri` of a user.
fn former_iri_map(system: &Store) -> HashMap<String, NamedNode> {
    let mut map = HashMap::new();
    for q in system
        .quads_for_pattern(None, Some(mlipe("formerIri").as_ref()), None, None)
        .filter_map(Result::ok)
    {
        if let (NamedOrBlankNode::NamedNode(cur), Term::NamedNode(old)) = (q.subject, q.object) {
            map.insert(old.into_string(), cur);
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::sparql_update;

    const BASE: &str = "https://kg.example.org";
    const OLD: &str = "https://mlipe.2mia.org/users/";
    const TEAMS: &str = "https://mlipe.2mia.org/teams/";

    /// A v2-shaped system store: three teams, users under the old
    /// username-derived IRIs (one of them a root admin, one with a role),
    /// one dataset; plus a dataset with notes by a known user, by an
    /// unknown one, and one already by IRI; plus a catalog with an uploader.
    fn v2_world() -> (Store, Store, Store) {
        let system = Store::new().unwrap();
        sparql_update(
            &system,
            &format!(
                r#"PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
                INSERT DATA {{
                  <https://mlipe.2mia.org/system> mlipe:schemaVersion 2 .
                  <{TEAMS}root> a mlipe:Team ; mlipe:teamName "root" ;
                      mlipe:hasMember <{OLD}alice@example.org>, <{OLD}bob@example.org> ;
                      mlipe:hasAdmin <{OLD}alice@example.org> .
                  <{TEAMS}materials> a mlipe:Team ; mlipe:teamName "materials" ;
                      mlipe:hasParentTeam <{TEAMS}root> ; mlipe:hasMember <{OLD}bob@example.org> .
                  <{TEAMS}materials/atomistic> a mlipe:Team ; mlipe:teamName "atomistic" ;
                      mlipe:hasParentTeam <{TEAMS}materials> ; mlipe:hasAdmin <{OLD}bob@example.org> .
                  <{OLD}alice@example.org> a mlipe:User ; mlipe:username "alice@example.org" ; mlipe:passwordHash "h" .
                  <{OLD}bob@example.org> a mlipe:User ; mlipe:username "bob@example.org" ; mlipe:passwordHash "h" ;
                      mlipe:hasRole <https://mlipe.2mia.org/roles/bob> .
                  <https://mlipe.2mia.org/roles/bob> mlipe:roleInTeam <{TEAMS}materials> ; mlipe:permitsAction mlipe:QueryAction .
                  <https://mlipe.2mia.org/datasets/materials/d> a mlipe:Dataset ; mlipe:datasetName "materials/d" ;
                      mlipe:hasVisibility mlipe:PublicVisibility .
                  <{TEAMS}materials> mlipe:ownsDataset <https://mlipe.2mia.org/datasets/materials/d> .
                }}"#
            ),
        )
        .unwrap();
        let dataset = Store::new().unwrap();
        sparql_update(
            &dataset,
            &format!(
                r#"PREFIX dcterms: <http://purl.org/dc/terms/>
                INSERT DATA {{
                  GRAPH <{ANNOTATIONS_GRAPH}> {{
                    <urn:n1> dcterms:creator "alice@example.org" ; <http://www.w3.org/ns/oa#hasBody> "one" .
                    <urn:n2> dcterms:creator "ghost@example.org" ; <http://www.w3.org/ns/oa#hasBody> "two" .
                    <urn:n3> dcterms:creator "ghost@example.org" ; <http://www.w3.org/ns/oa#hasBody> "three" .
                    <urn:n4> dcterms:creator <{OLD}bob@example.org> ; <http://www.w3.org/ns/oa#hasBody> "four" .
                  }}
                  GRAPH <urn:data> {{ <urn:x> dcterms:creator "alice@example.org" }}
                }}"#
            ),
        )
        .unwrap();
        let catalog = Store::new().unwrap();
        sparql_update(
            &catalog,
            &format!(
                r#"PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
                INSERT DATA {{ <https://mlipe.2mia.org/files/f1> a mlipe:File ; mlipe:uploadedBy <{OLD}bob@example.org> }}"#
            ),
        )
        .unwrap();
        (system, dataset, catalog)
    }

    fn creator_of(ds: &Store, note: &str) -> Term {
        let n = NamedNode::new(note).unwrap();
        ds.quads_for_pattern(
            Some(n.as_ref().into()),
            Some(NamedNode::new_unchecked(DCTERMS_CREATOR).as_ref()),
            None,
            None,
        )
        .next()
        .unwrap()
        .unwrap()
        .object
    }

    #[test]
    fn v2_to_v3_rewrites_every_reference_and_is_idempotent() {
        let (system, dataset, catalog) = v2_world();
        let datasets = vec![("materials/d".to_string(), dataset)];
        let catalogs = vec![("materials".to_string(), catalog)];

        let report = rewrite_user_identity_in(&system, BASE, &datasets, &catalogs).unwrap();
        assert_eq!(report.users_rebased, 2);
        // alice: 3 own + member + admin = 5; bob: 4 own + 2 member + admin = 7.
        assert_eq!(report.system_quads_rewritten, 12);
        assert_eq!(report.datasets_visited, 1);
        assert_eq!(report.note_authors_rewritten, 4);
        assert_eq!(
            report.reserved_usernames,
            vec!["ghost@example.org".to_string()]
        );
        assert_eq!(report.catalogs_visited, 1);
        assert_eq!(report.catalog_quads_rewritten, 1);

        // Users: new opaque IRIs under the base URL, former IRI kept, every
        // membership/role moved; nothing references the old IRIs.
        let alice = auth::user_by_username(&system, "alice@example.org").unwrap();
        let bob = auth::user_by_username(&system, "bob@example.org").unwrap();
        for (u, old) in [(&alice, "alice@example.org"), (&bob, "bob@example.org")] {
            assert!(
                u.iri.starts_with("https://kg.example.org/_users/"),
                "{}",
                u.iri
            );
            assert!(!u.iri.contains("example.org/users"), "{}", u.iri);
            assert_eq!(u.former_iris, vec![format!("{OLD}{old}")]);
            assert!(!u.deleted);
            // Nothing names the old IRI any more, except the `formerIri`
            // record itself.
            let old_node = NamedNode::new(format!("{OLD}{old}")).unwrap();
            assert_eq!(
                system
                    .quads_for_pattern(Some(old_node.as_ref().into()), None, None, None)
                    .count(),
                0
            );
            let refs: Vec<Quad> = system
                .quads_for_pattern(None, None, Some(old_node.as_ref().into()), None)
                .flatten()
                .collect();
            assert_eq!(refs.len(), 1, "{refs:?}");
            assert_eq!(refs[0].predicate, mlipe("formerIri"));
        }
        assert!(auth::is_root_admin(&system, &alice.iri));
        assert!(auth::is_team_admin(
            &system,
            &bob.iri,
            &format!("{TEAMS}materials/atomistic")
        ));
        assert_eq!(auth::get_user_member_teams(&system, &bob.iri).len(), 2);
        assert!(auth::can_access_files(
            &system,
            &bob.iri,
            &format!("{TEAMS}materials"),
            auth::FileAction::Read
        ));
        assert!(users_not_under(&system).is_empty());

        // Notes: known names → the user IRI; unknown → a reserved deleted
        // user; an old IRI → the new one; the data graph is untouched.
        let ds = &datasets[0].1;
        let alice_node = NamedNode::new(&alice.iri).unwrap();
        assert_eq!(creator_of(ds, "urn:n1"), Term::NamedNode(alice_node));
        let ghost = auth::user_by_username(&system, "ghost@example.org").unwrap();
        assert!(ghost.deleted);
        let ghost_node = NamedNode::new(&ghost.iri).unwrap();
        assert_eq!(
            creator_of(ds, "urn:n2"),
            Term::NamedNode(ghost_node.clone())
        );
        assert_eq!(creator_of(ds, "urn:n3"), Term::NamedNode(ghost_node));
        assert_eq!(
            creator_of(ds, "urn:n4"),
            Term::NamedNode(NamedNode::new(&bob.iri).unwrap())
        );
        let data_creator = ds
            .quads_for_pattern(
                Some(NamedNode::new_unchecked("urn:x").as_ref().into()),
                None,
                None,
                None,
            )
            .next()
            .unwrap()
            .unwrap()
            .object;
        assert_eq!(data_creator.to_string(), "\"alice@example.org\"");

        // Catalog: the uploader follows.
        let cat = &catalogs[0].1;
        let uploaded_by = cat
            .quads_for_pattern(None, Some(mlipe("uploadedBy").as_ref()), None, None)
            .next()
            .unwrap()
            .unwrap()
            .object;
        assert_eq!(
            uploaded_by,
            Term::NamedNode(NamedNode::new(&bob.iri).unwrap())
        );

        // Second run: nothing changes.
        let again = rewrite_user_identity_in(&system, BASE, &datasets, &catalogs).unwrap();
        assert_eq!(
            again,
            UserIdentityReport {
                datasets_visited: 1,
                catalogs_visited: 1,
                ..Default::default()
            }
        );
        assert_eq!(
            auth::user_by_username(&system, "alice@example.org"),
            Some(alice.clone())
        );
        assert_eq!(
            auth::user_by_username(&system, "bob@example.org"),
            Some(bob.clone())
        );
        assert_eq!(
            auth::user_by_username(&system, "ghost@example.org"),
            Some(ghost)
        );

        // A base-URL change rebases again: new IRIs, both former IRIs kept,
        // notes and catalog follow, deleted records included.
        let moved =
            rewrite_user_identity_in(&system, "https://new.example.org", &datasets, &catalogs)
                .unwrap();
        assert_eq!(moved.users_rebased, 3, "alice, bob and the reserved ghost");
        assert_eq!(moved.note_authors_rewritten, 4);
        assert_eq!(moved.catalog_quads_rewritten, 1);
        assert!(moved.reserved_usernames.is_empty());
        let alice2 = auth::user_by_username(&system, "alice@example.org").unwrap();
        assert!(alice2.iri.starts_with("https://new.example.org/_users/"));
        let mut expected = vec![format!("{OLD}alice@example.org"), alice.iri.clone()];
        expected.sort();
        assert_eq!(alice2.former_iris, expected);
        assert_eq!(
            creator_of(ds, "urn:n1"),
            Term::NamedNode(NamedNode::new(&alice2.iri).unwrap())
        );
        assert!(auth::is_root_admin(&system, &alice2.iri));
    }

    fn users_not_under(system: &Store) -> Vec<String> {
        auth::users_not_under(system, BASE)
    }

    /// The whole migration on disk: a v2 data directory with a system store,
    /// a dataset store and a nested catalog store, as `migrate` finds them.
    /// It backs up, migrates, stamps version 3, and a second `migrate` is a
    /// no-op; `rebase_user_iris` then works on the migrated store.
    #[test]
    fn migrate_on_disk_v2_to_v3() {
        let dir = std::env::temp_dir().join(format!("concon-mig-{}", uuid::Uuid::new_v4()));
        let data = dir.join("data");
        for sub in [
            "system",
            "datasets/materials/d",
            "catalogs/materials/atomistic",
        ] {
            std::fs::create_dir_all(data.join(sub)).unwrap();
        }
        let (mem_sys, mem_ds, mem_cat) = v2_world();
        let copy = |from: &Store, to: &Store| {
            for q in from.iter().flatten() {
                to.insert(&q).unwrap();
            }
        };
        {
            let system = Store::open(data.join("system")).unwrap();
            let ds = Store::open(data.join("datasets/materials/d")).unwrap();
            let cat = Store::open(data.join("catalogs/materials/atomistic")).unwrap();
            copy(&mem_sys, &system);
            copy(&mem_ds, &ds);
            copy(&mem_cat, &cat);
            assert_eq!(get_schema_version(&system), 2);
            assert!(check_schema_version(&system).is_err());
        }
        let cwd = std::env::current_dir().unwrap();
        let data_dir = data.to_str().unwrap().to_string();
        {
            let system = Store::open(data.join("system")).unwrap();
            migrate(&data_dir, &system, BASE).unwrap();
            assert_eq!(get_schema_version(&system), 3);
            check_schema_version(&system).unwrap();
            let alice = auth::user_by_username(&system, "alice@example.org").unwrap();
            assert!(alice.iri.starts_with("https://kg.example.org/_users/"));
            assert!(
                rebase_user_iris(&data_dir, &system, BASE)
                    .unwrap()
                    .users_rebased
                    == 0
            );
            // Second migrate: already current.
            migrate(&data_dir, &system, BASE).unwrap();
        }
        {
            let ds = Store::open(data.join("datasets/materials/d")).unwrap();
            assert!(matches!(creator_of(&ds, "urn:n2"), Term::NamedNode(_)));
            let cat = Store::open(data.join("catalogs/materials/atomistic")).unwrap();
            let uploaded_by = cat
                .quads_for_pattern(None, Some(mlipe("uploadedBy").as_ref()), None, None)
                .next()
                .unwrap()
                .unwrap()
                .object
                .to_string();
            assert!(
                uploaded_by.starts_with("<https://kg.example.org/_users/"),
                "{uploaded_by}"
            );
        }
        // Backups were taken (one per run that changed something).
        let backups = std::fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".backup-"))
            .count();
        assert!(backups >= 2, "{backups}");
        assert_eq!(std::env::current_dir().unwrap(), cwd);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
