//! Who may do what to which object — the one decision point (issue #17).
//!
//! [`allows`] answers "may this principal do this action on this object?".
//! Every read of a dataset or of a team's files goes through it, and the route
//! layer cannot get at the data any other way: the gated accessors below
//! ([`read_dataset`], [`read_team_files`], [`readable_datasets`], …) look up a
//! store *and* check the permission, returning a grant ([`DatasetRead`],
//! [`TeamFiles`]) that the handlers consume. The raw `StoreManager` accessors
//! are not used in `src/routes/` at all (a test in this module scans for them).
//!
//! The rules themselves are documented in `docs/access.org`, together with a
//! table of cases that the access tests read back (so the documentation and
//! the tests cannot drift apart). In short:
//!
//! | object                  | who may read it                                                    |
//! |-------------------------|--------------------------------------------------------------------|
//! | files of a team         | members and admins of the team or of a team above it, and users   |
//! |                         | with a role in one of these teams permitting `FileReadAction`;    |
//! |                         | **except** that root-team membership alone grants nothing         |
//! | team-only dataset       | admins of the owning team or of a team above it, and users with a |
//! |                         | role in one of these teams permitting `QueryAction`               |
//! | logged-in-users dataset | every logged-in user                                               |
//! | public dataset          | everyone                                                           |
//! | anything                | admins of the root team                                            |
//!
//! Write and delete rules are *not* changed by this module (they are out of
//! the scope of issue #17): [`allows`] delegates them to the existing
//! `auth::can_write_dataset` / `auth::can_access_files`, so that there is one
//! entry point today and one place to change tomorrow.
//!
//! A refused read answers exactly like a missing object (404 — see
//! [`not_found`]); a browser page may send an anonymous visitor to the login
//! page instead, but then it does so whether or not the object exists. Reads
//! accept HTTP Basic as well as the session cookie ([`Principal::from_request`]).

use std::collections::HashSet;
use std::ops::Deref;
use std::path::PathBuf;

use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use oxigraph::model::{Literal, NamedNode, NamedOrBlankNode, NamedOrBlankNodeRef, Term, TermRef};
use oxigraph::store::Store;
use tower_cookies::Cookies;

use crate::auth;
use crate::routes::web;
use crate::state::AppState;
use crate::store::{DOC_INDEX_FILE, MLIPE_NS};

// ───────────────────────────── principals ─────────────────────────────

/// Who is asking.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Principal {
    /// No credential at all.
    Anonymous,
    /// A user account, from a session cookie or HTTP Basic. `iri` is the bare
    /// user IRI (no `<…>`); `username` is for display.
    User { iri: String, username: String },
    /// The write-only ingest token (`Authorization: Bearer …`). It carries no
    /// identity: for reads it is treated exactly like [`Principal::Anonymous`].
    Service,
}

impl Principal {
    /// A user principal from a user IRI in either bare or `<…>` form.
    pub fn user(iri: &str, username: &str) -> Self {
        Self::User {
            iri: iri.trim_matches(|c| c == '<' || c == '>').to_string(),
            username: username.to_string(),
        }
    }

    /// The principal of a web session, if any.
    pub fn from_session(session: Option<&auth::Session>) -> Self {
        match session {
            Some(s) => Self::user(&s.user_iri, &s.username),
            None => Self::Anonymous,
        }
    }

    /// Resolve the principal of a request. The session cookie wins; otherwise
    /// the `Authorization` header is consulted: `Basic` credentials name a
    /// user (wrong credentials are a 401, not anonymous), `Bearer` must be the
    /// ingest token (→ [`Principal::Service`]). No header → anonymous.
    #[allow(clippy::result_large_err)] // the `Err` is the ready 401
    pub fn from_request(
        state: &AppState,
        headers: &HeaderMap,
        cookies: &Cookies,
    ) -> Result<Self, Response> {
        if let Some(s) = web::get_username(cookies, state) {
            return Ok(Self::from_session(Some(&s)));
        }
        let Some(value) = headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
        else {
            return Ok(Self::Anonymous);
        };
        if let Some(tok) = value
            .strip_prefix("Bearer ")
            .or_else(|| value.strip_prefix("bearer "))
        {
            return match &state.ingest_token {
                Some(expected) if ct_eq(tok.trim(), expected) => Ok(Self::Service),
                _ => Err(unauthorized()),
            };
        }
        let system = &state.store_manager.system;
        match auth::basic_credentials(value) {
            Some((username, password)) => match auth::find_user_by_username(system, &username) {
                Some((iri, hash)) if auth::verify_password(&password, &hash) => {
                    Ok(Self::user(&iri, &username))
                }
                _ => Err(unauthorized()),
            },
            None => Err(unauthorized()),
        }
    }

    /// Whether this is a logged-in user (the ingest token is not).
    pub fn is_logged_in(&self) -> bool {
        matches!(self, Self::User { .. })
    }

    /// The bare user IRI of a [`Principal::User`].
    pub fn user_iri(&self) -> Option<&str> {
        match self {
            Self::User { iri, .. } => Some(iri),
            _ => None,
        }
    }

    /// The username of a [`Principal::User`], for display.
    pub fn username(&self) -> Option<&str> {
        match self {
            Self::User { username, .. } => Some(username),
            _ => None,
        }
    }

    /// Whether the principal is an admin of the root team.
    pub fn is_root_admin(&self, system: &Store) -> bool {
        self.user_iri()
            .is_some_and(|iri| auth::is_root_admin(system, iri))
    }

    /// The facts the user-display rules need about this principal
    /// (`auth::may_see_username`): their IRI and whether they are a root
    /// admin. Computed once per request and passed down.
    pub fn viewer(&self, system: &Store) -> auth::Viewer<'_> {
        auth::Viewer::new(self.user_iri(), self.is_root_admin(system))
    }
}

/// Constant-time string comparison (length is not secret here; contents are).
pub fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// The 401 sent when a request carries a credential that does not verify, or
/// a privileged endpoint gets none.
pub fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Basic realm=\"concon\"")],
        "Authentication required",
    )
        .into_response()
}

/// The one answer to a refused or missing read: they are indistinguishable.
pub fn not_found() -> Response {
    (StatusCode::NOT_FOUND, "Not found").into_response()
}

// ───────────────────────────── the decision ─────────────────────────────

/// What is being done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Read,
    Write,
    Delete,
}

/// What it is being done to. More kinds will follow; the rules are per kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Object<'a> {
    /// A dataset, by its qualified name (`materials/atomistic/potentials`).
    Dataset(&'a str),
    /// The files (and their catalog) of a team, by team path: `root` or `""`
    /// for the root team, `materials/atomistic` below it.
    TeamFiles(&'a str),
}

/// May `principal` do `action` on `object`? The single rule set; see the
/// module documentation and `docs/access.org`. Unknown objects (a dataset
/// without metadata, a team path that resolves to nothing) are refused.
pub fn allows(system: &Store, principal: &Principal, action: Action, object: Object) -> bool {
    match (action, object) {
        (Action::Read, Object::Dataset(name)) => may_read_dataset(system, principal, name),
        (Action::Read, Object::TeamFiles(path)) => may_read_team_files(system, principal, path),
        // Write rules are unchanged by issue #17: delegated as they were.
        (Action::Write | Action::Delete, Object::Dataset(name)) => match principal {
            Principal::Service => true,
            Principal::User { iri, .. } => auth::can_write_dataset(system, iri, name),
            Principal::Anonymous => false,
        },
        (Action::Write | Action::Delete, Object::TeamFiles(path)) => {
            let Principal::User { iri, .. } = principal else {
                return false;
            };
            let Some(team) = resolve_team(system, path) else {
                return false;
            };
            let file_action = if action == Action::Write {
                auth::FileAction::Write
            } else {
                auth::FileAction::Delete
            };
            auth::can_access_files(system, iri, &team.to_string(), file_action)
        }
    }
}

fn may_read_dataset(system: &Store, principal: &Principal, name: &str) -> bool {
    let Some(ds) = dataset_node(system, name) else {
        return false;
    };
    match dataset_visibility(system, &ds).as_deref() {
        Some("PublicVisibility") => true,
        Some("LoggedUsersVisibility") => principal.is_logged_in(),
        Some("TeamOnlyVisibility") => {
            let Some(user) = user_node(principal) else {
                return false;
            };
            if is_root_admin(system, &user) {
                return true;
            }
            let Some(owner) = dataset_owner(system, &ds) else {
                return false;
            };
            ancestors_and_self(system, &owner).iter().any(|team| {
                is_admin(system, team, &user) || has_role(system, team, &user, "QueryAction")
            })
        }
        _ => false,
    }
}

fn may_read_team_files(system: &Store, principal: &Principal, team_path: &str) -> bool {
    let Some(user) = user_node(principal) else {
        return false;
    };
    let Some(team) = resolve_team(system, team_path) else {
        return false;
    };
    if is_root_admin(system, &user) {
        return true;
    }
    ancestors_and_self(system, &team).iter().any(|t| {
        is_admin(system, t, &user)
            || (is_member(system, t, &user) && !is_root_team(system, t))
            || has_role(system, t, &user, "FileReadAction")
    })
}

// ───────────────────────── system-store lookups ─────────────────────────
// All model-API: names and IRIs are matched as values, never query text.

fn mlipe(local: &str) -> NamedNode {
    NamedNode::new_unchecked(format!("{MLIPE_NS}{local}"))
}

fn user_node(principal: &Principal) -> Option<NamedNode> {
    NamedNode::new(principal.user_iri()?).ok()
}

/// The team at `team_path` (`root`/`""` → the root team).
fn resolve_team(system: &Store, team_path: &str) -> Option<NamedOrBlankNode> {
    let segments: Vec<String> = team_segments(team_path);
    let iri = auth::resolve_team_path(system, &segments)?;
    NamedNode::new(iri.trim_matches(|c| c == '<' || c == '>'))
        .ok()
        .map(NamedOrBlankNode::from)
}

/// Path segments of a team path (`root` and `""` are the root team).
pub fn team_segments(team_path: &str) -> Vec<String> {
    if team_path.is_empty() || team_path == "root" {
        Vec::new()
    } else {
        team_path.split('/').map(str::to_string).collect()
    }
}

fn has_quad(system: &Store, s: NamedOrBlankNodeRef<'_>, p: &NamedNode, o: TermRef<'_>) -> bool {
    system
        .quads_for_pattern(Some(s), Some(p.as_ref()), Some(o), None)
        .next()
        .is_some_and(|q| q.is_ok())
}

fn is_admin(system: &Store, team: &NamedOrBlankNode, user: &NamedNode) -> bool {
    has_quad(
        system,
        team.as_ref(),
        &mlipe("hasAdmin"),
        user.as_ref().into(),
    )
}

fn is_member(system: &Store, team: &NamedOrBlankNode, user: &NamedNode) -> bool {
    has_quad(
        system,
        team.as_ref(),
        &mlipe("hasMember"),
        user.as_ref().into(),
    )
}

/// Whether `user` holds a role in `team` that permits `mlipe:<action>`.
fn has_role(system: &Store, team: &NamedOrBlankNode, user: &NamedNode, action: &str) -> bool {
    let (p_has_role, p_in_team, p_permits) = (
        mlipe("hasRole"),
        mlipe("roleInTeam"),
        mlipe("permitsAction"),
    );
    let action = mlipe(action);
    system
        .quads_for_pattern(
            Some(user.as_ref().into()),
            Some(p_has_role.as_ref()),
            None,
            None,
        )
        .filter_map(Result::ok)
        .filter_map(|q| match q.object {
            Term::NamedNode(n) => Some(NamedOrBlankNode::from(n)),
            Term::BlankNode(b) => Some(NamedOrBlankNode::from(b)),
            _ => None,
        })
        .any(|role| {
            has_quad(
                system,
                role.as_ref(),
                &p_in_team,
                TermRef::from(team.as_ref()),
            ) && has_quad(system, role.as_ref(), &p_permits, action.as_ref().into())
        })
}

fn parent_team(system: &Store, team: &NamedOrBlankNode) -> Option<NamedOrBlankNode> {
    system
        .quads_for_pattern(
            Some(team.as_ref()),
            Some(mlipe("hasParentTeam").as_ref()),
            None,
            None,
        )
        .filter_map(Result::ok)
        .find_map(|q| match q.object {
            Term::NamedNode(n) => Some(NamedOrBlankNode::from(n)),
            Term::BlankNode(b) => Some(NamedOrBlankNode::from(b)),
            _ => None,
        })
}

fn is_root_team(system: &Store, team: &NamedOrBlankNode) -> bool {
    parent_team(system, team).is_none()
}

/// `team` and every team above it, nearest first. A cycle in the stored
/// hierarchy (which the creation path never produces) is cut, not looped.
fn ancestors_and_self(system: &Store, team: &NamedOrBlankNode) -> Vec<NamedOrBlankNode> {
    let mut chain = vec![team.clone()];
    let mut seen: HashSet<String> = HashSet::from([team.to_string()]);
    let mut current = team.clone();
    while let Some(parent) = parent_team(system, &current) {
        if !seen.insert(parent.to_string()) {
            break;
        }
        chain.push(parent.clone());
        current = parent;
    }
    chain
}

fn is_root_admin(system: &Store, user: &NamedNode) -> bool {
    auth::resolve_team_path(system, &[])
        .and_then(|iri| NamedNode::new(iri.trim_matches(|c| c == '<' || c == '>')).ok())
        .is_some_and(|root| is_admin(system, &NamedOrBlankNode::from(root), user))
}

/// The `mlipe:Dataset` whose `mlipe:datasetName` is exactly `name`.
fn dataset_node(system: &Store, name: &str) -> Option<NamedOrBlankNode> {
    let lit = Literal::new_simple_literal(name);
    system
        .quads_for_pattern(
            None,
            Some(mlipe("datasetName").as_ref()),
            Some(TermRef::from(lit.as_ref())),
            None,
        )
        .filter_map(Result::ok)
        .map(|q| q.subject)
        .next()
}

/// The local name of the dataset's `mlipe:hasVisibility` value.
fn dataset_visibility(system: &Store, ds: &NamedOrBlankNode) -> Option<String> {
    system
        .quads_for_pattern(
            Some(ds.as_ref()),
            Some(mlipe("hasVisibility").as_ref()),
            None,
            None,
        )
        .filter_map(Result::ok)
        .find_map(|q| match q.object {
            Term::NamedNode(n) => n.as_str().strip_prefix(MLIPE_NS).map(str::to_string),
            _ => None,
        })
}

fn dataset_owner(system: &Store, ds: &NamedOrBlankNode) -> Option<NamedOrBlankNode> {
    system
        .quads_for_pattern(
            None,
            Some(mlipe("ownsDataset").as_ref()),
            Some(TermRef::from(ds.as_ref())),
            None,
        )
        .filter_map(Result::ok)
        .map(|q| q.subject)
        .next()
}

/// Every dataset name registered in the system store, sorted.
fn all_dataset_names(system: &Store) -> Vec<String> {
    let mut names: Vec<String> = system
        .quads_for_pattern(None, Some(mlipe("datasetName").as_ref()), None, None)
        .filter_map(Result::ok)
        .filter_map(|q| match q.object {
            Term::Literal(l) => Some(l.value().to_string()),
            _ => None,
        })
        .collect();
    names.sort();
    names.dedup();
    names
}

// ───────────────────────────── grants ─────────────────────────────

/// Why an access was refused. A read collapses every variant into
/// [`not_found`]; writes keep the distinction (401 / 403 / 404).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// No usable credential, and the action needs one.
    Unauthenticated,
    /// A known principal without the permission.
    Forbidden,
    /// The object does not exist (or, for a read, may not be seen).
    NotFound,
}

impl Refused {
    /// The response to a refused *write* of `what` (a dataset or a team's
    /// files, for the 404 text).
    pub fn write_response(self, what: &str) -> Response {
        match self {
            Self::Unauthenticated => unauthorized(),
            Self::Forbidden => (
                StatusCode::FORBIDDEN,
                format!("No write permission for {what}"),
            )
                .into_response(),
            Self::NotFound => (StatusCode::NOT_FOUND, format!("{what} not found")).into_response(),
        }
    }
}

/// Proof that the principal may read the dataset, carrying its store. Only
/// [`read_dataset`] (and, through it, [`write_dataset`]) constructs one.
pub struct DatasetRead {
    name: String,
    store: Store,
}

impl DatasetRead {
    /// The qualified dataset name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The dataset's store.
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// A documentation file of the dataset (the served document or a
    /// companion asset).
    pub fn doc_file(&self, state: &AppState, filename: &str) -> Option<Vec<u8>> {
        state.store_manager.read_doc_file(&self.name, filename)
    }

    /// Whether the dataset has a served ontology document.
    pub fn has_doc(&self, state: &AppState) -> bool {
        state
            .store_manager
            .read_doc_file(&self.name, DOC_INDEX_FILE)
            .is_some()
    }

    /// The dataset's SHACL store, if it has one. Reading never creates it.
    pub fn shacl_store(&self, state: &AppState) -> Option<Store> {
        state.store_manager.get_shacl_store(&self.name)
    }
}

/// Proof that the principal may write the dataset. Derefs to the read grant.
pub struct DatasetWrite(DatasetRead);

impl Deref for DatasetWrite {
    type Target = DatasetRead;
    fn deref(&self) -> &DatasetRead {
        &self.0
    }
}

impl DatasetWrite {
    /// The dataset's SHACL store, created if absent.
    pub fn shacl_store_or_create(&self, state: &AppState) -> Result<Store, String> {
        state.store_manager.get_or_create_shacl_store(&self.0.name)
    }

    /// Store a documentation file (the served document or an asset).
    pub fn write_doc_file(
        &self,
        state: &AppState,
        filename: &str,
        bytes: Vec<u8>,
    ) -> Result<(), String> {
        state
            .store_manager
            .write_doc_file(&self.0.name, filename, bytes)
    }
}

/// The dataset `name` for reading, if it exists and `principal` may read it.
/// Both failures are the same [`Refused::NotFound`].
pub fn read_dataset(
    state: &AppState,
    principal: &Principal,
    name: &str,
) -> Result<DatasetRead, Refused> {
    let system = &state.store_manager.system;
    if !allows(system, principal, Action::Read, Object::Dataset(name)) {
        return Err(Refused::NotFound);
    }
    let store = state
        .store_manager
        .get_dataset(name)
        .ok_or(Refused::NotFound)?;
    Ok(DatasetRead {
        name: name.to_string(),
        store,
    })
}

/// The dataset `name` for writing. Unlike a read, a write distinguishes its
/// refusals: no credential → `Unauthenticated`, no permission → `Forbidden`,
/// no such dataset → `NotFound` (in that order, as before issue #17).
pub fn write_dataset(
    state: &AppState,
    principal: &Principal,
    name: &str,
) -> Result<DatasetWrite, Refused> {
    let system = &state.store_manager.system;
    if *principal == Principal::Anonymous {
        return Err(Refused::Unauthenticated);
    }
    if !allows(system, principal, Action::Write, Object::Dataset(name)) {
        return Err(Refused::Forbidden);
    }
    let store = state
        .store_manager
        .get_dataset(name)
        .ok_or(Refused::NotFound)?;
    Ok(DatasetWrite(DatasetRead {
        name: name.to_string(),
        store,
    }))
}

/// The datasets `principal` may read, by qualified name, sorted. The same
/// decision as [`read_dataset`], applied to every registered dataset.
pub fn readable_datasets(state: &AppState, principal: &Principal) -> Vec<String> {
    let system = &state.store_manager.system;
    all_dataset_names(system)
        .into_iter()
        .filter(|name| allows(system, principal, Action::Read, Object::Dataset(name)))
        .collect()
}

/// Proof that the principal may read the files of a team, with the team's
/// catalog (absent until the first upload). Only [`read_team_files`] (and,
/// through it, [`write_team_files`]) constructs one.
pub struct TeamFiles {
    team_path: String,
    team_iri: String,
    catalog: Option<Store>,
}

impl TeamFiles {
    /// The team path as used on disk and in the catalog registry: `root` for
    /// the root team, `materials/atomistic` below it.
    pub fn team_path(&self) -> &str {
        &self.team_path
    }

    /// The team IRI, in `<…>` form.
    pub fn team_iri(&self) -> &str {
        &self.team_iri
    }

    /// The file catalog, if any file was ever uploaded to the team.
    pub fn catalog(&self) -> Option<&Store> {
        self.catalog.as_ref()
    }

    /// Where the file `file_id` of this team lives on disk. The id is a
    /// single safe name segment; anything else has no path.
    pub fn file_path(&self, state: &AppState, file_id: &str) -> Option<PathBuf> {
        if !crate::store::is_valid_name_segment(file_id) {
            return None;
        }
        Some(
            state
                .files_dir
                .join(&self.team_path)
                .join(format!("{file_id}.pdf")),
        )
    }
}

/// Proof that the principal may write (or delete) the files of a team.
pub struct TeamFilesWrite(TeamFiles);

impl Deref for TeamFilesWrite {
    type Target = TeamFiles;
    fn deref(&self) -> &TeamFiles {
        &self.0
    }
}

impl TeamFilesWrite {
    /// The team's catalog, created if absent (an upload creates it).
    pub fn catalog_or_create(&self, state: &AppState) -> Result<Store, String> {
        state
            .store_manager
            .get_or_create_file_catalog(&self.0.team_path)
    }
}

/// Normalise a team path for the catalog registry (`""` → `root`).
fn catalog_key(team_path: &str) -> String {
    if team_path.is_empty() {
        "root".to_string()
    } else {
        team_path.to_string()
    }
}

/// The files of the team at `team_path` for reading, if the team exists and
/// `principal` may read its files. Both failures are [`Refused::NotFound`].
pub fn read_team_files(
    state: &AppState,
    principal: &Principal,
    team_path: &str,
) -> Result<TeamFiles, Refused> {
    let system = &state.store_manager.system;
    let key = catalog_key(team_path);
    if !allows(system, principal, Action::Read, Object::TeamFiles(&key)) {
        return Err(Refused::NotFound);
    }
    let team_iri =
        auth::resolve_team_path(system, &team_segments(&key)).ok_or(Refused::NotFound)?;
    Ok(TeamFiles {
        catalog: state.store_manager.get_file_catalog(&key),
        team_path: key,
        team_iri,
    })
}

/// The files of a team for writing or deleting (`action` is `Write` or
/// `Delete`). A read refusal comes first and is a `NotFound` (the caller
/// learns nothing a read would not reveal); then the write rule gives
/// `Forbidden`; an anonymous caller gets `Unauthenticated` before anything.
pub fn write_team_files(
    state: &AppState,
    principal: &Principal,
    team_path: &str,
    action: Action,
) -> Result<TeamFilesWrite, Refused> {
    if !principal.is_logged_in() {
        return Err(Refused::Unauthenticated);
    }
    let files = read_team_files(state, principal, team_path)?;
    let system = &state.store_manager.system;
    if !allows(
        system,
        principal,
        action,
        Object::TeamFiles(files.team_path()),
    ) {
        return Err(Refused::Forbidden);
    }
    Ok(TeamFilesWrite(files))
}

/// The readable file sets of the team at `team_path` and of every team below
/// it that has a catalog — the team page's recursive file list. Teams whose
/// files the principal may not read are left out, so the list never shows a
/// file the principal could not open.
pub fn readable_team_files_recursive(
    state: &AppState,
    principal: &Principal,
    team_path: &str,
) -> Vec<TeamFiles> {
    let system = &state.store_manager.system;
    let mut out = Vec::new();
    let mut pending: Vec<Vec<String>> = vec![team_segments(team_path)];
    while let Some(segments) = pending.pop() {
        let key = if segments.is_empty() {
            "root".to_string()
        } else {
            segments.join("/")
        };
        if let Ok(files) = read_team_files(state, principal, &key)
            && files.catalog.is_some()
        {
            out.push(files);
        }
        for sub in auth::get_sub_teams(system, &segments) {
            let mut child = segments.clone();
            child.push(sub.name);
            pending.push(child);
        }
    }
    out.sort_by(|a, b| a.team_path.cmp(&b.team_path));
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::sparql_update;

    const USERS: &str = "https://mlipe.2mia.org/users/";
    const TEAMS: &str = "https://mlipe.2mia.org/teams/";

    fn user(name: &str) -> Principal {
        Principal::user(&format!("{USERS}{name}"), name)
    }

    /// root ← materials ← materials/atomistic; `rootie` member of root only,
    /// `alice` admin of materials, `bob` member of atomistic, `carol` holds a
    /// QueryAction role in materials, `root-admin` admin of root.
    fn system() -> Store {
        let store = Store::new().unwrap();
        sparql_update(
            &store,
            &format!(
                r#"PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
                INSERT DATA {{
                  <{TEAMS}root> a mlipe:Team ; mlipe:teamName "root" ;
                      mlipe:hasMember <{USERS}rootie>, <{USERS}alice>, <{USERS}bob>, <{USERS}carol>, <{USERS}root-admin> ;
                      mlipe:hasAdmin <{USERS}root-admin> .
                  <{TEAMS}materials> a mlipe:Team ; mlipe:teamName "materials" ;
                      mlipe:hasParentTeam <{TEAMS}root> ;
                      mlipe:hasAdmin <{USERS}alice> .
                  <{TEAMS}materials/atomistic> a mlipe:Team ; mlipe:teamName "atomistic" ;
                      mlipe:hasParentTeam <{TEAMS}materials> ;
                      mlipe:hasMember <{USERS}bob> .
                  <{USERS}carol> mlipe:hasRole <https://mlipe.2mia.org/roles/carol> .
                  <https://mlipe.2mia.org/roles/carol> mlipe:roleInTeam <{TEAMS}materials> ;
                      mlipe:permitsAction mlipe:QueryAction .
                  <https://mlipe.2mia.org/datasets/materials/atomistic/t> a mlipe:Dataset ;
                      mlipe:datasetName "materials/atomistic/t" ;
                      mlipe:hasVisibility mlipe:TeamOnlyVisibility .
                  <{TEAMS}materials/atomistic> mlipe:ownsDataset <https://mlipe.2mia.org/datasets/materials/atomistic/t> .
                  <https://mlipe.2mia.org/datasets/root/l> a mlipe:Dataset ;
                      mlipe:datasetName "root/l" ;
                      mlipe:hasVisibility mlipe:LoggedUsersVisibility .
                  <{TEAMS}root> mlipe:ownsDataset <https://mlipe.2mia.org/datasets/root/l> .
                  <https://mlipe.2mia.org/datasets/root/p> a mlipe:Dataset ;
                      mlipe:datasetName "root/p" ;
                      mlipe:hasVisibility mlipe:PublicVisibility .
                  <{TEAMS}root> mlipe:ownsDataset <https://mlipe.2mia.org/datasets/root/p> .
                  <https://mlipe.2mia.org/datasets/root/n> a mlipe:Dataset ;
                      mlipe:datasetName "root/n" .
                }}"#
            ),
        )
        .unwrap();
        store
    }

    #[test]
    fn dataset_read_rules() {
        let s = system();
        let read = |p: &Principal, name: &str| allows(&s, p, Action::Read, Object::Dataset(name));
        let anon = Principal::Anonymous;
        // Public: everyone, including the ingest token (as anonymous).
        for p in [&anon, &user("rootie"), &user("bob"), &Principal::Service] {
            assert!(read(p, "root/p"), "{p:?}");
        }
        // Logged-in users: any user, not anonymous, not the token.
        assert!(!read(&anon, "root/l") && !read(&Principal::Service, "root/l"));
        assert!(read(&user("rootie"), "root/l"));
        // Team-only: membership is not enough; admins and QueryAction roles in
        // the owning team or above it are; so is the root admin.
        assert!(!read(&anon, "materials/atomistic/t"));
        assert!(!read(&user("rootie"), "materials/atomistic/t"));
        assert!(!read(&user("bob"), "materials/atomistic/t"), "member only");
        assert!(
            read(&user("alice"), "materials/atomistic/t"),
            "parent admin"
        );
        assert!(read(&user("carol"), "materials/atomistic/t"), "parent role");
        assert!(read(&user("root-admin"), "materials/atomistic/t"));
        // No visibility / no metadata / unknown: nobody but the root admin.
        assert!(!read(&user("alice"), "root/n") && !read(&user("rootie"), "root/n"));
        assert!(
            !read(&user("root-admin"), "root/n"),
            "no visibility is not readable"
        );
        assert!(!read(&user("root-admin"), "root/nope"));
        assert!(!read(&anon, "root/nope"));
    }

    #[test]
    fn team_files_read_rules() {
        let s = system();
        let read = |p: &Principal, path: &str| allows(&s, p, Action::Read, Object::TeamFiles(path));
        assert!(!read(&Principal::Anonymous, "materials/atomistic"));
        assert!(!read(&Principal::Service, "materials/atomistic"));
        assert!(
            !read(&user("rootie"), "materials/atomistic"),
            "root membership alone"
        );
        assert!(!read(&user("rootie"), "root"));
        assert!(read(&user("bob"), "materials/atomistic"), "member");
        assert!(!read(&user("bob"), "materials"), "not above");
        assert!(read(&user("alice"), "materials/atomistic"), "parent admin");
        assert!(read(&user("alice"), "materials"));
        assert!(
            !read(&user("carol"), "materials/atomistic"),
            "QueryAction is not FileReadAction"
        );
        assert!(
            read(&user("root-admin"), "root") && read(&user("root-admin"), "materials/atomistic")
        );
        assert!(!read(&user("root-admin"), "materials/nope"));
        assert!(!read(&user("bob"), "_files"), "not a team name");
    }

    #[test]
    fn ancestors_stop_on_a_cycle() {
        let s = system();
        sparql_update(
            &s,
            &format!(
                r#"PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
                INSERT DATA {{ <{TEAMS}root> mlipe:hasParentTeam <{TEAMS}materials/atomistic> }}"#
            ),
        )
        .unwrap();
        let team =
            NamedOrBlankNode::from(NamedNode::new(format!("{TEAMS}materials/atomistic")).unwrap());
        assert_eq!(ancestors_and_self(&s, &team).len(), 3);
    }

    #[test]
    fn principal_forms() {
        let p = Principal::user("<https://mlipe.2mia.org/users/x>", "x");
        assert_eq!(p.user_iri(), Some("https://mlipe.2mia.org/users/x"));
        assert_eq!(p.username(), Some("x"));
        assert!(p.is_logged_in());
        assert!(!Principal::Service.is_logged_in());
        assert!(ct_eq("abc", "abc") && !ct_eq("abc", "abd") && !ct_eq("a", "ab"));
    }

    /// The route layer never touches the raw store accessors: every dataset,
    /// catalog, document or SHACL store it uses comes from a grant of this
    /// module, so no read route can get the data without the check.
    #[test]
    fn routes_use_no_raw_store_accessors() {
        let raw = [
            "store_manager.get_dataset(",
            "store_manager.get_file_catalog(",
            "store_manager.get_or_create_file_catalog(",
            "store_manager.read_doc_file(",
            "store_manager.has_doc(",
            "store_manager.write_doc_file(",
            "store_manager.get_shacl_store(",
            "store_manager.get_or_create_shacl_store(",
            "store_manager.catalogs_dir(",
        ];
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src/routes");
        let mut offenders = Vec::new();
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            if !name.ends_with(".rs") || name.ends_with("_tests.rs") {
                continue;
            }
            let src = std::fs::read_to_string(&path).unwrap();
            // Only the non-test part: test modules seed stores directly. A
            // method chain may be broken over lines, so whitespace is dropped
            // before matching.
            let code = src.split("#[cfg(test)]").next().unwrap_or("");
            let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
            for r in raw {
                if compact.contains(r) {
                    offenders.push(format!("{name}: {r}"));
                }
            }
        }
        assert!(
            offenders.is_empty(),
            "raw store access in the route layer; go through `access::` grants instead:\n{}",
            offenders.join("\n")
        );
    }
}
