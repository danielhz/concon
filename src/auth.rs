use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use argon2::password_hash::SaltString;
use argon2::password_hash::rand_core::OsRng;
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier};
use oxigraph::model::{
    GraphNameRef, Literal, NamedNode, NamedNodeRef, NamedOrBlankNode, Quad, QuadRef, Term, TermRef,
};
use oxigraph::sparql::QueryResults;
use oxigraph::store::Store;

use crate::store::{AS_NS, MLIPE_NS, is_uuid, is_valid_name_segment, sparql_query};

pub fn hash_password(password: &str) -> String {
    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    argon2
        .hash_password(password.as_bytes(), &salt)
        .expect("Failed to hash password")
        .to_string()
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    let parsed_hash = match PasswordHash::new(hash) {
        Ok(h) => h,
        Err(_) => return false,
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed_hash)
        .is_ok()
}

/// How long a login session stays valid, counted from login. The server
/// enforces this in [`SessionStore::get_session`]; the login handler sets the
/// same value as the cookie's `Max-Age` so browser and server agree.
pub const SESSION_MAX_AGE: Duration = Duration::from_secs(12 * 60 * 60);

#[derive(Clone)]
pub struct Session {
    pub username: String,
    pub user_iri: String,
    /// When the session was created; sessions older than the store's max age
    /// are rejected and dropped.
    pub created_at: Instant,
}

pub struct SessionStore {
    sessions: RwLock<HashMap<String, Session>>,
    max_age: Duration,
}

impl Default for SessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionStore {
    pub fn new() -> Self {
        Self::with_max_age(SESSION_MAX_AGE)
    }

    /// A store whose sessions expire `max_age` after creation.
    pub fn with_max_age(max_age: Duration) -> Self {
        Self {
            sessions: RwLock::new(HashMap::new()),
            max_age,
        }
    }

    /// The configured session lifetime.
    pub fn max_age(&self) -> Duration {
        self.max_age
    }

    fn is_expired(&self, session: &Session) -> bool {
        session.created_at.elapsed() >= self.max_age
    }

    pub fn create_session(&self, username: String, user_iri: String) -> String {
        let session_id = uuid::Uuid::new_v4().to_string();
        let session = Session {
            username,
            user_iri,
            created_at: Instant::now(),
        };
        let mut sessions = self.sessions.write().unwrap();
        // Sweep expired sessions so ids that were never presented again do not
        // accumulate for the life of the process.
        sessions.retain(|_, s| !self.is_expired(s));
        sessions.insert(session_id.clone(), session);
        session_id
    }

    /// Look up a session; an expired session is treated as absent and removed.
    pub fn get_session(&self, session_id: &str) -> Option<Session> {
        let session = self.sessions.read().unwrap().get(session_id).cloned()?;
        if self.is_expired(&session) {
            self.sessions.write().unwrap().remove(session_id);
            return None;
        }
        Some(session)
    }

    pub fn remove_session(&self, session_id: &str) {
        self.sessions.write().unwrap().remove(session_id);
    }
}

#[derive(Clone)]
pub struct DatasetInfo {
    pub name: String,
}

#[derive(Clone)]
pub struct TeamInfo {
    pub iri: String,
    pub name: String,
}

/// Path under the base URL where user IRIs and user pages live:
/// `<base_url>/_users/<uuid>` (issue #18). A user IRI is never derived from
/// the username: it is minted by [`mint_user_iri`].
pub const USERS_PATH: &str = "/_users/";
/// Upper bound on a username's length, in bytes.
pub const MAX_USERNAME_LEN: usize = 128;
/// Upper bound on a display name's length, in characters.
pub const MAX_DISPLAY_NAME_LEN: usize = 128;
/// `xsd:dateTime`, the datatype of `mlipe:deletedAt`.
const XSD_DATE_TIME: &str = "http://www.w3.org/2001/XMLSchema#dateTime";
/// IRI prefix under which team IRIs are minted: `<TEAM_IRI_PREFIX><path>`,
/// where `<path>` is the team's `/`-joined name path from the root team
/// (`materials/atomistic`); the root team itself is [`ROOT_TEAM_IRI`].
pub const TEAM_IRI_PREFIX: &str = "https://mlipe.2mia.org/teams/";
/// Well-known root team IRI (created by the first-run seed).
pub const ROOT_TEAM_IRI: &str = "https://mlipe.2mia.org/teams/root";

const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";

/// Whether `u` is a well-formed username. A username becomes the last path
/// segment of the user IRI, a literal value in the system store, a URL path
/// segment (`/_users/{username}`) and a Turtle literal in the first-run seed,
/// so the allow-list is deliberately small — the username counterpart of
/// `store::is_valid_name_segment` for dataset names: ASCII letters, digits,
/// `_`, `-`, `.` and `@` (the deployed accounts are email-style, e.g.
/// `first.last@example.org`); no leading `.`; at most `MAX_USERNAME_LEN`
/// bytes. None of these characters needs escaping in an IRI path, a SPARQL or
/// Turtle literal, or a URL path.
///
/// Enforced on every path that *creates* a user (admin form, first-run seed,
/// users import, maintenance binaries). Lookups deliberately do not enforce
/// it: they match the username as a literal *value* through the model API, so
/// an account that predates the rule keeps logging in. [`invalid_usernames`]
/// reports such accounts. A UUID-shaped name is refused too: `/_users/<x>`
/// takes a UUID as a user id and anything else as a username, so the two
/// must not overlap.
pub fn is_valid_username(u: &str) -> bool {
    !u.is_empty()
        && u.len() <= MAX_USERNAME_LEN
        && !u.starts_with('.')
        && u.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '@'))
        && !is_uuid(&u.to_ascii_lowercase())
}

/// Whether `name` may be stored as a display name: non-empty once trimmed,
/// at most [`MAX_DISPLAY_NAME_LEN`] characters, no control characters. It is
/// only ever a literal value (model API) and HTML-escaped by the templates,
/// so any other character is fine.
pub fn is_valid_display_name(name: &str) -> bool {
    let name = name.trim();
    !name.is_empty()
        && name.chars().count() <= MAX_DISPLAY_NAME_LEN
        && !name.chars().any(char::is_control)
        && !is_synthetic_label(name)
}

/// Whether `name` (trimmed) is a label concon itself shows for a person —
/// `deleted user`, `unknown user`, `user` and `user <eight hex digits>` —
/// and therefore may not be chosen as a display name (Daniel, 2026-12-25).
/// Case-insensitive.
fn is_synthetic_label(name: &str) -> bool {
    let lower = name.to_lowercase();
    match lower.as_str() {
        "deleted user" | "unknown user" | "user" => true,
        _ => lower
            .strip_prefix("user ")
            .is_some_and(|rest| rest.len() == 8 && rest.chars().all(|c| c.is_ascii_hexdigit())),
    }
}

/// Whether `name` is a well-formed team name. A team name is one segment of
/// the team path: it becomes a URL path segment (`/materials/atomistic`), part
/// of the team IRI, a prefix of its datasets' qualified names, a file-catalog
/// directory on disk and a `mlipe:teamName` literal, so it follows the dataset
/// segment rule (`store::is_valid_name_segment`: ASCII letters, digits, `_`,
/// `-`, `.`; no leading `.`; length-capped) and additionally may not start
/// with `_`, which the URL space reserves for views and actions (`_files`,
/// `_new_team`, …) — a team named `_x` could never be addressed. None of the
/// admitted characters needs escaping in an IRI, a SPARQL or Turtle literal,
/// or a URL path.
///
/// Enforced on every path that *creates* a team (sub-team form, teams
/// import) and on every lookup by path ([`resolve_team_path`]): a URL
/// segment that is not a valid team name is "not found" before the store is
/// consulted. [`invalid_team_names`] reports stored teams that predate the
/// rule, which are therefore unreachable by URL until renamed.
pub fn is_valid_team_name(name: &str) -> bool {
    is_valid_name_segment(name) && !name.starts_with('_')
}

/// Names a team directly under the root team may not take, because the
/// router serves that top-level path itself (`/static` is the asset
/// directory): such a team would be created but shadowed. The names are
/// valid team names elsewhere (`materials/static` is fine), so this is checked
/// by [`create_team`] and the teams import, not by [`is_valid_team_name`].
pub const RESERVED_ROOT_TEAM_NAMES: [&str; 1] = ["static"];

/// Whether `name` is reserved for a team directly under the root team
/// ([`RESERVED_ROOT_TEAM_NAMES`]).
pub fn is_reserved_root_team_name(name: &str) -> bool {
    RESERVED_ROOT_TEAM_NAMES.contains(&name)
}

/// Why [`create_team`] refused or failed; the HTTP layer maps the variants
/// to 400, 409 and 500.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreateTeamError {
    /// The name does not pass [`is_valid_team_name`] (or is reserved at the
    /// root level), or the parent IRI is not a team IRI.
    Invalid(String),
    /// A team with that name already exists under the parent, or the IRI the
    /// team would get is already in use.
    Exists(String),
    /// The store failed (transaction, write).
    Store(String),
}

impl std::fmt::Display for CreateTeamError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(m) | Self::Exists(m) | Self::Store(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for CreateTeamError {}

/// Mint a fresh user IRI: `<base_url>/_users/<uuid>`, with a random UUID
/// (version 4, lowercase hyphenated). Opaque — it carries nothing about the
/// user — and unique; it is the user's permanent identifier and the address
/// of their page (issue #18).
pub fn mint_user_iri(base_url: &str) -> Result<NamedNode, String> {
    let base = base_url.trim_end_matches('/');
    NamedNode::new(format!("{base}{USERS_PATH}{}", uuid::Uuid::new_v4())).map_err(|e| e.to_string())
}

/// The user IRI a page id addresses under `base_url`, or `None` unless `id`
/// is UUID-shaped — the only client-supplied value that may name a user.
pub fn user_iri_for_id(base_url: &str, id: &str) -> Option<NamedNode> {
    // Ids are minted in lowercase; an upper-case spelling names the same
    // user.
    let id = id.to_ascii_lowercase();
    if !is_uuid(&id) {
        return None;
    }
    NamedNode::new(format!(
        "{}{USERS_PATH}{id}",
        base_url.trim_end_matches('/')
    ))
    .ok()
}

/// The page path (`/_users/<uuid>`) of a user IRI minted by concon; `None`
/// for an IRI of another shape (an account imported from a pre-v3 store that
/// was not migrated, or a test fixture).
pub fn user_page_path(iri: &str) -> Option<String> {
    let iri = iri.trim_matches(|c| c == '<' || c == '>');
    let (_, id) = iri.rsplit_once(USERS_PATH)?;
    is_uuid(id).then(|| format!("{USERS_PATH}{id}"))
}

/// The user id of a concon-minted user IRI (its `<uuid>`), if it has one.
pub fn user_id_of(iri: &str) -> Option<String> {
    user_page_path(iri).map(|p| p[USERS_PATH.len()..].to_string())
}

/// A `mlipe:` vocabulary term. The namespace is a constant valid IRI, so the
/// result is always well-formed.
fn mlipe(local: &str) -> NamedNode {
    NamedNode::new_unchecked(format!("{MLIPE_NS}{local}"))
}

/// An ActivityStreams term (`as:name`).
fn activitystreams(local: &str) -> NamedNode {
    NamedNode::new_unchecked(format!("{AS_NS}{local}"))
}

/// Every node whose `mlipe:username` is exactly `username`. Model-API lookup:
/// the username is matched as a literal value and never reaches query text.
fn user_nodes(store: &Store, username: &str) -> Vec<NamedOrBlankNode> {
    let p_username = mlipe("username");
    let name = Literal::new_simple_literal(username);
    store
        .quads_for_pattern(
            None,
            Some(p_username.as_ref()),
            Some(TermRef::from(name.as_ref())),
            None,
        )
        .filter_map(|q| q.ok().map(|q| q.subject))
        .collect()
}

/// The lexical value of a literal term (any other term: its display form).
/// Unlike `strip_literal(term.to_string())`, this returns the stored value
/// itself, so a legacy username holding `"` or `\` comes back unescaped.
fn literal_value(term: &Term) -> String {
    match term {
        Term::Literal(l) => l.value().to_string(),
        other => other.to_string(),
    }
}

/// The first literal object of `(subject, predicate, ?)`, as its lexical value.
fn literal_object(
    store: &Store,
    subject: &NamedOrBlankNode,
    predicate: &NamedNode,
) -> Option<String> {
    store
        .quads_for_pattern(Some(subject.as_ref()), Some(predicate.as_ref()), None, None)
        .filter_map(Result::ok)
        .find_map(|q| match q.object {
            Term::Literal(l) => Some(l.value().to_string()),
            _ => None,
        })
}

/// The stored node of the *active* account named `username`, in its `<…>`
/// display form, whether or not it has a password hash (an account with no
/// hash exists but cannot log in). A reserved (deleted) name finds nothing.
/// Model-API literal match, like [`find_user_by_username`].
pub fn find_user_iri(store: &Store, username: &str) -> Option<String> {
    user_by_username(store, username)
        .filter(|u| !u.deleted)
        .map(|u| format!("<{}>", u.iri))
}

/// What the system store knows about one user (issue #18).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserRecord {
    /// The bare user IRI (no `<…>`).
    pub iri: String,
    /// The permanent username.
    pub username: String,
    /// `as:name`, if set.
    pub display_name: Option<String>,
    /// Whether this is the reserved record of a deleted account (typed
    /// `mlipe:DeletedUser`): no password, no memberships, name kept so it is
    /// never registered again.
    pub deleted: bool,
    /// `mlipe:formerIri`: identifiers the user had before a migration or a
    /// base-URL change, oldest first.
    pub former_iris: Vec<String>,
}

/// The record behind a stored user node, or `None` when the node carries no
/// `mlipe:username` (then it is not a user).
fn record_of(store: &Store, node: &NamedOrBlankNode) -> Option<UserRecord> {
    let username = literal_object(store, node, &mlipe("username"))?;
    let rdf_type = NamedNodeRef::new_unchecked(RDF_TYPE);
    let deleted = store
        .contains(QuadRef::new(
            node.as_ref(),
            rdf_type,
            mlipe("DeletedUser").as_ref(),
            GraphNameRef::DefaultGraph,
        ))
        .unwrap_or(false);
    let display_name =
        literal_object(store, node, &activitystreams("name")).filter(|n| !n.trim().is_empty());
    let mut former_iris: Vec<String> = store
        .quads_for_pattern(
            Some(node.as_ref()),
            Some(mlipe("formerIri").as_ref()),
            None,
            None,
        )
        .filter_map(Result::ok)
        .filter_map(|q| match q.object {
            Term::NamedNode(n) => Some(n.into_string()),
            _ => None,
        })
        .collect();
    former_iris.sort();
    Some(UserRecord {
        iri: node
            .to_string()
            .trim_matches(|c| c == '<' || c == '>')
            .to_string(),
        username,
        display_name,
        deleted,
        former_iris,
    })
}

/// The user whose IRI is `iri` (bare or `<…>`), active or deleted.
pub fn user_by_iri(store: &Store, iri: &str) -> Option<UserRecord> {
    let node = NamedNode::new(iri.trim_matches(|c| c == '<' || c == '>')).ok()?;
    record_of(store, &NamedOrBlankNode::from(node))
}

/// The user named `username`, active or deleted (a reserved name is a
/// deleted record). Model-API literal match.
pub fn user_by_username(store: &Store, username: &str) -> Option<UserRecord> {
    user_nodes(store, username)
        .into_iter()
        .find_map(|n| record_of(store, &n))
}

/// The user the page id `id` addresses under `base_url` (see
/// [`user_iri_for_id`]), active or deleted.
pub fn user_by_id(store: &Store, base_url: &str, id: &str) -> Option<UserRecord> {
    let iri = user_iri_for_id(base_url, id)?;
    record_of(store, &NamedOrBlankNode::from(iri))
}

/// Users (active or deleted) whose IRI is not under `<base_url>/_users/` —
/// the sign of a store that was moved to another host without
/// `migrate --rebase-user-iris`, or not yet migrated to schema version 3.
/// Sorted. Reported at startup.
pub fn users_not_under(store: &Store, base_url: &str) -> Vec<String> {
    let prefix = format!("{}{USERS_PATH}", base_url.trim_end_matches('/'));
    let mut iris: Vec<String> = store
        .quads_for_pattern(None, Some(mlipe("username").as_ref()), None, None)
        .filter_map(Result::ok)
        .map(|q| {
            q.subject
                .to_string()
                .trim_matches(|c| c == '<' || c == '>')
                .to_string()
        })
        .filter(|iri| !iri.starts_with(&prefix))
        .collect();
    iris.sort();
    iris.dedup();
    iris
}

// ───────────────────────────── who sees what of a user ─────────────────────────────

/// Who is looking at a user: the facts the display rules need, computed once
/// per request (`access::Principal::viewer`).
#[derive(Clone, Copy, Debug, Default)]
pub struct Viewer<'a> {
    /// The viewer's own user IRI, if logged in.
    pub user_iri: Option<&'a str>,
    /// Whether the viewer is an admin of the root team.
    pub is_root_admin: bool,
}

impl<'a> Viewer<'a> {
    /// An anonymous viewer.
    pub const ANONYMOUS: Viewer<'static> = Viewer {
        user_iri: None,
        is_root_admin: false,
    };

    pub fn new(user_iri: Option<&'a str>, is_root_admin: bool) -> Self {
        Self {
            user_iri,
            is_root_admin,
        }
    }
}

/// **The one rule for who sees a username** (issue #18). Usernames are
/// personal data (on the deployed server they are email addresses), so a
/// username is shown only to the user it names and to root-team admins;
/// everyone else sees the display name, or a neutral label when there is
/// none. Pages and lists call this and nothing else to decide it; change the
/// rule here and document it in `docs/access.org`.
pub fn may_see_username(viewer: &Viewer<'_>, user_iri: &str) -> bool {
    viewer.is_root_admin
        || viewer
            .user_iri
            .is_some_and(|me| me == user_iri.trim_matches(|c| c == '<' || c == '>'))
}

/// How a page shows one user to one viewer.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct UserView {
    /// What to print: the display name; else the username, when the viewer
    /// may see it; else `user <short id>`. `deleted user` for a reserved
    /// record, `unknown user` for an IRI no record explains.
    pub label: String,
    /// The user's page (`/_users/<uuid>`), when there is one to link to.
    pub href: Option<String>,
    /// The username, only when [`may_see_username`] allows it.
    pub username: Option<String>,
    /// Whether the account was deleted.
    pub deleted: bool,
}

/// The label of a user without a display name whose username the viewer may
/// not see: `user ` + the first eight characters of the id.
fn neutral_label(iri: &str) -> String {
    // Only an opaque id may be shown: for an IRI that predates the UUID
    // scheme the last segment is the username, so the label is just `user`.
    match user_id_of(iri.trim_matches(|c| c == '<' || c == '>')) {
        Some(id) => format!("user {}", &id[..8]),
        None => "user".to_string(),
    }
}

/// The [`UserView`] of `record` (looked up by the caller; `None` when the
/// IRI matched no user) for `viewer`. `iri` is the IRI that named the user,
/// used for the neutral label when there is no record.
pub fn view_of(record: Option<&UserRecord>, iri: &str, viewer: &Viewer<'_>) -> UserView {
    let Some(u) = record else {
        return UserView {
            label: "unknown user".to_string(),
            href: None,
            username: None,
            deleted: false,
        };
    };
    let username = may_see_username(viewer, &u.iri).then(|| u.username.clone());
    if u.deleted {
        return UserView {
            label: "deleted user".to_string(),
            href: None,
            username,
            deleted: true,
        };
    }
    let label = match (&u.display_name, &username) {
        (Some(name), _) => name.clone(),
        (None, Some(name)) => name.clone(),
        (None, None) => neutral_label(iri),
    };
    // An account whose IRI predates the UUID scheme has no id page; a link
    // by name would spell the username out, so there is none.
    let href = user_page_path(&u.iri);
    UserView {
        label,
        href,
        username,
        deleted: false,
    }
}

/// Look up `iri` and build its view in one step.
pub fn view_of_iri(store: &Store, iri: &str, viewer: &Viewer<'_>) -> UserView {
    view_of(user_by_iri(store, iri).as_ref(), iri, viewer)
}

/// Find a user by username in the system store.
/// Returns (user_iri, password_hash) if found — the IRI in its `<…>` display
/// form. The username is only ever a literal value here (no SPARQL text is
/// built), so any string is safe to look up; it either matches a stored
/// `mlipe:username` exactly or finds nothing.
pub fn find_user_by_username(store: &Store, username: &str) -> Option<(String, String)> {
    let p_hash = mlipe("passwordHash");
    user_nodes(store, username).into_iter().find_map(|user| {
        let hash = literal_object(store, &user, &p_hash)?;
        Some((user.to_string(), hash))
    })
}

/// Update the password hash for a user in the system store (model API; the
/// hash replaces any existing `mlipe:passwordHash` of the user).
pub fn update_password_hash(store: &Store, user_iri: &str, new_hash: &str) -> Result<(), String> {
    let iri = user_iri.trim_matches(|c| c == '<' || c == '>');
    let user = NamedNode::new(iri).map_err(|e| format!("Invalid user IRI: {e}"))?;
    let p_hash = mlipe("passwordHash");
    // One transaction: the old hash(es) and the new one swap atomically.
    let mut tx = store.start_transaction().map_err(|e| e.to_string())?;
    let old: Vec<Quad> = tx
        .quads_for_pattern(
            Some(user.as_ref().into()),
            Some(p_hash.as_ref()),
            None,
            None,
        )
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    for q in &old {
        tx.remove(q);
    }
    let hash = Literal::new_simple_literal(new_hash);
    tx.insert(QuadRef::new(
        &user,
        &p_hash,
        &hash,
        GraphNameRef::DefaultGraph,
    ));
    tx.commit().map_err(|e| e.to_string())
}

/// Why [`create_user`] refused or failed; the HTTP layer maps the variants
/// to 400, 409, 409 and 500.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CreateUserError {
    /// The username does not pass [`is_valid_username`], the display name
    /// does not pass [`is_valid_display_name`], or the team IRI is malformed.
    Invalid(String),
    /// An active account already has that username.
    Exists(String),
    /// The username belongs to a deleted account and is reserved for good.
    Reserved(String),
    /// The store failed (transaction, write).
    Store(String),
}

impl std::fmt::Display for CreateUserError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(m) | Self::Exists(m) | Self::Reserved(m) | Self::Store(m) => {
                f.write_str(m)
            }
        }
    }
}

impl std::error::Error for CreateUserError {}

/// Create a user: `<user> a mlipe:User ; mlipe:username ; mlipe:passwordHash`
/// (an argon2 PHC string), optionally `as:name` (the display name), enrolled
/// as `mlipe:hasMember` of `member_of` when given (normally the root team).
/// The user IRI is minted ([`mint_user_iri`]) under `base_url`, never
/// derived from the username. The one creation path shared by the admin
/// form, the users import and the maintenance binaries. Validates the
/// username ([`is_valid_username`]), refuses a username in use
/// ([`CreateUserError::Exists`]) or reserved by a deleted account
/// ([`CreateUserError::Reserved`]), and writes through the model API in one
/// transaction, so neither the username nor the hash ever reaches SPARQL
/// text and a user is never half-written. Returns the new user's IRI.
pub fn create_user(
    store: &Store,
    base_url: &str,
    username: &str,
    password_hash: &str,
    display_name: Option<&str>,
    member_of: Option<&str>,
) -> Result<NamedNode, CreateUserError> {
    create_user_with_former_iri(
        store,
        base_url,
        username,
        password_hash,
        display_name,
        member_of,
        None,
    )
}

/// [`create_user`] for a user imported from another instance's bundle: the
/// IRI the user had there is recorded as `mlipe:formerIri` in the same
/// transaction (when it differs from the minted one), so references in
/// older exports still resolve.
pub fn create_user_with_former_iri(
    store: &Store,
    base_url: &str,
    username: &str,
    password_hash: &str,
    display_name: Option<&str>,
    member_of: Option<&str>,
    former_iri: Option<&NamedNode>,
) -> Result<NamedNode, CreateUserError> {
    use CreateUserError::{Exists, Invalid, Reserved, Store as StoreErr};
    if !is_valid_username(username) {
        return Err(Invalid(format!("Invalid username '{username}'")));
    }
    let display_name = display_name.map(str::trim).filter(|n| !n.is_empty());
    if let Some(name) = display_name
        && !is_valid_display_name(name)
    {
        return Err(Invalid(format!(
            "Invalid display name: at most {MAX_DISPLAY_NAME_LEN} characters, no control characters"
        )));
    }
    let user = mint_user_iri(base_url).map_err(Invalid)?;
    let team = member_of
        .map(|t| {
            NamedNode::new(t.trim_matches(|c| c == '<' || c == '>'))
                .map_err(|e| Invalid(format!("Invalid team IRI: {e}")))
        })
        .transpose()?;
    let rdf_type = NamedNodeRef::new_unchecked(RDF_TYPE);
    let (c_user, c_deleted, p_username, p_hash, p_member) = (
        mlipe("User"),
        mlipe("DeletedUser"),
        mlipe("username"),
        mlipe("passwordHash"),
        mlipe("hasMember"),
    );
    let name = Literal::new_simple_literal(username);
    let hash = Literal::new_simple_literal(password_hash);
    let g = GraphNameRef::DefaultGraph;
    let mut tx = store
        .start_transaction()
        .map_err(|e| StoreErr(e.to_string()))?;
    // The existence check runs inside the transaction, on the same snapshot
    // the writes land on.
    let holders: Vec<NamedOrBlankNode> = tx
        .quads_for_pattern(
            None,
            Some(p_username.as_ref()),
            Some(TermRef::from(name.as_ref())),
            None,
        )
        .filter_map(Result::ok)
        .map(|q| q.subject)
        .collect();
    if let Some(holder) = holders.first() {
        let reserved = tx
            .contains(QuadRef::new(
                holder.as_ref(),
                rdf_type,
                c_deleted.as_ref(),
                g,
            ))
            .unwrap_or(false);
        return Err(if reserved {
            Reserved(format!(
                "Username '{username}' belonged to a deleted account and cannot be used again"
            ))
        } else {
            Exists(format!("User '{username}' already exists"))
        });
    }
    tx.insert(QuadRef::new(&user, rdf_type, &c_user, g));
    tx.insert(QuadRef::new(&user, &p_username, &name, g));
    tx.insert(QuadRef::new(&user, &p_hash, &hash, g));
    if let Some(name) = display_name {
        let lit = Literal::new_simple_literal(name);
        tx.insert(QuadRef::new(&user, &activitystreams("name"), &lit, g));
    }
    if let Some(team) = &team {
        tx.insert(QuadRef::new(team, &p_member, &user, g));
    }
    if let Some(former) = former_iri
        && *former != user
    {
        tx.insert(QuadRef::new(&user, &mlipe("formerIri"), former, g));
    }
    tx.commit().map_err(|e| StoreErr(e.to_string()))?;
    Ok(user)
}

/// `now` as an `xsd:dateTime` literal (UTC, whole seconds).
fn now_literal() -> Literal {
    let now = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    Literal::new_typed_literal(now, NamedNode::new_unchecked(XSD_DATE_TIME))
}

/// Delete a user, keeping its username reserved (issue #18): every
/// system-store quad with the user as subject (profile, password, display
/// name) or as object (team memberships, admin roles) is removed, and a
/// minimal record `<user> a mlipe:DeletedUser ; mlipe:username "…" ;
/// mlipe:deletedAt "…"^^xsd:dateTime` is written in its place, under the
/// same IRI (so notes that name the user resolve to "deleted user"); any
/// `mlipe:formerIri` is kept. Nothing can log in as it, and
/// [`create_user`] refuses the name for good. One transaction, model API
/// only. Deleting an already deleted user changes nothing.
pub fn delete_user(store: &Store, user_iri: &str) -> Result<(), String> {
    let iri = user_iri.trim_matches(|c| c == '<' || c == '>');
    let user = NamedNode::new(iri).map_err(|e| format!("Invalid user IRI: {e}"))?;
    let node = NamedOrBlankNode::from(user.clone());
    let Some(record) = record_of(store, &node) else {
        return Err(format!("No user <{iri}>"));
    };
    if record.deleted {
        return Ok(());
    }
    let rdf_type = NamedNodeRef::new_unchecked(RDF_TYPE);
    let g = GraphNameRef::DefaultGraph;
    let mut tx = store.start_transaction().map_err(|e| e.to_string())?;
    let as_subject = tx.quads_for_pattern(Some(user.as_ref().into()), None, None, None);
    let as_object = tx.quads_for_pattern(None, None, Some(user.as_ref().into()), None);
    let quads: Vec<Quad> = as_subject
        .chain(as_object)
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    for q in &quads {
        tx.remove(q);
    }
    let name = Literal::new_simple_literal(&record.username);
    tx.insert(QuadRef::new(&user, rdf_type, &mlipe("DeletedUser"), g));
    tx.insert(QuadRef::new(&user, &mlipe("username"), &name, g));
    tx.insert(QuadRef::new(&user, &mlipe("deletedAt"), &now_literal(), g));
    for former in &record.former_iris {
        if let Ok(f) = NamedNode::new(former) {
            tx.insert(QuadRef::new(&user, &mlipe("formerIri"), &f, g));
        }
    }
    tx.commit().map_err(|e| e.to_string())
}

/// Reserve `username` without an account behind it: a `mlipe:DeletedUser`
/// record with a fresh IRI, as [`delete_user`] leaves. For the migration,
/// which meets note authors whose account no longer exists. If any record
/// (active or deleted) already holds the name, it is returned unchanged.
/// Returns the record's IRI.
pub fn reserve_username(
    store: &Store,
    base_url: &str,
    username: &str,
) -> Result<NamedNode, String> {
    if let Some(existing) = user_by_username(store, username) {
        return NamedNode::new(existing.iri).map_err(|e| e.to_string());
    }
    let user = mint_user_iri(base_url)?;
    let rdf_type = NamedNodeRef::new_unchecked(RDF_TYPE);
    let g = GraphNameRef::DefaultGraph;
    let name = Literal::new_simple_literal(username);
    let mut tx = store.start_transaction().map_err(|e| e.to_string())?;
    tx.insert(QuadRef::new(&user, rdf_type, &mlipe("DeletedUser"), g));
    tx.insert(QuadRef::new(&user, &mlipe("username"), &name, g));
    tx.insert(QuadRef::new(&user, &mlipe("deletedAt"), &now_literal(), g));
    tx.commit().map_err(|e| e.to_string())?;
    Ok(user)
}

/// Set or clear a user's display name (`as:name`): `None` or an empty name
/// removes it. Validates ([`is_valid_display_name`]); one transaction, model
/// API only. Refused for a deleted user.
pub fn set_display_name(
    store: &Store,
    user_iri: &str,
    name: Option<&str>,
) -> Result<(), DisplayNameError> {
    use DisplayNameError::{Deleted, Invalid, NotFound, Store as StoreErr};
    let iri = user_iri.trim_matches(|c| c == '<' || c == '>');
    let user = NamedNode::new(iri).map_err(|_| NotFound)?;
    let Some(record) = record_of(store, &NamedOrBlankNode::from(user.clone())) else {
        return Err(NotFound);
    };
    if record.deleted {
        return Err(Deleted);
    }
    let name = name.map(str::trim).filter(|n| !n.is_empty());
    if let Some(n) = name
        && !is_valid_display_name(n)
    {
        return Err(Invalid(format!(
            "Invalid display name: at most {MAX_DISPLAY_NAME_LEN} characters, no control characters, not a label concon shows itself (\"deleted user\", \"unknown user\", \"user\")"
        )));
    }
    let p_name = activitystreams("name");
    let mut tx = store
        .start_transaction()
        .map_err(|e| StoreErr(e.to_string()))?;
    let old: Vec<Quad> = tx
        .quads_for_pattern(
            Some(user.as_ref().into()),
            Some(p_name.as_ref()),
            None,
            None,
        )
        .collect::<Result<_, _>>()
        .map_err(|e| StoreErr(e.to_string()))?;
    for q in &old {
        tx.remove(q);
    }
    if let Some(n) = name {
        let lit = Literal::new_simple_literal(n);
        tx.insert(QuadRef::new(
            &user,
            &p_name,
            &lit,
            GraphNameRef::DefaultGraph,
        ));
    }
    tx.commit().map_err(|e| StoreErr(e.to_string()))
}

/// Why [`set_display_name`] refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisplayNameError {
    /// The name does not pass [`is_valid_display_name`].
    Invalid(String),
    /// No user has this IRI.
    NotFound,
    /// The account was deleted.
    Deleted,
    /// The system store failed.
    Store(String),
}

impl std::fmt::Display for DisplayNameError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(why) | Self::Store(why) => f.write_str(why),
            Self::NotFound => f.write_str("User not found"),
            Self::Deleted => f.write_str("The account was deleted"),
        }
    }
}

/// Stored usernames that do not pass [`is_valid_username`] — accounts created
/// before the rule existed. They can still log in (lookups treat the username
/// as data), but cannot be re-created or imported as they are; the operator
/// should rename them. Sorted, deduplicated. Reported at startup.
pub fn invalid_usernames(store: &Store) -> Vec<String> {
    let p_username = mlipe("username");
    let mut names: Vec<String> = store
        .quads_for_pattern(None, Some(p_username.as_ref()), None, None)
        .filter_map(Result::ok)
        .filter_map(|q| match q.object {
            Term::Literal(l) => Some(l.value().to_string()),
            _ => None,
        })
        .filter(|n| !is_valid_username(n))
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Create a sub-team `name` under the team `parent_iri`: `<team> a
/// mlipe:Team ; mlipe:teamName "<name>" ; mlipe:hasParentTeam <parent>`. The
/// one creation path shared by the sub-team form and the teams import. The
/// team IRI is minted from the parent's path (`<TEAM_IRI_PREFIX><name>` under
/// the root team, `<parent>/<name>` elsewhere), so it stays the `/`-joined
/// name path. Validates the name ([`is_valid_team_name`]), refuses a name
/// already used under the same parent or an IRI already in use (this also
/// keeps `root` from being re-minted under the root team), and writes through
/// the model API in one transaction, so the name never reaches SPARQL text
/// and a team is never half-written. Directly under the root team the
/// [`RESERVED_ROOT_TEAM_NAMES`] are refused as invalid. Returns the new
/// team's IRI.
pub fn create_team(
    store: &Store,
    parent_iri: &str,
    name: &str,
) -> Result<NamedNode, CreateTeamError> {
    use CreateTeamError::{Exists, Invalid, Store as StoreErr};
    if !is_valid_team_name(name) {
        return Err(Invalid(format!("Invalid team name '{name}'")));
    }
    let parent_iri = parent_iri.trim_matches(|c| c == '<' || c == '>');
    let parent = NamedNode::new(parent_iri)
        .map_err(|e| Invalid(format!("Invalid parent team IRI: {e}")))?;
    let team_iri = if parent_iri == ROOT_TEAM_IRI {
        if is_reserved_root_team_name(name) {
            return Err(Invalid(format!(
                "Team name '{name}' is reserved at the root level (/{name} is served by the site)"
            )));
        }
        format!("{TEAM_IRI_PREFIX}{name}")
    } else if parent_iri.starts_with(TEAM_IRI_PREFIX) {
        format!("{parent_iri}/{name}")
    } else {
        return Err(Invalid(format!(
            "Parent team IRI '{parent_iri}' is not under {TEAM_IRI_PREFIX}"
        )));
    };
    let team = NamedNode::new(team_iri).map_err(|e| Invalid(e.to_string()))?;
    let rdf_type = NamedNodeRef::new_unchecked(RDF_TYPE);
    let (c_team, p_name, p_parent) = (mlipe("Team"), mlipe("teamName"), mlipe("hasParentTeam"));
    let name_lit = Literal::new_simple_literal(name);
    let g = GraphNameRef::DefaultGraph;
    let mut tx = store
        .start_transaction()
        .map_err(|e| StoreErr(e.to_string()))?;
    // Both existence checks run inside the transaction, on the same snapshot
    // the writes land on.
    let iri_taken = tx
        .quads_for_pattern(Some(team.as_ref().into()), None, None, None)
        .next()
        .is_some();
    let name_taken = tx
        .quads_for_pattern(
            None,
            Some(p_name.as_ref()),
            Some(TermRef::from(name_lit.as_ref())),
            None,
        )
        .filter_map(Result::ok)
        .any(|q| {
            tx.contains(QuadRef::new(
                q.subject.as_ref(),
                p_parent.as_ref(),
                parent.as_ref(),
                g,
            ))
            .unwrap_or(false)
        });
    if iri_taken || name_taken {
        return Err(Exists(format!("Team '{name}' already exists here")));
    }
    tx.insert(QuadRef::new(&team, rdf_type, &c_team, g));
    tx.insert(QuadRef::new(&team, &p_name, &name_lit, g));
    tx.insert(QuadRef::new(&team, &p_parent, &parent, g));
    tx.commit().map_err(|e| StoreErr(e.to_string()))?;
    Ok(team)
}

/// Stored team names that do not pass [`is_valid_team_name`] — teams created
/// before the rule existed. Such a team cannot be reached by URL (its path
/// segment is rejected before lookup), re-created or imported as it is; the
/// operator should rename it. Sorted, deduplicated. Reported at startup.
pub fn invalid_team_names(store: &Store) -> Vec<String> {
    let p_name = mlipe("teamName");
    let mut names: Vec<String> = store
        .quads_for_pattern(None, Some(p_name.as_ref()), None, None)
        .filter_map(Result::ok)
        .filter_map(|q| match q.object {
            Term::Literal(l) => Some(l.value().to_string()),
            _ => None,
        })
        .filter(|n| !is_valid_team_name(n))
        .collect();
    names.sort();
    names.dedup();
    names
}

/// The `(username, password)` of an `Authorization: Basic …` header value;
/// `None` for any other scheme or a malformed value.
pub fn basic_credentials(value: &str) -> Option<(String, String)> {
    use base64::Engine;
    let b64 = value
        .strip_prefix("Basic ")
        .or_else(|| value.strip_prefix("basic "))?;
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .ok()?;
    let creds = String::from_utf8(decoded).ok()?;
    let (username, password) = creds.split_once(':')?;
    Some((username.to_string(), password.to_string()))
}

/// Verify HTTP Basic credentials from an `Authorization` header against the
/// user store. Returns the authenticated user's IRI (e.g. `<https://…/users/x>`)
/// on success. Used to authenticate the non-interactive ingest loader.
pub fn authenticate_basic(store: &Store, authorization: Option<&str>) -> Option<String> {
    let (username, password) = basic_credentials(authorization?)?;
    let (user_iri, hash) = find_user_by_username(store, &username)?;
    if verify_password(&password, &hash) {
        Some(user_iri)
    } else {
        None
    }
}

/// Whether `user_iri` may write (publish/ingest/update) `dataset_name`.
/// Minimal write-authorization (the rest of the role matrix is Epic B4):
/// root-team admins may write any dataset; otherwise the user must be an admin
/// (`mlipe:hasAdmin`) of the dataset's owning team. The dataset name is escaped
/// before interpolation.
pub fn can_write_dataset(store: &Store, user_iri: &str, dataset_name: &str) -> bool {
    if is_root_admin(store, user_iri) {
        return true;
    }
    let iri = user_iri.trim_matches(|c| c == '<' || c == '>');
    let name = dataset_name.replace('\\', r"\\").replace('"', r#"\""#);
    let query = format!(
        r#"
        PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
        ASK {{
            ?team mlipe:ownsDataset ?ds ;
                  mlipe:hasAdmin <{iri}> .
            ?ds mlipe:datasetName "{name}" .
        }}
        "#,
    );
    matches!(sparql_query(store, &query), Ok(QueryResults::Boolean(true)))
}

/// Check if a user is an admin of the root team.
pub fn is_root_admin(store: &Store, user_iri: &str) -> bool {
    let iri = user_iri.trim_matches(|c| c == '<' || c == '>');
    let query = format!(
        r#"
        PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
        ASK {{
            ?team a mlipe:Team .
            FILTER NOT EXISTS {{ ?team mlipe:hasParentTeam ?parent }}
            ?team mlipe:hasAdmin <{iri}> .
        }}
        "#,
    );
    sparql_query(store, &query)
        .ok()
        .and_then(|r| match r {
            QueryResults::Boolean(b) => Some(b),
            _ => None,
        })
        .unwrap_or(false)
}

/// Whether `user_iri` is a direct admin (`mlipe:hasAdmin`) of `team_iri`.
/// Model-API lookup — neither IRI is interpolated into SPARQL text.
pub fn is_team_admin(store: &Store, user_iri: &str, team_iri: &str) -> bool {
    let strip = |s: &str| s.trim_matches(|c| c == '<' || c == '>').to_string();
    let (Ok(team), Ok(user), Ok(has_admin)) = (
        NamedNode::new(strip(team_iri)),
        NamedNode::new(strip(user_iri)),
        NamedNode::new(format!("{MLIPE_NS}hasAdmin")),
    ) else {
        return false;
    };
    store
        .quads_for_pattern(
            Some(team.as_ref().into()),
            Some(has_admin.as_ref()),
            Some(user.as_ref().into()),
            None,
        )
        .next()
        .is_some_and(|q| q.is_ok())
}

/// Whether `user_iri` may create a dataset owned by `team_iri`: root-team
/// admins may create anywhere; otherwise the user must be an admin of that
/// team. (The pre-creation counterpart of `can_write_dataset`, which needs the
/// dataset's metadata to exist.)
pub fn can_create_dataset_in_team(store: &Store, user_iri: &str, team_iri: &str) -> bool {
    is_root_admin(store, user_iri) || is_team_admin(store, user_iri, team_iri)
}

fn query_dataset_names(store: &Store, query: &str) -> Vec<DatasetInfo> {
    let mut datasets = Vec::new();
    if let Ok(QueryResults::Solutions(solutions)) = sparql_query(store, query) {
        for solution in solutions.flatten() {
            if let Some(name) = solution.get("name") {
                datasets.push(DatasetInfo {
                    name: strip_literal(&name.to_string()),
                });
            }
        }
    }
    datasets
}

/// Get teams where the user is an admin (for dataset creation).
pub fn get_user_admin_teams(store: &Store, user_iri: &str) -> Vec<TeamInfo> {
    let iri = user_iri.trim_matches(|c| c == '<' || c == '>');
    let query = format!(
        r#"
        PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
        SELECT ?team ?name WHERE {{
            ?team a mlipe:Team ;
                  mlipe:teamName ?name ;
                  mlipe:hasAdmin <{iri}> .
        }}
        "#,
    );

    let mut teams = Vec::new();
    if let Ok(QueryResults::Solutions(solutions)) = sparql_query(store, &query) {
        for solution in solutions.flatten() {
            if let (Some(iri), Some(name)) = (solution.get("team"), solution.get("name")) {
                teams.push(TeamInfo {
                    iri: iri.to_string(),
                    name: literal_value(name),
                });
            }
        }
    }
    teams
}

/// User info for display purposes (active accounts only).
#[derive(Clone)]
pub struct UserInfo {
    pub username: String,
    /// The user IRI in its `<…>` display form.
    pub iri: String,
    /// `as:name`, if set.
    pub display_name: Option<String>,
    pub teams: Vec<TeamInfo>,
}

impl UserInfo {
    /// The [`UserRecord`] view of this info (not deleted, no former IRIs).
    pub fn record(&self) -> UserRecord {
        UserRecord {
            iri: self.iri.trim_matches(|c| c == '<' || c == '>').to_string(),
            username: self.username.clone(),
            display_name: self.display_name.clone(),
            deleted: false,
            former_iris: Vec::new(),
        }
    }

    /// How `viewer` sees this user.
    pub fn view(&self, viewer: &Viewer<'_>) -> UserView {
        view_of(Some(&self.record()), &self.iri, viewer)
    }
}

/// `(?user, ?username, ?dn)` rows of a user listing query into `UserInfo`s.
fn user_infos(store: &Store, query: &str, with_teams: bool) -> Vec<UserInfo> {
    let mut users = Vec::new();
    if let Ok(QueryResults::Solutions(solutions)) = sparql_query(store, query) {
        for solution in solutions.flatten() {
            if let (Some(user), Some(username)) = (solution.get("user"), solution.get("username")) {
                let iri = user.to_string();
                let teams = if with_teams {
                    get_user_member_teams(store, &iri)
                } else {
                    Vec::new()
                };
                users.push(UserInfo {
                    username: literal_value(username),
                    display_name: solution
                        .get("dn")
                        .map(literal_value)
                        .filter(|n| !n.trim().is_empty()),
                    iri,
                    teams,
                });
            }
        }
    }
    users
}

/// List all active users in the system store (deleted accounts' reserved
/// records are not users).
pub fn list_all_users(store: &Store) -> Vec<UserInfo> {
    let query = r#"
        PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
        PREFIX as: <https://www.w3.org/ns/activitystreams#>
        SELECT ?user ?username ?dn WHERE {
            ?user a mlipe:User ;
                  mlipe:username ?username .
            OPTIONAL { ?user as:name ?dn }
        }
        ORDER BY ?username
    "#;
    user_infos(store, query, true)
}

/// Reserved usernames: those of deleted accounts. Sorted.
pub fn reserved_usernames(store: &Store) -> Vec<String> {
    let query = r#"
        PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
        SELECT ?username WHERE {
            ?user a mlipe:DeletedUser ;
                  mlipe:username ?username .
        }
        ORDER BY ?username
    "#;
    let mut names = Vec::new();
    if let Ok(QueryResults::Solutions(solutions)) = sparql_query(store, query) {
        for solution in solutions.flatten() {
            if let Some(n) = solution.get("username") {
                names.push(literal_value(n));
            }
        }
    }
    names
}

/// Get teams where the user is a member.
pub fn get_user_member_teams(store: &Store, user_iri: &str) -> Vec<TeamInfo> {
    let iri = user_iri.trim_matches(|c| c == '<' || c == '>');
    let query = format!(
        r#"
        PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
        SELECT ?team ?name WHERE {{
            ?team a mlipe:Team ;
                  mlipe:teamName ?name ;
                  mlipe:hasMember <{iri}> .
        }}
        "#,
    );

    let mut teams = Vec::new();
    if let Ok(QueryResults::Solutions(solutions)) = sparql_query(store, &query) {
        for solution in solutions.flatten() {
            if let (Some(iri), Some(name)) = (solution.get("team"), solution.get("name")) {
                teams.push(TeamInfo {
                    iri: iri.to_string(),
                    name: literal_value(name),
                });
            }
        }
    }
    teams
}

/// Get datasets owned by a team.
pub fn get_team_datasets(store: &Store, team_iri: &str) -> Vec<DatasetInfo> {
    let iri = team_iri.trim_matches(|c| c == '<' || c == '>');
    let query = format!(
        r#"
        PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
        SELECT ?name WHERE {{
            <{iri}> mlipe:ownsDataset ?ds .
            ?ds mlipe:datasetName ?name .
        }}
        "#,
    );
    query_dataset_names(store, &query)
}

/// File action types for permission checking.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum FileAction {
    Read,
    Write,
    Delete,
}

/// Check if a user can perform a file action on a team's files.
///
/// Permission model:
/// - Team admins: all actions (Read, Write, Delete)
/// - Team members: Read + Write
/// - Explicit role grants via mlipe:permitsAction
/// - Monotonic: access on a parent team implies access on child teams
pub fn can_access_files(store: &Store, user_iri: &str, team_iri: &str, action: FileAction) -> bool {
    let user_clean = user_iri.trim_matches(|c| c == '<' || c == '>');

    // Walk up the team hierarchy (monotonic permissions)
    let mut current_team = team_iri.trim_matches(|c| c == '<' || c == '>').to_string();

    loop {
        // Check admin
        let admin_query = format!(
            r#"
            PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
            ASK {{ <{current_team}> mlipe:hasAdmin <{user_clean}> }}
            "#,
        );
        if let Ok(QueryResults::Boolean(true)) = sparql_query(store, &admin_query) {
            return true; // Admins can do anything
        }

        // Check member (Read + Write)
        if action != FileAction::Delete {
            let member_query = format!(
                r#"
                PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
                ASK {{ <{current_team}> mlipe:hasMember <{user_clean}> }}
                "#,
            );
            if let Ok(QueryResults::Boolean(true)) = sparql_query(store, &member_query) {
                return true;
            }
        }

        // Check explicit role grants
        let action_iri = match action {
            FileAction::Read => "mlipe:FileReadAction",
            FileAction::Write => "mlipe:FileWriteAction",
            FileAction::Delete => "mlipe:FileDeleteAction",
        };
        let role_query = format!(
            r#"
            PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
            ASK {{
                <{user_clean}> mlipe:hasRole ?role .
                ?role mlipe:roleInTeam <{current_team}> ;
                      mlipe:permitsAction {action_iri} .
            }}
            "#,
        );
        if let Ok(QueryResults::Boolean(true)) = sparql_query(store, &role_query) {
            return true;
        }

        // Walk up to parent team
        let parent_query = format!(
            r#"
            PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
            SELECT ?parent WHERE {{
                <{current_team}> mlipe:hasParentTeam ?parent .
            }}
            LIMIT 1
            "#,
        );

        let mut parent = None;
        if let Ok(QueryResults::Solutions(solutions)) = sparql_query(store, &parent_query) {
            for solution in solutions.flatten() {
                parent = solution.get("parent").map(|v| {
                    v.to_string()
                        .trim_matches(|c| c == '<' || c == '>')
                        .to_string()
                });
            }
        }

        match parent {
            Some(p) => current_team = p,
            None => break, // Reached root, no access
        }
    }

    false
}

/// Get members of a team by team IRI.
/// Check if a user can see a team.
///
/// Rules (monotonic):
/// - Root admins: can see all teams
/// - User is member or admin of the team: can see it
/// - User is member or admin of any ancestor team: can see it
pub fn can_see_team(store: &Store, user_iri: &str, team_iri: &str) -> bool {
    if is_root_admin(store, user_iri) {
        return true;
    }

    let user_clean = user_iri.trim_matches(|c| c == '<' || c == '>');
    let mut current_team = team_iri.trim_matches(|c| c == '<' || c == '>').to_string();

    loop {
        // Check member
        let member_query = format!(
            r#"
            PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
            ASK {{ <{current_team}> mlipe:hasMember <{user_clean}> }}
            "#,
        );
        if let Ok(QueryResults::Boolean(true)) = sparql_query(store, &member_query) {
            return true;
        }

        // Check admin
        let admin_query = format!(
            r#"
            PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
            ASK {{ <{current_team}> mlipe:hasAdmin <{user_clean}> }}
            "#,
        );
        if let Ok(QueryResults::Boolean(true)) = sparql_query(store, &admin_query) {
            return true;
        }

        // Walk up to parent team
        let parent_query = format!(
            r#"
            PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
            SELECT ?parent WHERE {{
                <{current_team}> mlipe:hasParentTeam ?parent .
            }}
            LIMIT 1
            "#,
        );

        let mut parent = None;
        if let Ok(QueryResults::Solutions(solutions)) = sparql_query(store, &parent_query) {
            for solution in solutions.flatten() {
                parent = solution.get("parent").map(|v| {
                    v.to_string()
                        .trim_matches(|c| c == '<' || c == '>')
                        .to_string()
                });
            }
        }

        match parent {
            Some(p) => current_team = p,
            None => break,
        }
    }

    false
}

/// Filter sub-teams by visibility for a user.
pub fn get_visible_sub_teams(
    store: &Store,
    user_iri: &str,
    parent_segments: &[String],
) -> Vec<TeamInfo> {
    let all = get_sub_teams(store, parent_segments);
    if is_root_admin(store, user_iri) {
        return all;
    }
    all.into_iter()
        .filter(|t| {
            let iri = t.iri.trim_matches(|c| c == '<' || c == '>');
            can_see_team(store, user_iri, iri)
        })
        .collect()
}

/// Get members of a team and all its sub-teams recursively.
/// Deduplicates by username.
pub fn get_team_members_recursive(store: &Store, team_iri: &str) -> Vec<UserInfo> {
    let iri = team_iri.trim_matches(|c| c == '<' || c == '>');
    // Use a SPARQL property path to find all descendant teams
    let query = format!(
        r#"
        PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
        PREFIX as: <https://www.w3.org/ns/activitystreams#>
        SELECT DISTINCT ?user ?username ?dn WHERE {{
            {{
                <{iri}> mlipe:hasMember ?user .
            }} UNION {{
                ?subteam mlipe:hasParentTeam+ <{iri}> .
                ?subteam mlipe:hasMember ?user .
            }}
            ?user mlipe:username ?username .
            OPTIONAL {{ ?user as:name ?dn }}
        }}
        ORDER BY ?username
        "#,
    );
    user_infos(store, &query, false)
}

pub fn get_team_members(store: &Store, team_iri: &str) -> Vec<UserInfo> {
    let iri = team_iri.trim_matches(|c| c == '<' || c == '>');
    let query = format!(
        r#"
        PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
        PREFIX as: <https://www.w3.org/ns/activitystreams#>
        SELECT ?user ?username ?dn WHERE {{
            <{iri}> mlipe:hasMember ?user .
            ?user mlipe:username ?username .
            OPTIONAL {{ ?user as:name ?dn }}
        }}
        ORDER BY ?username
        "#,
    );
    user_infos(store, &query, false)
}

/// Resolve a team path (e.g., `["materials", "atomistic"]`) to a team IRI in
/// its `<…>` display form, walking the hierarchy root → materials →
/// atomistic by `mlipe:teamName` + `mlipe:hasParentTeam`. Returns `None` if
/// any segment does not resolve — and, before the store is consulted, if any
/// segment is not a valid team name ([`is_valid_team_name`]): a URL segment
/// that could not name a team is simply not found. Each segment is matched as
/// a literal *value* through the model API; no query text is built from it.
pub fn resolve_team_path(store: &Store, segments: &[String]) -> Option<String> {
    if !segments.iter().all(|s| is_valid_team_name(s)) {
        return None;
    }
    let mut current = root_team(store)?;
    for segment in segments {
        current = child_team_named(store, &current, segment)?;
    }
    Some(current.to_string())
}

/// The root team: the one `mlipe:Team` without a `mlipe:hasParentTeam`.
fn root_team(store: &Store) -> Option<NamedOrBlankNode> {
    let root_query = r#"
        PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
        SELECT ?team WHERE {
            ?team a mlipe:Team .
            FILTER NOT EXISTS { ?team mlipe:hasParentTeam ?parent }
        }
        LIMIT 1
    "#;
    let QueryResults::Solutions(solutions) = sparql_query(store, root_query).ok()? else {
        return None;
    };
    solutions.flatten().find_map(|sol| match sol.get("team") {
        Some(Term::NamedNode(n)) => Some(NamedOrBlankNode::from(n.clone())),
        Some(Term::BlankNode(b)) => Some(NamedOrBlankNode::from(b.clone())),
        _ => None,
    })
}

/// The `mlipe:Team` whose `mlipe:teamName` is exactly `name` and whose
/// `mlipe:hasParentTeam` is `parent`. Model-API lookup: the name is a literal
/// value, never query text.
fn child_team_named(
    store: &Store,
    parent: &NamedOrBlankNode,
    name: &str,
) -> Option<NamedOrBlankNode> {
    let rdf_type = NamedNodeRef::new_unchecked(RDF_TYPE);
    let (c_team, p_name, p_parent) = (mlipe("Team"), mlipe("teamName"), mlipe("hasParentTeam"));
    let name_lit = Literal::new_simple_literal(name);
    let g = GraphNameRef::DefaultGraph;
    store
        .quads_for_pattern(
            None,
            Some(p_name.as_ref()),
            Some(TermRef::from(name_lit.as_ref())),
            None,
        )
        .filter_map(Result::ok)
        .map(|q| q.subject)
        .find(|team| {
            let parent_term = TermRef::from(parent.as_ref());
            store
                .contains(QuadRef::new(
                    team.as_ref(),
                    p_parent.as_ref(),
                    parent_term,
                    g,
                ))
                .unwrap_or(false)
                && store
                    .contains(QuadRef::new(team.as_ref(), rdf_type, c_team.as_ref(), g))
                    .unwrap_or(false)
        })
}

/// Get direct sub-teams of a team identified by path segments.
pub fn get_sub_teams(store: &Store, parent_segments: &[String]) -> Vec<TeamInfo> {
    let parent_iri = if parent_segments.is_empty() {
        // Root team
        match resolve_team_path(store, &[]) {
            Some(iri) => iri,
            None => return Vec::new(),
        }
    } else {
        match resolve_team_path(store, parent_segments) {
            Some(iri) => iri,
            None => return Vec::new(),
        }
    };

    let parent_clean = parent_iri.trim_matches(|c| c == '<' || c == '>');
    let query = format!(
        r#"
        PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
        SELECT ?team ?name WHERE {{
            ?team a mlipe:Team ;
                  mlipe:teamName ?name ;
                  mlipe:hasParentTeam <{parent_clean}> .
        }}
        ORDER BY ?name
        "#,
    );

    let mut teams = Vec::new();
    if let Ok(QueryResults::Solutions(solutions)) = sparql_query(store, &query) {
        for solution in solutions.flatten() {
            if let (Some(iri), Some(name)) = (solution.get("team"), solution.get("name")) {
                teams.push(TeamInfo {
                    iri: iri.to_string(),
                    name: literal_value(name),
                });
            }
        }
    }
    teams
}

/// Strip surrounding quotes and optional datatype suffix from an RDF literal string.
pub fn strip_literal(s: &str) -> String {
    let s = s.trim();
    if let Some(s) = s.strip_prefix('"') {
        // Find the closing quote (handle ^^datatype)
        if let Some(end) = s.rfind('"') {
            return s[..end].to_string();
        }
    }
    s.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_password_hash_and_verify() {
        let password = "test-password";
        let hash = hash_password(password);
        assert!(verify_password(password, &hash));
        assert!(!verify_password("wrong-password", &hash));
    }

    #[test]
    fn test_session_store() {
        let store = SessionStore::new();
        let sid = store.create_session("alice".into(), "http://example.org/alice".into());
        let session = store.get_session(&sid).unwrap();
        assert_eq!(session.username, "alice");
        store.remove_session(&sid);
        assert!(store.get_session(&sid).is_none());
    }

    /// A session older than the store's max age is rejected server-side, even
    /// if the client still presents its id.
    #[test]
    fn test_session_expires_after_max_age() {
        let store = SessionStore::with_max_age(std::time::Duration::from_millis(20));
        let sid = store.create_session("alice".into(), "http://example.org/alice".into());
        assert!(store.get_session(&sid).is_some());
        std::thread::sleep(std::time::Duration::from_millis(40));
        assert!(store.get_session(&sid).is_none());
        // Still absent on a second lookup (it was dropped, not just hidden).
        assert!(store.get_session(&sid).is_none());
    }

    /// Creating a session sweeps expired ones from the store.
    #[test]
    fn test_create_session_sweeps_expired() {
        let store = SessionStore::with_max_age(std::time::Duration::from_millis(20));
        let old = store.create_session("alice".into(), "http://example.org/alice".into());
        std::thread::sleep(std::time::Duration::from_millis(40));
        let fresh = store.create_session("bob".into(), "http://example.org/bob".into());
        assert_eq!(store.sessions.read().unwrap().len(), 1);
        assert!(store.get_session(&old).is_none());
        assert_eq!(store.get_session(&fresh).unwrap().username, "bob");
    }

    #[test]
    fn test_strip_literal() {
        assert_eq!(strip_literal(r#""hello""#), "hello");
        assert_eq!(
            strip_literal(r#""hello"^^<http://www.w3.org/2001/XMLSchema#string>"#),
            "hello"
        );
    }

    /// Insert a user straight through the model API, bypassing validation —
    /// stands in for an account created before the username rule existed.
    fn insert_legacy_user(store: &Store, iri: &str, username: &str, password: &str) {
        let user = NamedNode::new(iri).unwrap();
        let name = Literal::new_simple_literal(username);
        let hash = Literal::new_simple_literal(hash_password(password));
        let (p_name, p_hash) = (mlipe("username"), mlipe("passwordHash"));
        let g = GraphNameRef::DefaultGraph;
        let rdf_type = NamedNodeRef::new_unchecked(RDF_TYPE);
        store
            .insert(QuadRef::new(&user, rdf_type, &mlipe("User"), g))
            .unwrap();
        store
            .insert(QuadRef::new(&user, &p_name, &name, g))
            .unwrap();
        store
            .insert(QuadRef::new(&user, &p_hash, &hash, g))
            .unwrap();
    }

    fn basic(username: &str, password: &str) -> String {
        use base64::Engine;
        let creds =
            base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
        format!("Basic {creds}")
    }

    #[test]
    fn username_rule_allow_list() {
        for ok in [
            "alice",
            "a.b-c_1",
            "first.last@example.org",
            "st154713@stud.uni-stuttgart.de",
            "A1",
        ] {
            assert!(is_valid_username(ok), "{ok} should be valid");
        }
        for bad in [
            "",
            ".hidden",
            "a/b",
            "a b",
            "a\"b",
            "a\\b",
            "a'b",
            "a}b",
            "a<b",
            "a\nb",
            "ä",
            "a:b",
            "\"} ?u mlipe:username ?n . {\"",
        ] {
            assert!(!is_valid_username(bad), "{bad:?} should be invalid");
        }
        let max = "a".repeat(MAX_USERNAME_LEN);
        assert!(is_valid_username(&max));
        assert!(!is_valid_username(&format!("{max}a")));
        // A UUID-shaped name would be taken for a user id by `/_users/{id}`.
        assert!(!is_valid_username("123e4567-e89b-12d3-a456-426614174000"));
    }

    const BASE: &str = "https://kg.example.org";

    /// User IRIs are minted under `<base_url>/_users/` with a random UUID and
    /// contain nothing of the username; the page path is derived from the
    /// IRI alone.
    #[test]
    fn user_iris_are_opaque_and_under_the_base_url() {
        let a = mint_user_iri(BASE).unwrap();
        let b = mint_user_iri("https://kg.example.org/").unwrap();
        assert_ne!(a, b);
        for iri in [&a, &b] {
            let id = iri
                .as_str()
                .strip_prefix("https://kg.example.org/_users/")
                .expect("under the base URL");
            assert!(is_uuid(id), "{id}");
            assert_eq!(id, id.to_lowercase());
            assert_eq!(
                user_page_path(iri.as_str()).unwrap(),
                format!("/_users/{id}")
            );
            assert_eq!(user_id_of(iri.as_str()).unwrap(), id);
            assert_eq!(user_iri_for_id(BASE, id).unwrap().as_str(), iri.as_str());
        }
        assert!(user_page_path("https://mlipe.2mia.org/users/alice").is_none());
        assert!(user_page_path("https://kg.example.org/_users/alice").is_none());
        assert!(user_iri_for_id(BASE, "alice").is_none());
        assert!(user_iri_for_id(BASE, "../x").is_none());

        let store = Store::new().unwrap();
        let u = create_user(&store, BASE, "first.last@example.org", "h", None, None).unwrap();
        assert!(!u.as_str().contains("first"), "{u}");
        assert!(users_not_under(&store, BASE).is_empty());
        assert_eq!(
            users_not_under(&store, "https://other.example.org"),
            vec![u.as_str().to_string()]
        );
    }

    #[test]
    fn lookup_treats_the_username_as_data() {
        let store = Store::new().unwrap();
        let alice = create_user(&store, BASE, "alice", &hash_password("pw-a"), None, None).unwrap();
        // A legacy account whose name would break a quoted SPARQL literal.
        let weird = "o'hara \"quoted\" \\ back } . ?x ?y ?z";
        insert_legacy_user(&store, "https://mlipe.2mia.org/users/legacy", weird, "pw-w");

        let (iri, hash) = find_user_by_username(&store, "alice").unwrap();
        assert_eq!(iri, format!("<{}>", alice.as_str()));
        assert!(verify_password("pw-a", &hash));

        // Query-shaped input finds nothing (and does not error).
        for hostile in [
            "alice\"",
            "alice\" } LIMIT 1 #",
            "\" } UNION { ?user mlipe:username ?any . ?user mlipe:passwordHash ?hash } #",
            "alice\\",
            "*",
            "",
        ] {
            assert!(
                find_user_by_username(&store, hostile).is_none(),
                "{hostile:?}"
            );
        }

        // The legacy account is found by its exact name only.
        let (iri, hash) = find_user_by_username(&store, weird).unwrap();
        assert_eq!(iri, "<https://mlipe.2mia.org/users/legacy>");
        assert!(verify_password("pw-w", &hash));
        assert!(find_user_by_username(&store, "o'hara").is_none());

        assert_eq!(invalid_usernames(&store), vec![weird.to_string()]);

        // Listings hand the UI the stored value, not its SPARQL serialisation,
        // so the profile link and the delete form work for legacy names too.
        let listed: Vec<String> = list_all_users(&store)
            .into_iter()
            .map(|u| u.username)
            .collect();
        assert!(listed.contains(&weird.to_string()), "{listed:?}");
        assert!(listed.contains(&"alice".to_string()));
    }

    #[test]
    fn basic_auth_with_unusual_usernames() {
        let store = Store::new().unwrap();
        let fl = create_user(
            &store,
            BASE,
            "first.last@example.org",
            &hash_password("s3cret"),
            None,
            None,
        )
        .unwrap();
        insert_legacy_user(
            &store,
            "https://mlipe.2mia.org/users/legacy",
            "we\"ird",
            "pw",
        );

        assert_eq!(
            authenticate_basic(&store, Some(&basic("first.last@example.org", "s3cret"))).as_deref(),
            Some(format!("<{}>", fl.as_str()).as_str())
        );
        assert_eq!(
            authenticate_basic(&store, Some(&basic("we\"ird", "pw"))).as_deref(),
            Some("<https://mlipe.2mia.org/users/legacy>")
        );
        assert!(authenticate_basic(&store, Some(&basic("we\"ird", "wrong"))).is_none());
        assert!(
            authenticate_basic(
                &store,
                Some(&basic("first.last@example.org\" } #", "s3cret"))
            )
            .is_none()
        );
        assert!(authenticate_basic(&store, Some(&basic("", "s3cret"))).is_none());
    }

    #[test]
    fn create_user_validates_and_enrols() {
        let store = Store::new().unwrap();
        let root = format!("<{ROOT_TEAM_IRI}>");
        let hash = hash_password("pw");

        for bad in ["", "a b", "a\"b", "a/b", ".x"] {
            assert!(
                matches!(
                    create_user(&store, BASE, bad, &hash, None, Some(&root)),
                    Err(CreateUserError::Invalid(_))
                ),
                "{bad:?}"
            );
        }
        assert!(find_user_by_username(&store, "a b").is_none());
        assert!(matches!(
            create_user(&store, BASE, "ok", &hash, Some("a\u{7}b"), None),
            Err(CreateUserError::Invalid(_))
        ));
        assert!(
            user_by_username(&store, "ok").is_none(),
            "nothing half-written"
        );

        let user = create_user(
            &store,
            BASE,
            "first.last@example.org",
            &hash,
            Some("  First Last "),
            Some(&root),
        )
        .unwrap();
        assert!(user.as_str().starts_with("https://kg.example.org/_users/"));
        assert!(
            matches!(
                create_user(&store, BASE, "first.last@example.org", &hash, None, None),
                Err(CreateUserError::Exists(_))
            ),
            "duplicate"
        );
        let rec = user_by_username(&store, "first.last@example.org").unwrap();
        assert_eq!(rec.display_name.as_deref(), Some("First Last"), "trimmed");
        assert!(!rec.deleted);
        assert_eq!(rec.iri, user.as_str());
        assert_eq!(user_by_iri(&store, user.as_str()), Some(rec.clone()));
        assert_eq!(
            user_by_id(&store, BASE, &user_id_of(user.as_str()).unwrap()),
            Some(rec)
        );
        let has_member = mlipe("hasMember");
        let root_node = NamedNode::new(ROOT_TEAM_IRI).unwrap();
        assert!(
            store
                .quads_for_pattern(
                    Some(root_node.as_ref().into()),
                    Some(has_member.as_ref()),
                    Some(user.as_ref().into()),
                    None
                )
                .next()
                .is_some(),
            "enrolled in root"
        );
        let (_, stored) = find_user_by_username(&store, "first.last@example.org").unwrap();
        assert_eq!(stored, hash);
        assert!(invalid_usernames(&store).is_empty());
    }

    #[test]
    fn update_and_delete_user() {
        let store = Store::new().unwrap();
        let root = format!("<{ROOT_TEAM_IRI}>");
        let user = create_user(
            &store,
            BASE,
            "alice",
            &hash_password("one"),
            Some("Alice"),
            Some(&root),
        )
        .unwrap();
        // Also an admin role pointing at the user.
        let has_admin = mlipe("hasAdmin");
        let root_node = NamedNode::new(ROOT_TEAM_IRI).unwrap();
        store
            .insert(QuadRef::new(
                &root_node,
                &has_admin,
                &user,
                GraphNameRef::DefaultGraph,
            ))
            .unwrap();

        update_password_hash(&store, user.as_str(), &hash_password("two")).unwrap();
        let (_, hash) = find_user_by_username(&store, "alice").unwrap();
        assert!(verify_password("two", &hash) && !verify_password("one", &hash));
        let p_hash = mlipe("passwordHash");
        assert_eq!(
            store
                .quads_for_pattern(
                    Some(user.as_ref().into()),
                    Some(p_hash.as_ref()),
                    None,
                    None
                )
                .count(),
            1,
            "exactly one hash after an update"
        );

        delete_user(&store, &format!("<{}>", user.as_str())).unwrap();
        // Nothing logs in as the account, nothing points at it any more …
        assert!(find_user_by_username(&store, "alice").is_none());
        assert!(find_user_iri(&store, "alice").is_none());
        assert_eq!(
            store
                .quads_for_pattern(None, None, Some(user.as_ref().into()), None)
                .count(),
            0
        );
        assert!(list_all_users(&store).is_empty());
        // … but the name stays reserved under the same IRI: a minimal record
        // (type, username, deletion time), no password, no display name.
        let rec = user_by_username(&store, "alice").expect("reserved record");
        assert!(rec.deleted);
        assert_eq!(rec.iri, user.as_str());
        assert_eq!(rec.display_name, None);
        assert_eq!(
            store
                .quads_for_pattern(Some(user.as_ref().into()), None, None, None)
                .count(),
            3
        );
        assert!(literal_object(&store, &user.clone().into(), &mlipe("deletedAt")).is_some());
        assert_eq!(reserved_usernames(&store), vec!["alice".to_string()]);
        assert!(matches!(
            create_user(&store, BASE, "alice", &hash_password("x"), None, None),
            Err(CreateUserError::Reserved(_))
        ));
        assert!(set_display_name(&store, user.as_str(), Some("A")).is_err());
        // Deleting twice changes nothing.
        delete_user(&store, user.as_str()).unwrap();
        assert_eq!(user_by_username(&store, "alice"), Some(rec));
        assert!(delete_user(&store, "https://kg.example.org/_users/nope").is_err());
    }

    /// The migration reserves the names of authors whose account is gone; a
    /// name already held (active or reserved) is returned, not duplicated.
    #[test]
    fn reserve_username_is_idempotent() {
        let store = Store::new().unwrap();
        let ghost = reserve_username(&store, BASE, "ghost").unwrap();
        assert_eq!(reserve_username(&store, BASE, "ghost").unwrap(), ghost);
        let rec = user_by_iri(&store, ghost.as_str()).unwrap();
        assert!(rec.deleted);
        assert_eq!(rec.username, "ghost");
        let alice = create_user(&store, BASE, "alice", "h", None, None).unwrap();
        assert_eq!(reserve_username(&store, BASE, "alice").unwrap(), alice);
        assert!(!user_by_username(&store, "alice").unwrap().deleted);
        assert!(matches!(
            create_user(&store, BASE, "ghost", "h", None, None),
            Err(CreateUserError::Reserved(_))
        ));
    }

    /// The display name is set, replaced and cleared through one function,
    /// which validates it; the user keeps exactly one `as:name`.
    #[test]
    fn display_name_is_set_and_cleared() {
        let store = Store::new().unwrap();
        let u = create_user(&store, BASE, "alice", "h", None, None).unwrap();
        assert_eq!(user_by_iri(&store, u.as_str()).unwrap().display_name, None);
        set_display_name(&store, u.as_str(), Some(" Alice Liddell ")).unwrap();
        assert_eq!(
            user_by_iri(&store, u.as_str())
                .unwrap()
                .display_name
                .as_deref(),
            Some("Alice Liddell")
        );
        set_display_name(&store, &format!("<{}>", u.as_str()), Some("Ada")).unwrap();
        let p_name = activitystreams("name");
        assert_eq!(
            store
                .quads_for_pattern(Some(u.as_ref().into()), Some(p_name.as_ref()), None, None)
                .count(),
            1
        );
        for bad in [
            "a\nb",
            "\u{1b}x",
            &"x".repeat(MAX_DISPLAY_NAME_LEN + 1),
            "deleted user",
            " Unknown User ",
            "USER",
            "user 0b1c2d3e",
        ] {
            assert!(
                set_display_name(&store, u.as_str(), Some(bad)).is_err(),
                "{bad:?}"
            );
        }
        assert_eq!(
            user_by_iri(&store, u.as_str())
                .unwrap()
                .display_name
                .as_deref(),
            Some("Ada")
        );
        set_display_name(&store, u.as_str(), Some("  ")).unwrap();
        assert_eq!(user_by_iri(&store, u.as_str()).unwrap().display_name, None);
        set_display_name(&store, u.as_str(), Some("Ada")).unwrap();
        set_display_name(&store, u.as_str(), None).unwrap();
        assert_eq!(user_by_iri(&store, u.as_str()).unwrap().display_name, None);
        assert!(set_display_name(&store, "https://kg.example.org/_users/nope", Some("x")).is_err());
    }

    /// The username visibility rule and the labels it produces: the username
    /// is shown to the user and to root admins; others see the display name
    /// or a neutral label; a deleted account is "deleted user" and an
    /// unexplained IRI "unknown user".
    #[test]
    fn user_views_follow_the_username_rule() {
        let store = Store::new().unwrap();
        let alice = create_user(&store, BASE, "alice@example.org", "h", None, None).unwrap();
        let bob = create_user(&store, BASE, "bob@example.org", "h", Some("Bob"), None).unwrap();
        let (alice, bob) = (alice.as_str(), bob.as_str());
        let anon = Viewer::ANONYMOUS;
        let as_alice = Viewer::new(Some(alice), false);
        let as_bob = Viewer::new(Some(bob), false);
        let admin = Viewer::new(Some("https://kg.example.org/_users/x"), true);

        assert!(may_see_username(&as_alice, alice));
        assert!(may_see_username(&as_alice, &format!("<{alice}>")));
        assert!(!may_see_username(&as_bob, alice));
        assert!(!may_see_username(&anon, alice));
        assert!(may_see_username(&admin, alice));

        let short = &user_id_of(alice).unwrap()[..8];
        let v = view_of_iri(&store, alice, &anon);
        assert_eq!(v.label, format!("user {short}"));
        assert_eq!(v.username, None);
        assert_eq!(v.href.as_deref(), user_page_path(alice).as_deref());
        assert!(!v.deleted);
        assert_eq!(
            view_of_iri(&store, alice, &as_bob).label,
            format!("user {short}")
        );
        let v = view_of_iri(&store, alice, &as_alice);
        assert_eq!(v.label, "alice@example.org");
        assert_eq!(v.username.as_deref(), Some("alice@example.org"));
        let v = view_of_iri(&store, alice, &admin);
        assert_eq!(v.label, "alice@example.org");
        assert_eq!(v.username.as_deref(), Some("alice@example.org"));

        // A display name is shown to everyone; the username still only to
        // those allowed.
        let v = view_of_iri(&store, bob, &anon);
        assert_eq!((v.label.as_str(), v.username), ("Bob", None));
        let v = view_of_iri(&store, bob, &admin);
        assert_eq!(
            (v.label.as_str(), v.username.as_deref()),
            ("Bob", Some("bob@example.org"))
        );

        delete_user(&store, bob).unwrap();
        let v = view_of_iri(&store, bob, &anon);
        assert_eq!(
            (v.label.as_str(), v.href, v.deleted),
            ("deleted user", None, true)
        );
        assert_eq!(
            view_of_iri(&store, bob, &admin).username.as_deref(),
            Some("bob@example.org")
        );

        let v = view_of_iri(
            &store,
            "https://kg.example.org/_users/00000000-0000-4000-8000-000000000000",
            &admin,
        );
        assert_eq!((v.label.as_str(), v.href), ("unknown user", None));

        // A legacy IRI (pre-v3 fixture) is linked by name.
        insert_legacy_user(
            &store,
            "https://mlipe.2mia.org/users/legacy",
            "legacy",
            "pw",
        );
        let v = view_of_iri(&store, "https://mlipe.2mia.org/users/legacy", &anon);
        assert_eq!(v.label, "user");
        assert_eq!(v.href, None);
        let infos = list_all_users(&store);
        assert_eq!(infos.len(), 2);
        assert_eq!(infos[0].view(&as_alice).label, "alice@example.org");
    }

    #[test]
    fn is_valid_team_name_matches_the_segment_rule_minus_views() {
        for ok in ["materials", "MetaLearn", "Az09_-.x", "a.b", "x_y", "sub.1"] {
            assert!(is_valid_team_name(ok), "{ok} should be valid");
        }
        for bad in [
            "",
            " ",
            "a b",
            "a/b",
            "a\"b",
            "a\\b",
            "a'b",
            "a\nb",
            ".hidden",
            "..",
            "_files",
            "_new_team",
            "ünïcode",
            "a{b",
            "a#b",
            "a<b>",
            "a}b",
        ] {
            assert!(!is_valid_team_name(bad), "{bad:?} should be invalid");
        }
        let max = "a".repeat(crate::store::MAX_NAME_SEGMENT_LEN);
        assert!(is_valid_team_name(&max));
        assert!(!is_valid_team_name(&format!("{max}a")));
    }

    fn seeded_store() -> Store {
        let store = Store::new().unwrap();
        crate::store::sparql_update(
            &store,
            r#"PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
            INSERT DATA {
              <https://mlipe.2mia.org/teams/root> a mlipe:Team ; mlipe:teamName "root" .
            }"#,
        )
        .unwrap();
        store
    }

    #[test]
    fn create_team_and_resolve_team_path_treat_names_as_data() {
        let store = seeded_store();
        let root = resolve_team_path(&store, &[]).unwrap();
        assert_eq!(root, format!("<{ROOT_TEAM_IRI}>"));

        let t = create_team(&store, ROOT_TEAM_IRI, "materials").unwrap();
        assert_eq!(t.as_str(), "https://mlipe.2mia.org/teams/materials");
        let sub = create_team(&store, t.as_str(), "atomistic").unwrap();
        assert_eq!(
            sub.as_str(),
            "https://mlipe.2mia.org/teams/materials/atomistic"
        );
        // The `<…>` display form the callers expect.
        assert_eq!(
            create_team(&store, &format!("<{}>", t.as_str()), "sub.2")
                .unwrap()
                .as_str(),
            "https://mlipe.2mia.org/teams/materials/sub.2"
        );

        let seg = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(
            resolve_team_path(&store, &seg(&["materials", "atomistic"])).unwrap(),
            "<https://mlipe.2mia.org/teams/materials/atomistic>"
        );
        assert!(resolve_team_path(&store, &seg(&["atomistic"])).is_none());
        assert!(resolve_team_path(&store, &seg(&["materials", "nope"])).is_none());
        // Unusual segments are not found, including ones that would have
        // altered the old query text.
        for bad in ["materials\"", "x\" } #", "a b", "_files", ".", ""] {
            assert!(resolve_team_path(&store, &seg(&[bad])).is_none(), "{bad:?}");
            assert!(
                resolve_team_path(&store, &seg(&["materials", bad])).is_none(),
                "{bad:?}"
            );
        }

        // Invalid names and duplicates are refused, each with its own error
        // kind; nothing is written.
        type Created = Result<NamedNode, CreateTeamError>;
        let invalid = |r: Created| matches!(r, Err(CreateTeamError::Invalid(_)));
        let exists = |r: Created| matches!(r, Err(CreateTeamError::Exists(_)));
        for bad in ["x\"y", "a b", "", "_x", ".x"] {
            assert!(invalid(create_team(&store, ROOT_TEAM_IRI, bad)), "{bad:?}");
        }
        assert!(exists(create_team(&store, ROOT_TEAM_IRI, "materials")));
        assert!(exists(create_team(&store, t.as_str(), "atomistic")));
        assert!(exists(create_team(&store, ROOT_TEAM_IRI, "root")));
        assert!(invalid(create_team(&store, "https://example.org/not-a-team", "x")));
        // `static` is served by the router at the top level, so it is reserved
        // directly under root only.
        assert!(invalid(create_team(&store, ROOT_TEAM_IRI, "static")));
        assert!(create_team(&store, t.as_str(), "static").is_ok());
        assert!(invalid_team_names(&store).is_empty());
        assert_eq!(get_sub_teams(&store, &[]).len(), 1);
    }
}
