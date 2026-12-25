//! Issue #17: every read route, for every case of `docs/access.org`.
//!
//! The cases (who, action, object, allowed) are parsed from the `read-cases`
//! table of the document, so the documentation and these tests are one. Each
//! case is checked against `access::allows` and over HTTP against every read
//! route of its kind of object: an allowed read answers as the route does, a
//! refused one answers exactly as a missing object does. A final inventory
//! test scans the dispatcher for views and the routers for paths and fails
//! when a read route exists that the matrix does not cover.

use std::collections::{BTreeSet, HashMap};
use std::path::PathBuf;

use axum::http::StatusCode;
use axum_test::{TestRequest, TestServer};
use base64::Engine;
use oxigraph::store::Store;
use tower_cookies::Cookie;

use crate::access::{self, Action, Object, Principal};
use crate::routes::create_router;
use crate::state::AppState;
use crate::store::{DOC_INDEX_FILE, sparql_query, sparql_update};

const DOC: &str = include_str!("../../docs/access.org");
/// Placeholder prefix in the fixture text; every `<{USERS}{who}>` is replaced
/// by [`user_iri`] once the text is built, so the fixture's users look like
/// v3 accounts (`<base_url>/_users/<uuid>`, issue #18).
const USERS: &str = "urn:fixture-user:";
const TEAMS: &str = "https://mlipe.2mia.org/teams/";
const ATOMISTIC_FILE: &str = "11111111-1111-4111-8111-111111111111";
const ROOT_FILE: &str = "22222222-2222-4222-8222-222222222222";
const ENTITY_IRI: &str = "https://w3id.org/mlips/entity/e1";
const CLASS_IRI: &str = "https://example.org/onto#C";

/// The dataset views the matrix exercises (by their `Some("…")` literal in
/// the dispatcher; `""` is the base view). The inventory test checks that no
/// other read view exists.
const COVERED_DATASET_VIEWS: &[&str] = &[
    "_sparql",
    "_mcp",
    "_query",
    "",
    "_entity",
    "_view",
    "_shacl/_query",
    "_entities",
];
/// The file views the matrix exercises (`""` is the file list and the
/// download).
const COVERED_FILE_VIEWS: &[&str] = &["", "_query", "_view", "_edit"];
/// Views that are writes (authorized by `ingest::authorize_write` or the
/// write rules, tested elsewhere) or structural segments, not reads.
const WRITE_OR_STRUCTURAL_VIEWS: &[&str] = &[
    "_update",
    "_graph",
    "_recompute",
    "_shacl/_update",
    "_doc",
    "_upload",
    "_delete",
    "_ds",
    "_files",
    "_new_team",
];
/// Router paths that read datasets, covered by the matrix.
const COVERED_READ_ROUTES: &[&str] = &["/_api/datasets", "/_api/search", "/", "/{*path}"];
/// Router paths that are not dataset/file reads: authentication, account and
/// team administration, writes, health, static assets, user pages.
const OTHER_ROUTES: &[&str] = &[
    "/_login",
    "/_logout",
    "/_change-password",
    "/_datasets/new",
    "/_datasets/delete",
    "/_teams",
    "/_api/files/upload",
    "/_admin",
    "/_admin/users",
    "/_admin/users/new",
    "/_admin/users/delete",
    "/_admin/users/export",
    "/_admin/users/import",
    "/_admin/teams",
    "/_admin/teams/export",
    "/_admin/teams/import",
    "/_users",
    "/_users/{id}",
    "/_users/{id}/_display-name",
    "/_api/datasets/{*name}",
    "/_health",
    "/static",
];

// ───────────────────────── the table of cases ─────────────────────────

#[derive(Debug, Clone)]
struct Case {
    who: String,
    object: Target,
    allowed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Target {
    Dataset(String),
    Files(String),
}

/// The rows of the `read-cases` table of `docs/access.org`.
fn cases() -> Vec<Case> {
    let mut lines = DOC.lines().skip_while(|l| l.trim() != "#+NAME: read-cases");
    assert!(
        lines.next().is_some(),
        "docs/access.org has a read-cases table"
    );
    let mut rows = Vec::new();
    for line in lines {
        let line = line.trim();
        if !line.starts_with('|') {
            break;
        }
        if line.starts_with("|-") {
            continue;
        }
        let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
        assert_eq!(cells.len(), 4, "{line}");
        if cells[0] == "who" {
            continue;
        }
        assert_eq!(cells[1], "read", "only reads are tabled: {line}");
        let object = match cells[2].split_once(' ') {
            Some(("files", path)) => Target::Files(path.trim().to_string()),
            Some(("dataset", name)) => Target::Dataset(name.trim().to_string()),
            _ => panic!("unknown object in {line}"),
        };
        let allowed = match cells[3] {
            "yes" => true,
            "no" => false,
            other => panic!("allowed must be yes/no, got {other}"),
        };
        rows.push(Case {
            who: cells[0].to_string(),
            object,
            allowed,
        });
    }
    assert!(rows.len() >= 50, "the table has every principal × object");
    rows
}

// ───────────────────────────── the fixture ─────────────────────────────

struct World {
    state: AppState,
    server: TestServer,
    files_dir: PathBuf,
}

impl Drop for World {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.files_dir);
    }
}

/// The IRI of fixture user `who`: a UUID under the test base URL, derived
/// from the name (two FNV-1a hashes fill the 16 bytes) so it is stable
/// across calls and the tests can address a page.
fn user_iri(who: &str) -> String {
    let fnv = |seed: u64| {
        who.bytes().fold(seed, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3)
        })
    };
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&fnv(0xcbf2_9ce4_8422_2325).to_be_bytes());
    bytes[8..].copy_from_slice(&fnv(0x8422_2325_cbf2_9ce4).to_be_bytes());
    let id = uuid::Builder::from_random_bytes(bytes).into_uuid();
    format!("{}/_users/{id}", crate::state::TEST_BASE_URL)
}

fn world() -> World {
    let mut state = AppState::new().unwrap();
    let files_dir = std::env::temp_dir().join(format!("concon-access-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&files_dir).unwrap();
    state.files_dir = files_dir.clone();

    let hash = crate::auth::hash_password("secret");
    let users = [
        "root-member",
        "team-member",
        "parent-member",
        "team-admin",
        "parent-admin",
        "team-reader",
        "parent-reader",
        "team-querier",
        "team-file-reader",
        "root-admin",
    ];
    let mut ttl = format!(
        r#"PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
        INSERT DATA {{
          <{TEAMS}root> a mlipe:Team ; mlipe:teamName "root" ;
              mlipe:hasAdmin <{USERS}root-admin> .
          <{TEAMS}materials> a mlipe:Team ; mlipe:teamName "materials" ;
              mlipe:hasParentTeam <{TEAMS}root> ;
              mlipe:hasMember <{USERS}parent-member> ;
              mlipe:hasAdmin <{USERS}parent-admin> .
          <{TEAMS}materials/atomistic> a mlipe:Team ; mlipe:teamName "atomistic" ;
              mlipe:hasParentTeam <{TEAMS}materials> ;
              mlipe:hasMember <{USERS}team-member> ;
              mlipe:hasAdmin <{USERS}team-admin> .
          <{USERS}team-reader> mlipe:hasRole <https://mlipe.2mia.org/roles/team-reader> .
          <https://mlipe.2mia.org/roles/team-reader> mlipe:roleInTeam <{TEAMS}materials/atomistic> ;
              mlipe:permitsAction mlipe:QueryAction, mlipe:FileReadAction .
          <{USERS}parent-reader> mlipe:hasRole <https://mlipe.2mia.org/roles/parent-reader> .
          <https://mlipe.2mia.org/roles/parent-reader> mlipe:roleInTeam <{TEAMS}materials> ;
              mlipe:permitsAction mlipe:QueryAction, mlipe:FileReadAction .
          <{USERS}team-querier> mlipe:hasRole <https://mlipe.2mia.org/roles/team-querier> .
          <https://mlipe.2mia.org/roles/team-querier> mlipe:roleInTeam <{TEAMS}materials/atomistic> ;
              mlipe:permitsAction mlipe:QueryAction .
          <{USERS}team-file-reader> mlipe:hasRole <https://mlipe.2mia.org/roles/team-file-reader> .
          <https://mlipe.2mia.org/roles/team-file-reader> mlipe:roleInTeam <{TEAMS}materials/atomistic> ;
              mlipe:permitsAction mlipe:FileReadAction .
        "#
    );
    for u in users {
        ttl.push_str(&format!(
            r#"<{USERS}{u}> a mlipe:User ; mlipe:username "{u}" ; mlipe:passwordHash "{hash}" .
               <{TEAMS}root> mlipe:hasMember <{USERS}{u}> .
            "#
        ));
    }
    for u in users {
        ttl = ttl.replace(&format!("<{USERS}{u}>"), &format!("<{}>", user_iri(u)));
    }
    assert!(!ttl.contains(USERS), "every fixture user has an IRI");
    ttl.push('}');
    sparql_update(&state.store_manager.system, &ttl).unwrap();

    for (short, visibility) in [
        ("team-only", "TeamOnlyVisibility"),
        ("logged-in", "LoggedUsersVisibility"),
        ("public", "PublicVisibility"),
    ] {
        let name = format!("materials/atomistic/{short}");
        state.store_manager.create_dataset(&name).unwrap();
        state
            .store_manager
            .insert_dataset_metadata_full(&name, visibility, &format!("{TEAMS}materials/atomistic"))
            .unwrap();
        let store = state.store_manager.get_dataset(&name).unwrap();
        sparql_update(
            &store,
            &format!(
                r#"INSERT DATA {{ GRAPH <https://w3id.org/mlips/graph/schema> {{
                    <{CLASS_IRI}> a <http://www.w3.org/2002/07/owl#Class> .
                    <{ENTITY_IRI}> a <{CLASS_IRI}> ;
                        <http://www.w3.org/2000/01/rdf-schema#label> "E one" .
                }} }}"#
            ),
        )
        .unwrap();
        state
            .store_manager
            .write_doc_file(&name, DOC_INDEX_FILE, b"<html>THE DOC</html>".to_vec())
            .unwrap();
        state
            .store_manager
            .write_doc_file(&name, "style.css", b"body {}".to_vec())
            .unwrap();
        let shacl = state
            .store_manager
            .get_or_create_shacl_store(&name)
            .unwrap();
        sparql_update(&shacl, "INSERT DATA { <urn:shape> <urn:p> <urn:o> }").unwrap();
    }

    for (team_path, id, title) in [
        ("materials/atomistic", ATOMISTIC_FILE, "Atomistic Paper"),
        ("root", ROOT_FILE, "Root Paper"),
    ] {
        let catalog = state
            .store_manager
            .get_or_create_file_catalog(team_path)
            .unwrap();
        sparql_update(
            &catalog,
            &format!(
                r#"PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
                   PREFIX dcterms: <http://purl.org/dc/terms/>
                   INSERT DATA {{
                     <https://mlipe.2mia.org/files/{id}> a mlipe:File ;
                         mlipe:fileName "{id}.pdf" ; dcterms:title "{title}" .
                   }}"#
            ),
        )
        .unwrap();
        let dir = files_dir.join(team_path);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("{id}.pdf")), b"%PDF-1.4 test").unwrap();
    }

    let server = TestServer::new(create_router(state.clone()));
    World {
        state,
        server,
        files_dir,
    }
}

/// The principal of a table row.
fn principal(who: &str) -> Principal {
    if who == "anonymous" {
        Principal::Anonymous
    } else {
        Principal::user(&user_iri(who), who)
    }
}

/// A session cookie for `who` (none for anonymous).
fn cookie(state: &AppState, who: &str) -> Option<Cookie<'static>> {
    if who == "anonymous" {
        return None;
    }
    let id = state
        .session_store
        .create_session(who.to_string(), format!("<{}>", user_iri(who)));
    Some(Cookie::new("mlipe_session", id))
}

fn basic(user: &str, password: &str) -> String {
    let creds = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
    format!("Basic {creds}")
}

fn with_cookie(req: TestRequest, cookie: &Option<Cookie<'static>>) -> TestRequest {
    match cookie {
        Some(c) => req.add_cookie(c.clone()),
        None => req,
    }
}

// ───────────────────────────── the routes ─────────────────────────────

/// A request builder for one endpoint.
type Build = fn(&TestServer) -> TestRequest;

/// How a route answers: the status when the read is allowed, and when it is
/// refused (which must equal the status for a missing object).
#[derive(Clone, Copy)]
struct Answer {
    ok: fn(logged_in: bool) -> u16,
    refused: fn(logged_in: bool) -> u16,
}

/// A programmatic endpoint: 200 when allowed, 404 otherwise.
const API: Answer = Answer {
    ok: |_| 200,
    refused: |_| 404,
};
/// A browser page: anonymous visitors go to the login page in every case;
/// logged-in users get the page or a 404.
const PAGE: Answer = Answer {
    ok: |logged_in| if logged_in { 200 } else { 303 },
    refused: |logged_in| if logged_in { 404 } else { 303 },
};
/// A dataset page that anonymous visitors may read on a public dataset
/// (`_query`), answered 404 when refused.
const OPEN_PAGE: Answer = Answer {
    ok: |_| 200,
    refused: |_| 404,
};

struct Route {
    /// The dispatcher view this exercises (coverage).
    view: &'static str,
    label: &'static str,
    build: fn(&TestServer, &Names) -> TestRequest,
    answer: Answer,
}

/// The URL names of a target: a real one or a missing one of the same kind.
struct Names {
    /// Dataset URL prefix (`/materials/atomistic/_ds/team-only`).
    ds: String,
    /// Qualified dataset name.
    qualified: String,
    /// Team URL prefix for files (`/materials/atomistic`, `""` for root).
    team: String,
    file_id: &'static str,
}

fn dataset_routes() -> Vec<Route> {
    vec![
        Route {
            view: "_sparql",
            label: "GET _sparql",
            build: |s, n| {
                s.get(&format!("{}/_sparql", n.ds))
                    .add_query_param("query", "ASK {}")
            },
            answer: API,
        },
        Route {
            view: "_sparql",
            label: "POST _sparql",
            build: |s, n| s.post(&format!("{}/_sparql", n.ds)).text("ASK {}"),
            answer: API,
        },
        Route {
            view: "_mcp",
            label: "POST _mcp",
            build: |s, n| {
                s.post(&format!("{}/_mcp", n.ds)).json(&serde_json::json!(
                    {"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
                ))
            },
            answer: API,
        },
        Route {
            view: "_mcp",
            label: "GET _mcp",
            build: |s, n| s.get(&format!("{}/_mcp", n.ds)),
            answer: Answer {
                ok: |_| 405,
                refused: |_| 404,
            },
        },
        Route {
            view: "_query",
            label: "GET _query",
            build: |s, n| s.get(&format!("{}/_query", n.ds)),
            answer: OPEN_PAGE,
        },
        Route {
            view: "",
            label: "GET base (turtle)",
            build: |s, n| {
                s.get(&format!("{}/", n.ds))
                    .add_header("accept", "text/turtle")
            },
            answer: API,
        },
        Route {
            view: "",
            label: "GET base (document)",
            build: |s, n| {
                s.get(&format!("{}/", n.ds))
                    .add_header("accept", "text/html")
            },
            answer: API,
        },
        Route {
            view: "",
            label: "GET base asset",
            build: |s, n| s.get(&format!("{}/style.css", n.ds)),
            answer: API,
        },
        Route {
            view: "_entity",
            label: "GET _entity",
            build: |s, n| s.get(&format!("{}/_entity/e1", n.ds)),
            answer: API,
        },
        Route {
            view: "_view",
            label: "GET _view",
            build: |s, n| {
                s.get(&format!("{}/_view", n.ds))
                    .add_query_param("iri", CLASS_IRI)
            },
            answer: API,
        },
        Route {
            view: "_shacl/_query",
            label: "GET _shacl/_query",
            build: |s, n| {
                s.get(&format!("{}/_shacl/_query", n.ds))
                    .add_query_param("query", "ASK {}")
            },
            answer: API,
        },
        Route {
            view: "_shacl/_query",
            label: "POST _shacl/_query",
            build: |s, n| s.post(&format!("{}/_shacl/_query", n.ds)).text("ASK {}"),
            answer: API,
        },
        Route {
            view: "_entities",
            label: "GET _entities",
            build: |s, n| s.get(&format!("{}/_entities", n.ds)),
            answer: Answer {
                ok: |logged_in| if logged_in { 200 } else { 303 },
                refused: |_| 404,
            },
        },
        Route {
            view: "_entity",
            label: "POST _entity note",
            build: |s, n| {
                s.post(&format!("{}/_entity/e1", n.ds))
                    .form(&[("note", "a note")])
            },
            answer: Answer {
                ok: |_| 303,
                refused: |_| 404,
            },
        },
        Route {
            view: "_view",
            label: "POST _view note",
            build: |s, n| {
                s.post(&format!("{}/_view", n.ds))
                    .add_query_param("iri", CLASS_IRI)
                    .form(&[("note", "a note")])
            },
            answer: Answer {
                ok: |_| 303,
                refused: |_| 404,
            },
        },
        Route {
            view: "_api/search",
            label: "GET /_api/search",
            build: |s, n| {
                s.get("/_api/search")
                    .add_query_param("q", "E one")
                    .add_query_param("dataset", &n.qualified)
            },
            answer: API,
        },
    ]
}

fn file_routes() -> Vec<Route> {
    vec![
        Route {
            view: "",
            label: "GET _files",
            build: |s, n| s.get(&format!("{}/_files", n.team)),
            answer: PAGE,
        },
        Route {
            view: "_query",
            label: "GET _files/_query",
            build: |s, n| {
                s.get(&format!("{}/_files/_query", n.team))
                    .add_query_param("query", "ASK {}")
            },
            answer: API,
        },
        Route {
            view: "_query",
            label: "POST _files/_query",
            build: |s, n| s.post(&format!("{}/_files/_query", n.team)).text("ASK {}"),
            answer: API,
        },
        Route {
            view: "",
            label: "GET _files/{uuid}",
            build: |s, n| s.get(&format!("{}/_files/{}", n.team, n.file_id)),
            answer: API,
        },
        Route {
            view: "_view",
            label: "GET _files/{uuid}/_view",
            build: |s, n| s.get(&format!("{}/_files/{}/_view", n.team, n.file_id)),
            answer: PAGE,
        },
    ]
}

fn team_prefix(team_path: &str) -> String {
    if team_path == "root" {
        String::new()
    } else {
        format!("/{team_path}")
    }
}

fn names(target: &Target, missing: bool) -> Names {
    match target {
        Target::Dataset(qualified) => {
            let (team, short) = qualified.rsplit_once('/').unwrap();
            let short = if missing { "missing" } else { short };
            Names {
                ds: format!("/{team}/_ds/{short}"),
                qualified: format!("{team}/{short}"),
                team: format!("/{team}"),
                file_id: ATOMISTIC_FILE,
            }
        }
        Target::Files(team_path) => {
            let team = if missing {
                "/materials/missing".to_string()
            } else {
                team_prefix(team_path)
            };
            Names {
                ds: String::new(),
                qualified: String::new(),
                team,
                file_id: if team_path == "root" {
                    ROOT_FILE
                } else {
                    ATOMISTIC_FILE
                },
            }
        }
    }
}

/// Number of discussion notes on `ENTITY_IRI` and on `CLASS_IRI` together.
fn note_count(store: &Store) -> usize {
    let q = "SELECT (COUNT(?a) AS ?n) WHERE { GRAPH <https://w3id.org/mlips/graph/annotations> \
             { ?a <http://www.w3.org/ns/oa#hasTarget> ?t } }";
    match sparql_query(store, q) {
        Ok(oxigraph::sparql::QueryResults::Solutions(mut s)) => s
            .next()
            .and_then(|r| r.ok())
            .and_then(|r| r.get("n").map(|v| v.to_string()))
            .and_then(|v| {
                v.trim_matches('"')
                    .split('"')
                    .next()
                    .and_then(|n| n.parse().ok())
            })
            .unwrap_or(0),
        _ => 0,
    }
}

// ───────────────────────────── the tests ─────────────────────────────

/// Every row of the table against `access::allows` itself.
#[test]
fn table_matches_the_decision_function() {
    let w = world();
    let system = &w.state.store_manager.system;
    for case in cases() {
        let p = principal(&case.who);
        let object = match &case.object {
            Target::Dataset(name) => Object::Dataset(name),
            Target::Files(path) => Object::TeamFiles(path),
        };
        assert_eq!(
            access::allows(system, &p, Action::Read, object),
            case.allowed,
            "{} reads {:?}",
            case.who,
            case.object
        );
    }
}

/// Every row of the table against every read route of its object, GET and
/// POST: allowed reads answer as the route does; refused reads answer exactly
/// like a missing object. Also: a note is added only on an allowed read, and
/// the listings (dataset API, team pages, file lists) show only what the
/// principal may read.
#[tokio::test]
async fn every_read_route_for_every_case() {
    let w = world();
    let (state, server) = (&w.state, &w.server);
    let mut covered_dataset_views = BTreeSet::new();
    let mut covered_file_views = BTreeSet::new();
    let mut notes_expected: HashMap<String, usize> = HashMap::new();

    for case in cases() {
        let who = case.who.as_str();
        let logged_in = who != "anonymous";
        let cookie = cookie(state, who);
        let real = names(&case.object, false);
        let missing = names(&case.object, true);
        let routes = match &case.object {
            Target::Dataset(_) => dataset_routes(),
            Target::Files(_) => file_routes(),
        };
        for route in &routes {
            match &case.object {
                Target::Dataset(_) => covered_dataset_views.insert(route.view),
                Target::Files(_) => covered_file_views.insert(route.view),
            };
            let got = with_cookie((route.build)(server, &real), &cookie)
                .await
                .status_code()
                .as_u16();
            let expected = if case.allowed {
                (route.answer.ok)(logged_in)
            } else {
                (route.answer.refused)(logged_in)
            };
            assert_eq!(
                got, expected,
                "{who} {} {:?} (allowed: {})",
                route.label, case.object, case.allowed
            );
            if !case.allowed {
                let on_missing = with_cookie((route.build)(server, &missing), &cookie)
                    .await
                    .status_code()
                    .as_u16();
                assert_eq!(
                    got, on_missing,
                    "{who} {} refused ≠ missing ({:?})",
                    route.label, case.object
                );
            }
        }

        match &case.object {
            Target::Dataset(qualified) => {
                // A note is stored only when the read was allowed and the
                // caller logged in (two note POSTs above).
                if case.allowed && logged_in {
                    *notes_expected.entry(qualified.clone()).or_default() += 2;
                }
                // The dataset list shows the dataset iff readable.
                let list: serde_json::Value = with_cookie(server.get("/_api/datasets"), &cookie)
                    .await
                    .json();
                let listed = list["datasets"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|v| v == qualified);
                assert_eq!(listed, case.allowed, "{who} lists {qualified}");
                // The team page lists the dataset iff readable (anonymous
                // visitors see the public landing of the team).
                let page = with_cookie(server.get("/materials/atomistic"), &cookie).await;
                page.assert_status_ok();
                let short = qualified.rsplit('/').next().unwrap();
                assert_eq!(
                    page.text().contains(&format!(">{short}</a>")),
                    case.allowed,
                    "{who} team page lists {short}"
                );
            }
            Target::Files(team_path) => {
                // The edit form: a read refusal is a 404 like a missing team;
                // an allowed read is then the write rule (200 or 403).
                let can_write = access::allows(
                    &state.store_manager.system,
                    &principal(who),
                    Action::Write,
                    Object::TeamFiles(team_path),
                );
                let edit = with_cookie(
                    server.get(&format!("{}/_files/{}/_edit", real.team, real.file_id)),
                    &cookie,
                )
                .await
                .status_code()
                .as_u16();
                let expected = match (logged_in, case.allowed, can_write) {
                    (false, _, _) => 303,
                    (true, false, _) => 404,
                    (true, true, true) => 200,
                    (true, true, false) => 403,
                };
                assert_eq!(edit, expected, "{who} GET _edit on {team_path}");
                covered_file_views.insert("_edit");
                // Team pages list the file iff readable, including the pages
                // of the teams above (recursive file list); anonymous
                // visitors see no files.
                let title = if team_path == "root" {
                    "Root Paper"
                } else {
                    "Atomistic Paper"
                };
                let pages: &[&str] = if team_path == "root" {
                    &["/"]
                } else {
                    &["/materials/atomistic", "/materials", "/"]
                };
                for path in pages {
                    let page = with_cookie(server.get(path), &cookie).await;
                    if !logged_in {
                        // "/" is the public landing (no files); a team page
                        // without a public dataset redirects.
                        assert!(
                            !page.text().contains(title),
                            "anonymous sees no file on {path}"
                        );
                        continue;
                    }
                    page.assert_status_ok();
                    assert_eq!(
                        page.text().contains(title),
                        case.allowed,
                        "{who} sees {title} on {path}"
                    );
                }
            }
        }
    }

    for (qualified, expected) in notes_expected {
        let store = state.store_manager.get_dataset(&qualified).unwrap();
        assert_eq!(note_count(&store), expected, "notes on {qualified}");
    }
    // Refused reads never stored a note on a dataset nobody could post to.
    for short in ["team-only", "logged-in", "public"] {
        let qualified = format!("materials/atomistic/{short}");
        let store = state.store_manager.get_dataset(&qualified).unwrap();
        assert!(
            note_count(&store) > 0,
            "{qualified} got notes from allowed users"
        );
    }

    let expected_ds: BTreeSet<&str> = COVERED_DATASET_VIEWS.iter().copied().collect();
    let expected_files: BTreeSet<&str> = COVERED_FILE_VIEWS.iter().copied().collect();
    covered_dataset_views.remove("_api/search");
    assert_eq!(
        covered_dataset_views, expected_ds,
        "dataset views exercised"
    );
    assert_eq!(covered_file_views, expected_files, "file views exercised");
}

/// HTTP Basic works on every programmatic read endpoint, with the identity's
/// own permissions; wrong credentials are 401; the write-only ingest token
/// reads as anonymous.
#[tokio::test]
async fn http_basic_on_read_endpoints() {
    let w = world();
    let server = &w.server;
    let ds = "/materials/atomistic/_ds/team-only";
    let good = basic("team-admin", "secret");
    let bad = basic("team-admin", "wrong");
    let outsider = basic("root-member", "secret");

    let reads: Vec<(&str, Build)> = vec![
        ("GET _sparql", |s| {
            s.get("/materials/atomistic/_ds/team-only/_sparql")
                .add_query_param("query", "ASK {}")
        }),
        ("POST _sparql", |s| {
            s.post("/materials/atomistic/_ds/team-only/_sparql")
                .text("ASK {}")
        }),
        ("POST _mcp", |s| {
            s.post("/materials/atomistic/_ds/team-only/_mcp")
                .json(&serde_json::json!({"jsonrpc":"2.0","id":1,"method":"ping"}))
        }),
        ("GET _shacl/_query", |s| {
            s.get("/materials/atomistic/_ds/team-only/_shacl/_query")
                .add_query_param("query", "ASK {}")
        }),
        ("GET base turtle", |s| {
            s.get("/materials/atomistic/_ds/team-only/")
                .add_header("accept", "text/turtle")
        }),
        ("GET _entity", |s| {
            s.get("/materials/atomistic/_ds/team-only/_entity/e1")
        }),
        ("GET /_api/search", |s| {
            s.get("/_api/search")
                .add_query_param("q", "E one")
                .add_query_param("dataset", "materials/atomistic/team-only")
        }),
        ("GET _files/_query", |s| {
            s.get("/materials/atomistic/_files/_query")
                .add_query_param("query", "ASK {}")
        }),
        ("GET download", |s| {
            s.get(&format!("/materials/atomistic/_files/{ATOMISTIC_FILE}"))
        }),
    ];
    for (label, build) in &reads {
        let r = build(server)
            .add_header("authorization", good.clone())
            .await;
        assert_eq!(r.status_code(), StatusCode::OK, "{label} with Basic");
        let r = build(server).add_header("authorization", bad.clone()).await;
        assert_eq!(
            r.status_code(),
            StatusCode::UNAUTHORIZED,
            "{label} wrong password"
        );
        let r = build(server)
            .add_header("authorization", outsider.clone())
            .await;
        assert_eq!(
            r.status_code(),
            StatusCode::NOT_FOUND,
            "{label} as root-member"
        );
        let r = build(server).await;
        assert_eq!(r.status_code(), StatusCode::NOT_FOUND, "{label} anonymous");
    }

    // The listing honours the Basic identity.
    let list: serde_json::Value = server
        .get("/_api/datasets")
        .add_header("authorization", good.clone())
        .await
        .json();
    assert!(
        list["datasets"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "materials/atomistic/team-only")
    );
    let list: serde_json::Value = server.get("/_api/datasets").await.json();
    assert!(
        !list["datasets"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "materials/atomistic/team-only")
    );

    // The ingest token is not a reader.
    let mut state = w.state.clone();
    state.ingest_token = Some("tok".into());
    let server = TestServer::new(create_router(state));
    let r = server
        .get(&format!("{ds}/_sparql"))
        .add_query_param("query", "ASK {}")
        .add_header("authorization", "Bearer tok")
        .await;
    r.assert_status(StatusCode::NOT_FOUND);
    let r = server
        .get("/materials/atomistic/_ds/public/_sparql")
        .add_query_param("query", "ASK {}")
        .add_header("authorization", "Bearer tok")
        .await;
    r.assert_status_ok();
    let r = server
        .get("/materials/atomistic/_ds/public/_sparql")
        .add_query_param("query", "ASK {}")
        .add_header("authorization", "Bearer nope")
        .await;
    r.assert_status(StatusCode::UNAUTHORIZED);
}

/// A dataset without metadata (no visibility) is readable by nobody, and the
/// public landing page of the home page lists only what anyone may read.
#[tokio::test]
async fn unregistered_dataset_and_home_listing() {
    let w = world();
    let (state, server) = (&w.state, &w.server);
    state.store_manager.create_dataset("root/orphan").unwrap();
    for who in ["anonymous", "root-member", "root-admin"] {
        let r = with_cookie(
            server
                .get("/_ds/orphan/_sparql")
                .add_query_param("query", "ASK {}"),
            &cookie(state, who),
        )
        .await;
        r.assert_status(StatusCode::NOT_FOUND);
    }
    let home = server.get("/").await;
    home.assert_status_ok();
    let home = home.text();
    assert!(home.contains(">public</a>"), "{home}");
    assert!(!home.contains(">team-only</a>") && !home.contains(">logged-in</a>"));
    // A user's profile names only datasets both the profile's user and the
    // viewer may read.
    let team_admin_page = crate::auth::user_page_path(&user_iri("team-admin")).unwrap();
    let r = with_cookie(server.get(&team_admin_page), &cookie(state, "root-member")).await;
    r.assert_status_ok();
    let body = r.text();
    assert!(
        body.contains("logged-in") && !body.contains("team-only"),
        "{body}"
    );
}

/// The dispatcher's views and the routers' paths are all classified: a read
/// route the matrix does not cover fails here. The scan is textual: it sees a
/// view only as a `Some("_…")` string literal in `content.rs`, and a route
/// only as a literal `.route("…")` / `.nest_service("…")` call in
/// `src/routes/`. Keep view names and paths as literals there (not behind a
/// `const` or a `view_arg` match), or this test cannot see them.
#[test]
fn every_read_route_is_covered() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/src/routes");
    let content = std::fs::read_to_string(format!("{dir}/content.rs")).unwrap();
    let code = content.split("#[cfg(test)]").next().unwrap();
    let mut views = BTreeSet::new();
    for (i, _) in code.match_indices("Some(\"_") {
        let rest = &code[i + 6..];
        let end = rest.find('"').unwrap();
        views.insert(rest[..end].to_string());
    }
    assert!(
        views.contains("_sparql") && views.contains("_query"),
        "{views:?}"
    );
    let known: BTreeSet<&str> = COVERED_DATASET_VIEWS
        .iter()
        .chain(COVERED_FILE_VIEWS)
        .chain(WRITE_OR_STRUCTURAL_VIEWS)
        .copied()
        .collect();
    let unknown: Vec<&String> = views
        .iter()
        .filter(|v| !known.contains(v.as_str()))
        .collect();
    assert!(
        unknown.is_empty(),
        "views in content.rs not classified by the access tests: {unknown:?}"
    );

    let mut paths = BTreeSet::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        if !name.ends_with(".rs") || name.ends_with("_tests.rs") {
            continue;
        }
        let src = std::fs::read_to_string(&path).unwrap();
        let code = src.split("#[cfg(test)]").next().unwrap();
        let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        for needle in [".route(\"", ".nest_service(\""] {
            for (i, _) in compact.match_indices(needle) {
                let rest = &compact[i + needle.len()..];
                let end = rest.find('"').unwrap();
                paths.insert(rest[..end].to_string());
            }
        }
    }
    assert!(paths.contains("/{*path}") && paths.contains("/_api/datasets"));
    let known: BTreeSet<&str> = COVERED_READ_ROUTES
        .iter()
        .chain(OTHER_ROUTES)
        .copied()
        .collect();
    let unknown: Vec<&String> = paths
        .iter()
        .filter(|p| !known.contains(p.as_str()))
        .collect();
    assert!(
        unknown.is_empty(),
        "router paths not classified by the access tests: {unknown:?}"
    );
}
