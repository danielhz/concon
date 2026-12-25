//! Team file handlers. Every handler works on a grant from `access` (issue
//! #17): a [`TeamFiles`] for reads (`access::read_team_files`) or a
//! [`TeamFilesWrite`] for edits and deletes (`access::write_team_files`). No
//! handler looks a catalog up by team path, so none can skip the check; the
//! dispatcher in `content.rs` obtains the grant and answers a refused read
//! exactly like a missing team (404, or the login page for an anonymous
//! visitor of a browser page).
//!
//! A file's record is read and written through `catalog` (issue #21): a
//! file id from the URL is a UUID or the file is not found, and no request
//! value reaches SPARQL text.

use axum::body::Body;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use oxigraph::sparql::QueryResults;
use oxigraph::store::Store;

use crate::access::{self, Action, Object, Principal, TeamFiles, TeamFilesWrite};
use crate::catalog::{self, CatalogError, FileMetadata, FileRecord};
use crate::state::AppState;
use crate::store::sparql_query;

/// Browse the files of a team (`…/_files`).
pub async fn files_browse(
    state: &AppState,
    principal: &Principal,
    files: &TeamFiles,
    team_url_prefix: &str,
) -> Result<Html<String>, (StatusCode, String)> {
    let system = &state.store_manager.system;
    let team_path = files.team_path();
    let listed = files
        .catalog()
        .map(|c| list_files_from_catalog(c, team_path))
        .unwrap_or_default();
    let can_upload = access::allows(
        system,
        principal,
        Action::Write,
        Object::TeamFiles(team_path),
    );
    let can_delete = access::allows(
        system,
        principal,
        Action::Delete,
        Object::TeamFiles(team_path),
    );

    let breadcrumbs = breadcrumbs(team_path);

    let tmpl = state
        .templates
        .get_template("files_browse.html")
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let html = tmpl
        .render(minijinja::context! {
            username => principal.username(),
            is_admin => principal.is_root_admin(system),
            team_path => team_path,
            team_url_prefix => team_url_prefix,
            breadcrumbs => breadcrumbs,
            files => listed,
            can_upload => can_upload,
            can_delete => can_delete,
        })
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Html(html))
}

/// Breadcrumb entries (name, url) for a team path (`root` → none).
fn breadcrumbs(team_path: &str) -> Vec<minijinja::Value> {
    let segments: Vec<&str> = if team_path == "root" {
        Vec::new()
    } else {
        team_path.split('/').filter(|s| !s.is_empty()).collect()
    };
    segments
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let url = format!("/{}", segments[..=i].join("/"));
            minijinja::context! { name => *name, url => url }
        })
        .collect()
}

/// Download a file by UUID (`…/_files/{uuid}`). The file must be listed in
/// the team's catalog: a file that is not (or a team without a catalog) is
/// "not found", like a team the caller may not read.
pub async fn file_download(state: &AppState, files: &TeamFiles, file_id: &str) -> Response {
    let Some(catalog) = files.catalog() else {
        return access::not_found();
    };
    let Some(record) = catalog::read_file(catalog, file_id) else {
        return access::not_found();
    };
    let Some(file_path) = files.file_path(state, file_id) else {
        return access::not_found();
    };
    let original_name = if record.file_name.is_empty() {
        format!("{file_id}.pdf")
    } else {
        record.file_name
    };

    match tokio::fs::read(&file_path).await {
        Ok(data) => {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static(catalog::PDF_MIME_TYPE),
            );
            headers.insert(
                header::CONTENT_DISPOSITION,
                content_disposition(&original_name),
            );
            (headers, Body::from(data)).into_response()
        }
        Err(_) => access::not_found(),
    }
}

/// The `Content-Disposition` of an attachment named `name`: an ASCII
/// stand-in in `filename=` and the exact name, percent-encoded, in
/// `filename*=` (RFC 6266), so any stored file name — quotes, line breaks,
/// non-ASCII — gives a valid header and a browser saves it under its name.
fn content_disposition(name: &str) -> HeaderValue {
    let fallback: String = name
        .chars()
        .map(|c| match c {
            ' ' => c,
            '"' | '\\' => '_',
            c if c.is_ascii_graphic() => c,
            _ => '_',
        })
        .collect();
    let mut encoded = String::with_capacity(name.len());
    for b in name.bytes() {
        // RFC 5987 attr-char: no percent-encoding needed.
        if b.is_ascii_alphanumeric() || b"!#$&+-.^_`|~".contains(&b) {
            encoded.push(b as char);
        } else {
            encoded.push_str(&format!("%{b:02X}"));
        }
    }
    HeaderValue::from_str(&format!(
        "attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}"
    ))
    .expect("the header is ASCII without control characters")
}

/// The template values of a file record: its id, name and metadata fields.
fn record_context(file_id: &str, record: &FileRecord) -> minijinja::Value {
    let m = &record.metadata;
    minijinja::context! {
        file_id => file_id,
        file_name => record.file_name,
        title => m.title,
        authors => m.authors,
        year => m.year,
        doi => m.doi,
        abstract_text => m.abstract_text,
        journal => m.journal,
        volume => m.volume,
        issue => m.issue,
        pages => m.pages,
        publisher => m.publisher,
        issn => m.issn,
        arxiv_id => m.arxiv_id,
        keywords => m.keywords,
        affiliations => m.affiliations,
    }
}

/// Show the metadata page of a file (`…/_files/{uuid}/_view`).
pub async fn file_view(
    state: &AppState,
    principal: &Principal,
    files: &TeamFiles,
    team_url_prefix: &str,
    file_id: &str,
) -> Result<Html<String>, (StatusCode, String)> {
    let system = &state.store_manager.system;
    let team_path = files.team_path();
    let not_found = || (StatusCode::NOT_FOUND, "Not found".to_string());
    let catalog = files.catalog().ok_or_else(not_found)?;
    let record = catalog::read_file(catalog, file_id).ok_or_else(not_found)?;
    let can_edit = access::allows(
        system,
        principal,
        Action::Write,
        Object::TeamFiles(team_path),
    );

    let tmpl = state
        .templates
        .get_template("file_view.html")
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let html = tmpl
        .render(minijinja::context! {
            username => principal.username(),
            is_admin => principal.is_root_admin(system),
            team_path => team_path,
            team_url_prefix => team_url_prefix,
            references => record.references,
            can_edit => can_edit,
            ..record_context(file_id, &record)
        })
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Html(html))
}

/// Show the metadata edit form (`…/_files/{uuid}/_edit`, GET).
pub async fn file_edit_form(
    state: &AppState,
    principal: &Principal,
    files: &TeamFilesWrite,
    team_url_prefix: &str,
    file_id: &str,
) -> Result<Html<String>, (StatusCode, String)> {
    let not_found = || (StatusCode::NOT_FOUND, "Not found".to_string());
    let catalog = files.catalog().ok_or_else(not_found)?;
    let record = catalog::read_file(catalog, file_id).ok_or_else(not_found)?;

    let tmpl = state
        .templates
        .get_template("file_edit.html")
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let html = tmpl
        .render(minijinja::context! {
            username => principal.username(),
            team_path => files.team_path(),
            team_url_prefix => team_url_prefix,
            ..record_context(file_id, &record)
        })
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Html(html))
}

/// Submit the metadata edit form (`…/_files/{uuid}/_edit`, POST): the
/// submitted fields replace the file's metadata, in one transaction. A file
/// id that is not a UUID, or not in the catalog, is not found.
pub async fn file_edit_submit(
    files: &TeamFilesWrite,
    team_url_prefix: &str,
    file_id: &str,
    form: FileMetadata,
) -> Response {
    let Some(catalog) = files.catalog() else {
        return access::not_found();
    };
    match catalog::replace_metadata(catalog, file_id, &form, &[]) {
        Ok(()) => Redirect::to(&format!("{}/_files", team_url_prefix)).into_response(),
        Err(CatalogError::NotFound) => access::not_found(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to update: {e}"),
        )
            .into_response(),
    }
}

/// Delete a file (`…/_files/{uuid}/_delete`, POST): its catalog entry (one
/// transaction) and then the file on disk. A file the catalog does not list
/// is not found.
pub async fn file_delete(
    state: &AppState,
    files: &TeamFilesWrite,
    team_url_prefix: &str,
    file_id: &str,
) -> Response {
    let (Some(catalog), Some(file_path)) = (files.catalog(), files.file_path(state, file_id))
    else {
        return access::not_found();
    };
    match catalog::delete_file(catalog, file_id) {
        Ok(()) => {}
        Err(CatalogError::NotFound) => return access::not_found(),
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to delete: {e}"),
            )
                .into_response();
        }
    }
    if let Err(e) = std::fs::remove_file(&file_path) {
        tracing::warn!("Deleted the record of {file_id} but not its file: {e}");
    }

    Redirect::to(&format!("{}/_files", team_url_prefix)).into_response()
}

// ─── Helpers ────────────────────────────────────────────────────────

/// The files `principal` may read in the team at `team_path` and in the
/// teams below it — the team page's file list. Catalogs the principal may
/// not read are left out entirely.
pub fn list_readable_files(
    state: &AppState,
    principal: &Principal,
    team_path: &str,
) -> Vec<minijinja::Value> {
    access::readable_team_files_recursive(state, principal, team_path)
        .iter()
        .flat_map(|files| {
            files
                .catalog()
                .map(|c| list_files_from_catalog(c, files.team_path()))
                .unwrap_or_default()
        })
        .collect()
}

/// The entries of one catalog, newest upload first, as template rows. The
/// query is a constant (no value of any kind is interpolated); the values
/// are read as stored.
pub fn list_files_from_catalog(catalog: &Store, team_path: &str) -> Vec<minijinja::Value> {
    let query = r#"
        PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
        PREFIX dcterms: <http://purl.org/dc/terms/>
        PREFIX bibo: <http://purl.org/ontology/bibo/>
        SELECT ?file ?fileName ?title ?authors ?year ?doi ?abstract ?journal ?size ?uploadedAt WHERE {
            ?file a mlipe:File .
            OPTIONAL { ?file mlipe:fileName ?fileName }
            OPTIONAL { ?file dcterms:title ?title }
            OPTIONAL { ?file dcterms:creator ?authors }
            OPTIONAL { ?file dcterms:date ?year }
            OPTIONAL { ?file bibo:doi ?doi }
            OPTIONAL { ?file dcterms:abstract ?abstract }
            OPTIONAL { ?file dcterms:isPartOf ?journal }
            OPTIONAL { ?file mlipe:fileSize ?size }
            OPTIONAL { ?file mlipe:uploadedAt ?uploadedAt }
        }
        ORDER BY DESC(?uploadedAt)
    "#;

    let mut files = Vec::new();
    if let Ok(QueryResults::Solutions(solutions)) = sparql_query(catalog, query) {
        for solution in solutions.flatten() {
            let uuid = solution
                .get("file")
                .and_then(|v| match v {
                    oxigraph::model::Term::NamedNode(n) => {
                        n.as_str().strip_prefix(catalog::FILE_IRI_PREFIX)
                    }
                    _ => None,
                })
                .unwrap_or_default()
                .to_string();

            let g = |name: &str| -> String {
                solution
                    .get(name)
                    .map(catalog::term_value)
                    .unwrap_or_default()
            };

            // Truncate abstract for listing
            let abstract_full = g("abstract");
            let abstract_snippet = if abstract_full.len() > 300 {
                format!(
                    "{}...",
                    &abstract_full[..abstract_full
                        .char_indices()
                        .take_while(|(i, _)| *i < 300)
                        .last()
                        .map(|(i, c)| i + c.len_utf8())
                        .unwrap_or(300)]
                )
            } else {
                abstract_full
            };

            files.push(minijinja::context! {
                uuid => uuid,
                file_name => g("fileName"),
                title => g("title"),
                authors => g("authors"),
                year => g("year"),
                doi => g("doi"),
                abstract_snippet => abstract_snippet,
                journal => g("journal"),
                catalog_team => team_path,
                size => g("size"),
                uploaded_at => g("uploadedAt"),
            });
        }
    }

    files
}

#[cfg(test)]
mod tests {
    //! Issue #21 over HTTP: upload, edit, view, download and delete with
    //! values that SPARQL text could not carry; ids that are not UUIDs;
    //! uploads that are not PDFs.

    use axum::http::StatusCode;
    use axum_test::TestServer;
    use axum_test::multipart::{MultipartForm, Part};

    use super::*;
    use crate::routes::create_router;
    use crate::store::sparql_update;

    const TITLE: &str = "A \"quoted\" title \\ with backslash — Übersicht";
    const ABSTRACT: &str = "First paragraph.\n\nSecond paragraph, \"quoted\"\twith a tab.";
    // The test client does not encode a `"` in a multipart file name (a
    // browser sends `%22`); a quote and a line break in a file name are
    // covered by the catalog's own tests.
    const FILE_NAME: &str = "my paper \\ ü.pdf";
    const PDF: &[u8] = b"%PDF-1.4\n% a tiny file\n%%EOF\n";

    /// A server logged in as "admin" (root-team admin), its state and the
    /// temporary files directory (removed on drop).
    struct World {
        state: AppState,
        server: TestServer,
        files_dir: std::path::PathBuf,
    }

    impl Drop for World {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.files_dir);
        }
    }

    async fn world() -> World {
        let mut state = AppState::new().unwrap();
        let files_dir = std::env::temp_dir().join(format!("concon-files-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&files_dir).unwrap();
        state.files_dir = files_dir.clone();
        let hash = crate::auth::hash_password("secret");
        sparql_update(
            &state.store_manager.system,
            &format!(
                r#"PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
                INSERT DATA {{
                    <https://mlipe.2mia.org/teams/root> a mlipe:Team ;
                        mlipe:teamName "root" ;
                        mlipe:hasAdmin <https://mlipe.2mia.org/users/admin> .
                    <https://mlipe.2mia.org/users/admin> a mlipe:User ;
                        mlipe:username "admin" ; mlipe:passwordHash "{hash}" .
                }}"#
            ),
        )
        .unwrap();
        let server = TestServer::builder()
            .save_cookies()
            .build(create_router(state.clone()));
        let login = server
            .post("/_login")
            .form(&[("username", "admin"), ("password", "secret")])
            .await;
        assert_eq!(login.status_code(), StatusCode::SEE_OTHER);
        World {
            state,
            server,
            files_dir,
        }
    }

    /// Upload `bytes` as `file_name` to the root team.
    async fn upload(world: &World, file_name: &str, bytes: &[u8]) -> axum_test::TestResponse {
        let form = MultipartForm::new().add_text("team_path", "root").add_part(
            "file",
            Part::bytes(bytes.to_vec())
                .file_name(file_name)
                .mime_type("application/pdf"),
        );
        world
            .server
            .post("/_api/files/upload")
            .multipart(form)
            .await
    }

    /// The ids of the files in the root catalog.
    fn root_file_ids(world: &World) -> Vec<String> {
        let Some(catalog) = world.state.store_manager.get_file_catalog("root") else {
            return Vec::new();
        };
        list_files_from_catalog(&catalog, "root")
            .iter()
            .map(|row| row.get_attr("uuid").unwrap().to_string())
            .collect()
    }

    fn html_escaped(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&#x27;")
            .replace('/', "&#x2f;")
    }

    #[tokio::test]
    async fn metadata_with_every_character_survives_upload_edit_view_and_download() {
        let w = world().await;
        let r = upload(&w, FILE_NAME, PDF).await;
        assert_eq!(r.status_code(), StatusCode::SEE_OTHER, "{}", r.text());
        let ids = root_file_ids(&w);
        assert_eq!(ids.len(), 1);
        let id = &ids[0];
        assert!(catalog::is_file_id(id));
        assert!(w.files_dir.join("root").join(format!("{id}.pdf")).exists());

        let catalog = w.state.store_manager.get_file_catalog("root").unwrap();
        let record = catalog::read_file(&catalog, id).unwrap();
        assert_eq!(record.file_name, FILE_NAME);
        assert!(record.metadata.is_empty());

        // The file name is shown unchanged (HTML-escaped) on the list and
        // the page.
        let list = w.server.get("/_files").await;
        assert_eq!(list.status_code(), StatusCode::OK);
        assert!(list.text().contains(&html_escaped(FILE_NAME)));
        let view = w.server.get(&format!("/_files/{id}/_view")).await;
        assert_eq!(view.status_code(), StatusCode::OK);
        assert!(view.text().contains(&html_escaped(FILE_NAME)));

        // Edit with line breaks, quotes, backslashes and non-ASCII.
        let edit = w
            .server
            .post(&format!("/_files/{id}/_edit"))
            .form(&[
                ("title", TITLE),
                ("authors", "Müller, J.; 李, 雷"),
                ("year", "2026"),
                ("doi", "10.1234/x\"y"),
                ("abstract_text", ABSTRACT),
                ("journal", ""),
                ("volume", " "),
                ("issue", ""),
                ("pages", "1–10"),
                ("publisher", ""),
                ("issn", ""),
                ("arxiv_id", ""),
                ("keywords", "a\\b; c\nd"),
                ("affiliations", ""),
            ])
            .await;
        assert_eq!(edit.status_code(), StatusCode::SEE_OTHER, "{}", edit.text());

        let record = catalog::read_file(&catalog, id).unwrap();
        assert_eq!(record.metadata.title, TITLE);
        assert_eq!(record.metadata.abstract_text, ABSTRACT);
        assert_eq!(record.metadata.authors, "Müller, J.; 李, 雷");
        assert_eq!(record.metadata.doi, "10.1234/x\"y");
        assert_eq!(record.metadata.keywords, "a\\b; c\nd");
        assert_eq!(record.metadata.volume, "");
        assert_eq!(record.file_name, FILE_NAME);
        // Empty and blank fields are not stored at all.
        let empty_literals = catalog
            .iter()
            .filter_map(Result::ok)
            .filter(|q| matches!(&q.object, oxigraph::model::Term::Literal(l) if l.value().trim().is_empty()))
            .count();
        assert_eq!(empty_literals, 0);

        // Shown unchanged on the page, the form and the list.
        let view = w.server.get(&format!("/_files/{id}/_view")).await;
        assert_eq!(view.status_code(), StatusCode::OK);
        let page = view.text();
        assert!(page.contains(&html_escaped(TITLE)), "{page}");
        assert!(page.contains(&html_escaped(ABSTRACT)), "{page}");
        assert!(page.contains("Müller, J.; 李, 雷"));
        assert!(!page.contains("Volume"), "a blank field is not shown");
        let form = w.server.get(&format!("/_files/{id}/_edit")).await;
        assert_eq!(form.status_code(), StatusCode::OK);
        let form = form.text();
        assert!(form.contains(&html_escaped(TITLE)), "{form}");
        assert!(form.contains(&html_escaped(ABSTRACT)), "{form}");
        let list = w.server.get("/_files").await;
        assert!(list.text().contains(&html_escaped(TITLE)));

        // The download carries the exact name in `filename*` and is the PDF.
        let download = w.server.get(&format!("/_files/{id}")).await;
        assert_eq!(download.status_code(), StatusCode::OK);
        let disposition = download
            .headers()
            .get("content-disposition")
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        assert_eq!(
            disposition,
            "attachment; filename=\"my paper _ _.pdf\"; \
             filename*=UTF-8''my%20paper%20%5C%20%C3%BC.pdf"
        );
        assert_eq!(download.as_bytes().as_ref(), PDF);

        // Delete: record and file gone, in that order.
        let del = w.server.post(&format!("/_files/{id}/_delete")).await;
        assert_eq!(del.status_code(), StatusCode::SEE_OTHER);
        assert!(catalog::read_file(&catalog, id).is_none());
        assert_eq!(catalog.len().unwrap(), 0);
        assert!(!w.files_dir.join("root").join(format!("{id}.pdf")).exists());
        assert_eq!(
            w.server.get(&format!("/_files/{id}")).await.status_code(),
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn a_file_that_is_not_a_pdf_is_refused() {
        let w = world().await;
        for (name, bytes) in [
            ("notes.pdf", b"Hello, this is text".as_slice()),
            ("page.html", b"<html>%PDF-</html>".as_slice()),
            ("empty.pdf", b"".as_slice()),
            ("short.pdf", b"%PDF".as_slice()),
        ] {
            let r = upload(&w, name, bytes).await;
            assert_eq!(r.status_code(), StatusCode::BAD_REQUEST, "{name}");
        }
        assert!(root_file_ids(&w).is_empty());
        assert!(w.state.store_manager.get_file_catalog("root").is_none());
        let root_dir = w.files_dir.join("root");
        assert!(!root_dir.exists() || std::fs::read_dir(root_dir).unwrap().next().is_none());
    }

    #[tokio::test]
    async fn a_file_id_that_is_not_a_uuid_is_not_found() {
        let w = world().await;
        assert_eq!(
            upload(&w, "a.pdf", PDF).await.status_code(),
            StatusCode::SEE_OTHER
        );
        let id = root_file_ids(&w).remove(0);
        let catalog = w.state.store_manager.get_file_catalog("root").unwrap();
        let before = catalog.len().unwrap();
        // The same file under a different spelling, and plain non-ids; the
        // on-disk name of a real file does not help either.
        let bad_ids = [
            id.to_uppercase(),
            id.replace('-', ""),
            format!("{id}.pdf"),
            "not-a-uuid".to_string(),
            "550e8400".to_string(),
        ];
        for bad in &bad_ids {
            let s = &w.server;
            assert_eq!(
                s.get(&format!("/_files/{bad}")).await.status_code(),
                StatusCode::NOT_FOUND,
                "download {bad}"
            );
            assert_eq!(
                s.get(&format!("/_files/{bad}/_view")).await.status_code(),
                StatusCode::NOT_FOUND,
                "view {bad}"
            );
            assert_eq!(
                s.get(&format!("/_files/{bad}/_edit")).await.status_code(),
                StatusCode::NOT_FOUND,
                "edit form {bad}"
            );
            let edit = s
                .post(&format!("/_files/{bad}/_edit"))
                .form(&[("title", "x")])
                .await;
            assert_eq!(edit.status_code(), StatusCode::NOT_FOUND, "edit {bad}");
            let del = s.post(&format!("/_files/{bad}/_delete")).await;
            assert_eq!(del.status_code(), StatusCode::NOT_FOUND, "delete {bad}");
        }
        // A well-formed id the catalog does not know is not found either,
        // and nothing was written or removed.
        let unknown = uuid::Uuid::new_v4().to_string();
        let edit = w
            .server
            .post(&format!("/_files/{unknown}/_edit"))
            .form(&[("title", "x")])
            .await;
        assert_eq!(edit.status_code(), StatusCode::NOT_FOUND);
        assert_eq!(
            w.server
                .post(&format!("/_files/{unknown}/_delete"))
                .await
                .status_code(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(catalog.len().unwrap(), before);
        assert!(w.files_dir.join("root").join(format!("{id}.pdf")).exists());
    }

    #[tokio::test]
    async fn a_form_that_is_not_the_edit_form_is_a_bad_request() {
        let w = world().await;
        assert_eq!(
            upload(&w, "a.pdf", PDF).await.status_code(),
            StatusCode::SEE_OTHER
        );
        let id = root_file_ids(&w).remove(0);
        let catalog = w.state.store_manager.get_file_catalog("root").unwrap();
        // Fields that are missing are empty; a body that is not the form
        // (here: a field given twice) is refused without touching the record.
        let edit = w
            .server
            .post(&format!("/_files/{id}/_edit"))
            .form(&[("title", "Only a title")])
            .await;
        assert_eq!(edit.status_code(), StatusCode::SEE_OTHER);
        assert_eq!(
            catalog::read_file(&catalog, id.as_str())
                .unwrap()
                .metadata
                .title,
            "Only a title"
        );
        let edit = w
            .server
            .post(&format!("/_files/{id}/_edit"))
            .content_type("application/x-www-form-urlencoded")
            .text("title=a&title=b")
            .await;
        assert_eq!(edit.status_code(), StatusCode::BAD_REQUEST);
        assert_eq!(
            catalog::read_file(&catalog, id.as_str())
                .unwrap()
                .metadata
                .title,
            "Only a title"
        );
    }

    #[test]
    fn content_disposition_is_always_a_valid_header() {
        assert_eq!(
            content_disposition("plain.pdf").to_str().unwrap(),
            "attachment; filename=\"plain.pdf\"; filename*=UTF-8''plain.pdf"
        );
        let v = content_disposition("a\r\nb\"c\\d é.pdf");
        assert_eq!(
            v.to_str().unwrap(),
            "attachment; filename=\"a__b_c_d _.pdf\"; filename*=UTF-8''a%0D%0Ab%22c%5Cd%20%C3%A9.pdf"
        );
    }
}
