//! Team file handlers. Every handler works on a grant from `access` (issue
//! #17): a [`TeamFiles`] for reads (`access::read_team_files`) or a
//! [`TeamFilesWrite`] for edits and deletes (`access::write_team_files`). No
//! handler looks a catalog up by team path, so none can skip the check; the
//! dispatcher in `content.rs` obtains the grant and answers a refused read
//! exactly like a missing team (404, or the login page for an anonymous
//! visitor of a browser page).

use axum::body::Body;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{Html, IntoResponse, Redirect, Response};
use oxigraph::sparql::QueryResults;
use oxigraph::store::Store;
use serde::Deserialize;

use crate::access::{self, Action, Object, Principal, TeamFiles, TeamFilesWrite};
use crate::auth;
use crate::state::AppState;
use crate::store::{sparql_query, sparql_update};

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
    let Some(meta) = get_file_all_metadata(catalog, file_id) else {
        return access::not_found();
    };
    let Some(file_path) = files.file_path(state, file_id) else {
        return access::not_found();
    };
    let original_name = if meta.file_name.is_empty() {
        format!("{file_id}.pdf")
    } else {
        meta.file_name
    };

    match tokio::fs::read(&file_path).await {
        Ok(data) => {
            let mut headers = HeaderMap::new();
            headers.insert(header::CONTENT_TYPE, "application/pdf".parse().unwrap());
            headers.insert(
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{}\"", original_name)
                    .parse()
                    .unwrap(),
            );
            (headers, Body::from(data)).into_response()
        }
        Err(_) => access::not_found(),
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
    let meta = get_file_all_metadata(catalog, file_id).ok_or_else(not_found)?;
    let references = get_file_references(catalog, file_id);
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
            file_id => file_id,
            file_name => meta.file_name,
            title => meta.title,
            authors => meta.authors,
            year => meta.year,
            doi => meta.doi,
            abstract_text => meta.abstract_text,
            journal => meta.journal,
            volume => meta.volume,
            issue => meta.issue,
            pages => meta.pages,
            publisher => meta.publisher,
            issn => meta.issn,
            arxiv_id => meta.arxiv_id,
            keywords => meta.keywords,
            affiliations => meta.affiliations,
            references => references,
            can_edit => can_edit,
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
    let meta = get_file_all_metadata(catalog, file_id).ok_or_else(not_found)?;

    let tmpl = state
        .templates
        .get_template("file_edit.html")
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    let html = tmpl
        .render(minijinja::context! {
            username => principal.username(),
            team_path => files.team_path(),
            team_url_prefix => team_url_prefix,
            file_id => file_id,
            file_name => meta.file_name,
            title => meta.title,
            authors => meta.authors,
            year => meta.year,
            doi => meta.doi,
            abstract_text => meta.abstract_text,
            journal => meta.journal,
            volume => meta.volume,
            issue => meta.issue,
            pages => meta.pages,
            publisher => meta.publisher,
            issn => meta.issn,
            arxiv_id => meta.arxiv_id,
            keywords => meta.keywords,
            affiliations => meta.affiliations,
        })
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(Html(html))
}

#[derive(Deserialize, Default)]
pub struct FileEditForm {
    pub title: String,
    pub authors: String,
    pub year: String,
    pub doi: String,
    pub abstract_text: String,
    pub journal: String,
    pub volume: String,
    pub issue: String,
    pub pages: String,
    pub publisher: String,
    pub issn: String,
    pub arxiv_id: String,
    pub keywords: String,
    pub affiliations: String,
}

/// Submit the metadata edit form (`…/_files/{uuid}/_edit`, POST).
pub async fn file_edit_submit(
    files: &TeamFilesWrite,
    team_url_prefix: &str,
    file_id: &str,
    form: FileEditForm,
) -> Response {
    let Some(catalog) = files.catalog() else {
        return access::not_found();
    };
    if !crate::store::is_valid_name_segment(file_id) {
        return access::not_found();
    }

    let file_iri = format!("https://mlipe.2mia.org/files/{}", file_id);

    // Escape all string fields
    let esc = |s: &str| s.replace('\\', "\\\\").replace('"', r#"\""#);
    let title = esc(&form.title);
    let authors = esc(&form.authors);
    let doi = esc(&form.doi);
    let abstract_text = esc(&form.abstract_text);
    let journal = esc(&form.journal);
    let volume = esc(&form.volume);
    let issue = esc(&form.issue);
    let pages = esc(&form.pages);
    let publisher = esc(&form.publisher);
    let issn = esc(&form.issn);
    let arxiv_id = esc(&form.arxiv_id);
    let keywords = esc(&form.keywords);
    let affiliations = esc(&form.affiliations);
    let year = esc(&form.year);

    let update = format!(
        r#"
        PREFIX dcterms: <http://purl.org/dc/terms/>
        PREFIX bibo: <http://purl.org/ontology/bibo/>
        PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
        DELETE {{
            <{file_iri}> dcterms:title ?t ; dcterms:creator ?a ; dcterms:date ?y ;
                         bibo:doi ?d ; dcterms:abstract ?ab ; dcterms:isPartOf ?j ;
                         bibo:volume ?v ; bibo:issue ?is ; bibo:pages ?p ;
                         dcterms:publisher ?pb ; bibo:issn ?issn ;
                         dcterms:identifier ?ax ; dcterms:subject ?kw ;
                         mlipe:affiliation ?af .
        }}
        INSERT {{
            <{file_iri}> dcterms:title "{title}" ; dcterms:creator "{authors}" ;
                         dcterms:date "{year}" ; bibo:doi "{doi}" ;
                         dcterms:abstract "{abstract_text}" ;
                         dcterms:isPartOf "{journal}" ;
                         bibo:volume "{volume}" ; bibo:issue "{issue}" ;
                         bibo:pages "{pages}" ; dcterms:publisher "{publisher}" ;
                         bibo:issn "{issn}" ; dcterms:identifier "{arxiv_id}" ;
                         dcterms:subject "{keywords}" ;
                         mlipe:affiliation "{affiliations}" .
        }}
        WHERE {{
            OPTIONAL {{ <{file_iri}> dcterms:title ?t }}
            OPTIONAL {{ <{file_iri}> dcterms:creator ?a }}
            OPTIONAL {{ <{file_iri}> dcterms:date ?y }}
            OPTIONAL {{ <{file_iri}> bibo:doi ?d }}
            OPTIONAL {{ <{file_iri}> dcterms:abstract ?ab }}
            OPTIONAL {{ <{file_iri}> dcterms:isPartOf ?j }}
            OPTIONAL {{ <{file_iri}> bibo:volume ?v }}
            OPTIONAL {{ <{file_iri}> bibo:issue ?is }}
            OPTIONAL {{ <{file_iri}> bibo:pages ?p }}
            OPTIONAL {{ <{file_iri}> dcterms:publisher ?pb }}
            OPTIONAL {{ <{file_iri}> bibo:issn ?issn }}
            OPTIONAL {{ <{file_iri}> dcterms:identifier ?ax }}
            OPTIONAL {{ <{file_iri}> dcterms:subject ?kw }}
            OPTIONAL {{ <{file_iri}> mlipe:affiliation ?af }}
        }}
        "#,
    );

    if let Err(e) = sparql_update(catalog, &update) {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Failed to update: {}", e),
        )
            .into_response();
    }

    Redirect::to(&format!("{}/_files", team_url_prefix)).into_response()
}

/// Delete a file (`…/_files/{uuid}/_delete`, POST): its catalog entry and
/// the file on disk.
pub async fn file_delete(
    state: &AppState,
    files: &TeamFilesWrite,
    team_url_prefix: &str,
    file_id: &str,
) -> Response {
    let Some(file_path) = files.file_path(state, file_id) else {
        return access::not_found();
    };
    if let Some(catalog) = files.catalog() {
        let file_iri = format!("https://mlipe.2mia.org/files/{}", file_id);
        let delete = format!(
            r#"
            PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
            DELETE WHERE {{
                <{file_iri}> ?p ?o .
            }}
            "#,
        );
        let _ = sparql_update(catalog, &delete);
    }
    let _ = std::fs::remove_file(&file_path);

    Redirect::to(&format!("{}/_files", team_url_prefix)).into_response()
}

// ─── Helpers ────────────────────────────────────────────────────────

struct FileMeta {
    file_name: String,
    title: String,
    authors: String,
    year: String,
    doi: String,
    abstract_text: String,
    journal: String,
    volume: String,
    issue: String,
    pages: String,
    publisher: String,
    issn: String,
    arxiv_id: String,
    keywords: String,
    affiliations: String,
}

/// The catalog entry of `file_id`, or `None` when the catalog has no
/// `mlipe:File` with that id (or the id could not be one).
fn get_file_all_metadata(catalog: &Store, file_id: &str) -> Option<FileMeta> {
    if !crate::store::is_valid_name_segment(file_id) {
        return None;
    }
    let file_iri = format!("https://mlipe.2mia.org/files/{}", file_id);

    let query = format!(
        r#"
        PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
        PREFIX dcterms: <http://purl.org/dc/terms/>
        PREFIX bibo: <http://purl.org/ontology/bibo/>
        SELECT ?fileName ?title ?authors ?year ?doi ?abstract ?journal
               ?volume ?issue ?pages ?publisher ?issn ?arxivId ?keywords ?affiliations
        WHERE {{
            <{file_iri}> a mlipe:File .
            OPTIONAL {{ <{file_iri}> mlipe:fileName ?fileName }}
            OPTIONAL {{ <{file_iri}> dcterms:title ?title }}
            OPTIONAL {{ <{file_iri}> dcterms:creator ?authors }}
            OPTIONAL {{ <{file_iri}> dcterms:date ?year }}
            OPTIONAL {{ <{file_iri}> bibo:doi ?doi }}
            OPTIONAL {{ <{file_iri}> dcterms:abstract ?abstract }}
            OPTIONAL {{ <{file_iri}> dcterms:isPartOf ?journal }}
            OPTIONAL {{ <{file_iri}> bibo:volume ?volume }}
            OPTIONAL {{ <{file_iri}> bibo:issue ?issue }}
            OPTIONAL {{ <{file_iri}> bibo:pages ?pages }}
            OPTIONAL {{ <{file_iri}> dcterms:publisher ?publisher }}
            OPTIONAL {{ <{file_iri}> bibo:issn ?issn }}
            OPTIONAL {{ <{file_iri}> dcterms:identifier ?arxivId }}
            OPTIONAL {{ <{file_iri}> dcterms:subject ?keywords }}
            OPTIONAL {{ <{file_iri}> mlipe:affiliation ?affiliations }}
        }}
        LIMIT 1
        "#,
    );

    let g = |sol: &oxigraph::sparql::QuerySolution, name: &str| -> String {
        sol.get(name)
            .map(|v| auth::strip_literal(&v.to_string()))
            .unwrap_or_default()
    };

    if let Ok(QueryResults::Solutions(solutions)) = sparql_query(catalog, &query)
        && let Some(solution) = solutions.flatten().next()
    {
        return Some(FileMeta {
            file_name: g(&solution, "fileName"),
            title: g(&solution, "title"),
            authors: g(&solution, "authors"),
            year: g(&solution, "year"),
            doi: g(&solution, "doi"),
            abstract_text: g(&solution, "abstract"),
            journal: g(&solution, "journal"),
            volume: g(&solution, "volume"),
            issue: g(&solution, "issue"),
            pages: g(&solution, "pages"),
            publisher: g(&solution, "publisher"),
            issn: g(&solution, "issn"),
            arxiv_id: g(&solution, "arxivId"),
            keywords: g(&solution, "keywords"),
            affiliations: g(&solution, "affiliations"),
        });
    }

    None
}

fn get_file_references(catalog: &Store, file_id: &str) -> Vec<String> {
    let file_iri = format!("https://mlipe.2mia.org/files/{}", file_id);

    let query = format!(
        r#"
        PREFIX bibo: <http://purl.org/ontology/bibo/>
        SELECT ?ref WHERE {{
            <{file_iri}> bibo:cites ?ref .
        }}
        "#,
    );

    let mut refs = Vec::new();
    if let Ok(QueryResults::Solutions(solutions)) = sparql_query(catalog, &query) {
        for solution in solutions.flatten() {
            if let Some(val) = solution.get("ref") {
                let iri = val.to_string();
                let doi = iri
                    .trim_matches(|c| c == '<' || c == '>')
                    .strip_prefix("https://doi.org/")
                    .unwrap_or(&iri)
                    .to_string();
                refs.push(doi);
            }
        }
    }
    refs
}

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

/// The entries of one catalog, newest upload first, as template rows.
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
            let file_iri = solution
                .get("file")
                .map(|v| v.to_string())
                .unwrap_or_default();
            let uuid = file_iri.rsplit('/').next().unwrap_or("").trim_matches('>');

            let g = |name: &str| -> String {
                solution
                    .get(name)
                    .map(|v| auth::strip_literal(&v.to_string()))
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
