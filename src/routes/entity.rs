//! Per-entity dereferencing for published Linked Data datasets (epic A3).
//!
//! Ported from the standalone onto-server's `serve_entity` (see
//! `../code/src/main.rs`) into concon's native URL scheme: an entity is served
//! at `<dataset-base>/_entity/{id}` (e.g. `/mlips/_ds/mlips/_entity/kumar2025`),
//! NOT under a `/mlips/entity/…` compatibility route. The canonical identifier
//! stays `https://w3id.org/mlips/entity/{id}`; IRI stability is preserved at the
//! edge (nginx / w3id `.htaccess`, Daniel's deploy step), which redirects the
//! canonical slash-IRI here preserving `Accept`. concon does the Accept-based
//! content negotiation at this native URL and answers 200 with the negotiated
//! representation — the 303 "thing vs. document" hop, if any, lives at the edge.
//!
//! Queries run with union-default-graph semantics (see
//! `store::sparql_query_union`) so links resolve across the dataset's named
//! graphs (schema / instances / CQ) exactly as in a single store.

use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use oxigraph::io::{RdfFormat, RdfSerializer};
use oxigraph::model::{NamedNode, Term};
use oxigraph::sparql::QueryResults;
use oxigraph::store::Store;
use serde::Serialize;

use super::ontology;
use crate::access::Principal;
use crate::auth::{self, Viewer};
use crate::state::AppState;
use crate::store::{
    ANNOTATIONS_GRAPH, DCTERMS_CREATOR, QUERY_TIMEOUT, escape_sparql_literal, is_uuid,
    sparql_query_union, sparql_query_union_timeout, sparql_update,
};

// Epic H — annotations. An `oa:Annotation` per note, targeting the resource
// IRI, kept in its own named graph (out of the ontology/KG graphs:
// `store::ANNOTATIONS_GRAPH`). The author is the user IRI
// (`store::DCTERMS_CREATOR`, issue #18).
const OA_ANNOTATION: &str = "http://www.w3.org/ns/oa#Annotation";
const OA_HAS_TARGET: &str = "http://www.w3.org/ns/oa#hasTarget";
const OA_HAS_BODY: &str = "http://www.w3.org/ns/oa#hasBody";
const DCTERMS_CREATED: &str = "http://purl.org/dc/terms/created";
/// Stamped on a note when its author edits it (issue #2); `dcterms:created`
/// and `dcterms:creator` are never touched after creation.
const DCTERMS_MODIFIED: &str = "http://purl.org/dc/terms/modified";
const RDF_TYPE: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#type";
/// Namespace of the note IRIs minted by [`build_annotation_insert`]
/// (`<ANNOTATION_BASE><uuid>`). A note's identity — and its `#note-<uuid>`
/// anchor — is this IRI, which never changes across edits.
const ANNOTATION_BASE: &str = "https://w3id.org/mlips/annotation/";

/// Canonical namespace for per-paper instance data. This is the published
/// (citable) identity of the individuals; concon serves them but never mints
/// them under a concon namespace. Hardcoded to the MLIPs resource for now —
/// the driving published dataset; generalising to a per-dataset entity base
/// (read from dataset metadata) is a deliberate later refinement once concon
/// hosts multiple Linked Data datasets.
const ENTITY_BASE: &str = "https://w3id.org/mlips/entity/";

const RDFS_LABEL: &str = "http://www.w3.org/2000/01/rdf-schema#label";
const RDFS_SUBCLASS_OF: &str = "http://www.w3.org/2000/01/rdf-schema#subClassOf";
const XSD_STRING: &str = "http://www.w3.org/2001/XMLSchema#string";
const RDF_LANGSTRING: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#langString";

/// Page size of a resource view's instance / usage list (issue #4). The list
/// is collapsed by default and paginated server-side (`?page=N`), so a view
/// never loads more than one page of rows — the Epic B4 per-view bound — while
/// every row stays reachable.
const RESOURCE_LIST_PAGE_SIZE: usize = 50;

/// Pick the response serialization from the `Accept` header. Mirrors the
/// onto-server: Turtle, RDF/XML (a.k.a. OWL/XML), or XHTML (default).
pub(crate) fn negotiate_format(headers: &HeaderMap) -> &'static str {
    let accept = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("text/html");

    for t in accept.split(',').map(|s| s.split(';').next().unwrap_or("").trim()) {
        match t {
            "text/turtle" => return "ttl",
            "application/rdf+xml" | "application/owl+xml" => return "owl",
            "application/n-triples" => return "nt",
            "application/ld+json" => return "jsonld",
            "text/html" | "application/xhtml+xml" => return "xhtml",
            _ => {}
        }
    }
    "xhtml"
}

pub(crate) fn content_type_for(format: &str) -> &'static str {
    match format {
        "ttl" => "text/turtle; charset=utf-8",
        "owl" => "application/rdf+xml; charset=utf-8",
        "nt" => "application/n-triples; charset=utf-8",
        "jsonld" => "application/ld+json; charset=utf-8",
        "xhtml" => "application/xhtml+xml; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Map a negotiated format code to the oxigraph RDF serializer format, or
/// `None` for non-RDF codes (e.g. `"xhtml"`). JSON-LD is obtained via its media
/// type so we don't have to name the profile-set type. Shared by entity
/// dereferencing and the ontology dump so they negotiate the same set.
pub(crate) fn rdf_format_for(format: &str) -> Option<RdfFormat> {
    match format {
        "ttl" => Some(RdfFormat::Turtle),
        "owl" => Some(RdfFormat::RdfXml),
        "nt" => Some(RdfFormat::NTriples),
        "jsonld" => RdfFormat::from_media_type("application/ld+json"),
        _ => None,
    }
}

/// Abbreviate a well-known IRI to a `prefix:local` short form for display.
pub(crate) fn short_form(iri: &str) -> String {
    const PREFIXES: &[(&str, &str)] = &[
        ("https://w3id.org/mlips/entity/", "entity:"),
        ("https://w3id.org/mlips#", "mlips:"),
        ("http://www.w3.org/ns/mls#", "mls:"),
        ("http://www.w3.org/ns/prov#", "prov:"),
        ("http://www.w3.org/2000/01/rdf-schema#", "rdfs:"),
        ("http://www.w3.org/1999/02/22-rdf-syntax-ns#", "rdf:"),
        ("http://www.w3.org/2001/XMLSchema#", "xsd:"),
        ("https://schema.org/", "schema:"),
        ("http://qudt.org/schema/qudt/", "qudt:"),
        ("http://qudt.org/vocab/unit/", "unit:"),
        ("https://w3id.org/mdo/core/", "mdo:"),
        ("https://w3id.org/mdo/calculation/", "mdo-calc:"),
        ("https://orcid.org/", "orcid:"),
        ("https://doi.org/", "doi:"),
    ];
    for (uri, prefix) in PREFIXES {
        if let Some(rest) = iri.strip_prefix(uri) {
            return format!("{prefix}{rest}");
        }
    }
    iri.to_string()
}

/// Local name (after the last `/` or `#`) for fallback display.
fn local_name(iri: &str) -> String {
    iri.rsplit_once(['#', '/'])
        .map(|(_, last)| last.to_string())
        .unwrap_or_else(|| iri.to_string())
}

/// Namespaces whose terms earn a local resource view (Epic G3 policy): our own
/// vocabulary plus the external *domain* vocabularies actually modelled in the
/// dataset. Structural built-ins (`rdf`/`rdfs`/`owl`/`xsd`) and generic
/// annotation vocabularies are deliberately excluded — a local view of
/// `xsd:string` or `dcterms:title` would be noise — so their links resolve
/// straight to the defining authority instead.
const VIEWABLE_NAMESPACES: &[&str] = &[
    "https://w3id.org/mlips#",
    "https://schema.org/",
    "http://www.w3.org/ns/prov#",
    "http://qudt.org/schema/qudt/",
    "http://qudt.org/vocab/unit/",
    "http://www.w3.org/ns/mls#",
    "https://purls.helmholtz-metadaten.de/cmso/",
    "https://w3id.org/mdo/core/",
    "https://w3id.org/mdo/calculation/",
];

/// Whether `iri` is a domain-vocabulary term that earns its own local view
/// (see `VIEWABLE_NAMESPACES`). Entity IRIs are handled separately (they use
/// the short `_entity/{id}` form).
pub(crate) fn earns_local_view(iri: &str) -> bool {
    VIEWABLE_NAMESPACES.iter().any(|ns| iri.starts_with(ns))
}

/// Map a target IRI to a URL the browser can follow, keeping navigation inside
/// concon (view→view) wherever the resource earns a local view:
///   - an entity IRI under this resource → its short `_entity/{id}` URL;
///   - any other domain-vocab IRI that earns a local view (Epic G3) → the
///     generic `_view?iri=<encoded>` resource view;
///   - everything else (built-ins, annotation vocabs, foreign authorities) →
///     the canonical IRI itself, resolved by its own authority.
pub(crate) fn native_href(iri: &str, url_prefix: &str) -> String {
    if let Some(id) = iri.strip_prefix(ENTITY_BASE) {
        format!("{url_prefix}/_entity/{id}")
    } else if earns_local_view(iri) {
        let qs = serde_urlencoded::to_string([("iri", iri)]).unwrap_or_default();
        format!("{url_prefix}/_view?{qs}")
    } else {
        iri.to_string()
    }
}

/// Datatype/language annotation for a literal object, e.g. `^^xsd:integer`,
/// `@en`, or empty for a plain `xsd:string`.
fn literal_annotation(language: Option<&str>, datatype: &str) -> String {
    if let Some(lang) = language {
        format!("@{lang}")
    } else if datatype == XSD_STRING || datatype == RDF_LANGSTRING {
        String::new()
    } else {
        format!("^^{}", short_form(datatype))
    }
}

#[derive(Serialize)]
struct PropertyRow {
    predicate_iri: String,
    predicate_short: String,
    predicate_label: Option<String>,
    /// "iri", "literal", or "bnode".
    kind: &'static str,
    /// Canonical IRI of the object (kind = "iri"); empty otherwise.
    target_iri: String,
    /// URL to follow for an IRI object (native for entities); empty otherwise.
    target_href: String,
    /// Display text for the object cell.
    target_display: String,
    /// rdfs:label of an IRI/bnode object, if any.
    target_label: Option<String>,
    /// Literal datatype/language annotation (kind = "literal").
    annotation: String,
}

/// Forward triples `<subject> ?p ?o`, with predicate and object labels pulled
/// in the same query (no N+1 lookups).
fn forward_rows(store: &Store, subject_iri: &str) -> Vec<PropertyRow> {
    // GROUP BY the triple and SAMPLE the labels: a predicate or object may
    // carry several `rdfs:label`s (e.g. a plain and an `@en`-tagged copy, or
    // genuinely multilingual labels), and a plain OPTIONAL join would emit one
    // duplicate row per extra label. Grouping yields exactly one row per
    // (predicate, object) pair.
    let q = format!(
        r#"SELECT ?p ?o (SAMPLE(?pl) AS ?plab) (SAMPLE(?ol) AS ?olab) WHERE {{
            <{subject_iri}> ?p ?o .
            OPTIONAL {{ ?p <{RDFS_LABEL}> ?pl }}
            OPTIONAL {{ ?o <{RDFS_LABEL}> ?ol }}
        }} GROUP BY ?p ?o ORDER BY ?p ?o"#
    );
    let mut rows = Vec::new();
    if let Ok(QueryResults::Solutions(sols)) = sparql_query_union(store, &q) {
        for sol in sols.flatten() {
            let Some(Term::NamedNode(p)) = sol.get("p") else {
                continue;
            };
            let p_iri = p.as_str().to_string();
            let predicate_label = literal_value(sol.get("plab"));
            let predicate_short = short_form(&p_iri);
            let target_label = literal_value(sol.get("olab"));
            match sol.get("o") {
                Some(Term::NamedNode(o)) => {
                    let iri = o.as_str().to_string();
                    rows.push(PropertyRow {
                        predicate_iri: p_iri,
                        predicate_short,
                        predicate_label,
                        kind: "iri",
                        target_href: native_href(&iri, ""),
                        target_display: short_form(&iri),
                        target_iri: iri,
                        target_label,
                        annotation: String::new(),
                    });
                }
                Some(Term::BlankNode(b)) => {
                    rows.push(PropertyRow {
                        predicate_iri: p_iri,
                        predicate_short,
                        predicate_label,
                        kind: "bnode",
                        target_iri: String::new(),
                        target_href: String::new(),
                        target_display: format!("_:{}", b.as_str()),
                        target_label,
                        annotation: String::new(),
                    });
                }
                Some(Term::Literal(lit)) => {
                    rows.push(PropertyRow {
                        predicate_iri: p_iri,
                        predicate_short,
                        predicate_label,
                        kind: "literal",
                        target_iri: String::new(),
                        target_href: String::new(),
                        target_display: lit.value().to_string(),
                        target_label: None,
                        annotation: literal_annotation(lit.language(), lit.datatype().as_str()),
                    });
                }
                _ => {}
            }
        }
    }
    rows
}

#[derive(Serialize, Debug)]
struct ReverseRow {
    source_iri: String,
    source_href: String,
    source_display: String,
    source_label: Option<String>,
    /// "iri" or "bnode".
    source_kind: &'static str,
    predicate_iri: String,
    predicate_short: String,
    predicate_label: Option<String>,
}

/// Reverse triples `?s ?p <object>`, with labels in the same query.
/// Reverse links of `object_iri` (the "Referenced by" table). With
/// `exclude_type_links`, the `?s rdf:type <object_iri>` rows are left out —
/// on a class view they are exactly the (collapsed, paginated) instance list
/// (issue #4), and listing every instance again below it defeats the collapse.
fn reverse_rows(store: &Store, object_iri: &str, exclude_type_links: bool) -> Vec<ReverseRow> {
    // GROUP BY + SAMPLE so multi-labelled subjects/predicates don't multiply
    // rows (see `forward_rows`).
    let type_filter = if exclude_type_links {
        format!("FILTER(?p != <{RDF_TYPE}>)")
    } else {
        String::new()
    };
    let q = format!(
        r#"SELECT ?s ?p (SAMPLE(?sl) AS ?slab) (SAMPLE(?pl) AS ?plab) WHERE {{
            ?s ?p <{object_iri}> .
            {type_filter}
            OPTIONAL {{ ?s <{RDFS_LABEL}> ?sl }}
            OPTIONAL {{ ?p <{RDFS_LABEL}> ?pl }}
        }} GROUP BY ?s ?p ORDER BY ?p ?s"#
    );
    let mut rows = Vec::new();
    if let Ok(QueryResults::Solutions(sols)) = sparql_query_union(store, &q) {
        for sol in sols.flatten() {
            let Some(Term::NamedNode(p)) = sol.get("p") else {
                continue;
            };
            let p_iri = p.as_str().to_string();
            let predicate_short = short_form(&p_iri);
            let predicate_label = literal_value(sol.get("plab"));
            let source_label = literal_value(sol.get("slab"));
            match sol.get("s") {
                Some(Term::NamedNode(s)) => {
                    let iri = s.as_str().to_string();
                    rows.push(ReverseRow {
                        source_href: native_href(&iri, ""),
                        source_display: short_form(&iri),
                        source_iri: iri,
                        source_label,
                        source_kind: "iri",
                        predicate_iri: p_iri,
                        predicate_short,
                        predicate_label,
                    });
                }
                Some(Term::BlankNode(b)) => {
                    rows.push(ReverseRow {
                        source_iri: String::new(),
                        source_href: String::new(),
                        source_display: format!("_:{}", b.as_str()),
                        source_label,
                        source_kind: "bnode",
                        predicate_iri: p_iri,
                        predicate_short,
                        predicate_label,
                    });
                }
                _ => {}
            }
        }
    }
    rows
}

#[derive(Serialize)]
struct TypeRef {
    iri: String,
    short: String,
    label: Option<String>,
}

fn types_of(store: &Store, subject_iri: &str) -> Vec<TypeRef> {
    // GROUP BY + SAMPLE so a multi-labelled class isn't listed once per label.
    let q = format!(
        r#"SELECT ?t (SAMPLE(?tl) AS ?tlab) WHERE {{
            <{subject_iri}> a ?t .
            OPTIONAL {{ ?t <{RDFS_LABEL}> ?tl }}
        }} GROUP BY ?t ORDER BY ?t"#
    );
    let mut out = Vec::new();
    if let Ok(QueryResults::Solutions(sols)) = sparql_query_union(store, &q) {
        for sol in sols.flatten() {
            if let Some(Term::NamedNode(t)) = sol.get("t") {
                let iri = t.as_str().to_string();
                out.push(TypeRef {
                    short: short_form(&iri),
                    label: literal_value(sol.get("tlab")),
                    iri,
                });
            }
        }
    }
    out
}

fn lookup_label(store: &Store, subject_iri: &str) -> Option<String> {
    let q = format!(r#"SELECT ?l WHERE {{ <{subject_iri}> <{RDFS_LABEL}> ?l }} LIMIT 1"#);
    let QueryResults::Solutions(mut sols) = sparql_query_union(store, &q).ok()? else {
        return None;
    };
    literal_value(sols.next()?.ok()?.get("l"))
}

/// A fresh note id: the `<uuid>` of `…/annotation/<uuid>` and of the
/// `#note-<uuid>` anchor. Minted in Rust rather than by SPARQL `STRUUID()`
/// (issue #9) so the add handler knows the id before the insert and can
/// redirect onto the new note, or return it as a fragment.
fn mint_note_id() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// Build the SPARQL Update that INSERTs one annotation with the IRI
/// `…/annotation/<note_id>`. `subject_iri` and `author_iri` must be
/// pre-validated IRIs (the resource, and the session user's IRI — issue #18:
/// the author is recorded as `dcterms:creator <user IRI>`, never as a name)
/// and `note_id` server-minted by [`mint_note_id`]; `note` is escaped as a
/// string literal here and the timestamp (NOW) is taken server-side, so no
/// client value reaches an IRI position.
fn build_annotation_insert(
    subject_iri: &str,
    note: &str,
    author_iri: &str,
    note_id: &str,
) -> String {
    debug_assert!(is_uuid(note_id), "note ids are minted by mint_note_id");
    debug_assert!(NamedNode::new(author_iri).is_ok(), "author is a user IRI");
    let body = escape_sparql_literal(note);
    format!(
        r#"INSERT {{ GRAPH <{ANNOTATIONS_GRAPH}> {{
            <{ANNOTATION_BASE}{note_id}> <{RDF_TYPE}> <{OA_ANNOTATION}> ;
                 <{OA_HAS_TARGET}> <{subject_iri}> ;
                 <{OA_HAS_BODY}> "{body}" ;
                 <{DCTERMS_CREATOR}> <{author_iri}> ;
                 <{DCTERMS_CREATED}> ?now .
        }} }} WHERE {{
            BIND(NOW() AS ?now)
        }}"#
    )
}

/// The note IRI for a client-supplied note id (the `<uuid>` of
/// `#note-<uuid>`), or `None` unless the id is strictly UUID-shaped. Only the
/// result of this function is ever interpolated into an IRI position, so a
/// crafted id cannot reach the SPARQL text.
fn annotation_iri_from_id(id: &str) -> Option<String> {
    is_uuid(id).then(|| format!("{ANNOTATION_BASE}{id}"))
}

/// One annotation note on a resource (Epic H): author, timestamp, text.
#[derive(Serialize)]
struct AnnotationRow {
    /// Fragment id for citing this note from another one (`#note-<uuid>`),
    /// derived from the annotation IRI minted by [`build_annotation_insert`].
    anchor: String,
    /// The note's UUID (the IRI's local part), the handle the edit/delete
    /// forms send back (issue #2); empty when the IRI is not UUID-shaped
    /// (a note written outside the application), which also makes the note
    /// non-editable from the UI.
    id: String,
    /// The author as the viewer may see them (issue #18): display name,
    /// username (only for the author and root admins), a neutral label, or
    /// `deleted user` / `unknown user`. Legacy notes that still carry a name
    /// literal (written outside the application) show it as written.
    creator: String,
    /// The author's page, when the author is a known, active user.
    creator_href: Option<String>,
    /// Whether the author's account was deleted (then nobody can edit).
    creator_deleted: bool,
    created: String,
    /// `dcterms:modified` of the last edit, if the note was ever edited; the
    /// template shows it as "edited <date>" next to the timestamp.
    modified: Option<String>,
    /// Whether the viewer may edit/delete this note from the UI: they are
    /// logged in as its author (same user IRI), the author's account exists,
    /// and the note has a usable `id`. UI only — the POST handlers re-check
    /// authorship against the store.
    editable: bool,
    /// The note as written — Markdown source.
    body: String,
    /// `body` rendered through [`crate::markdown::render_note_html`]:
    /// sanitised HTML, emitted with `| safe` by the template.
    body_html: String,
}

/// Fragment id for an annotation: `note-` + the IRI's local part, kept only
/// when it is fragment-safe (the server mints `…/annotation/<uuid>`, so this
/// holds for every stored note); otherwise fall back to the note's position.
fn annotation_anchor(annotation_iri: &str, position: usize) -> String {
    let local = annotation_iri.rsplit('/').next().unwrap_or("");
    let safe = !local.is_empty()
        && local.len() <= 128
        && local.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'));
    if safe { format!("note-{local}") } else { format!("note-{position}") }
}

/// How a note's `dcterms:creator` term is shown to `viewer` and whether the
/// viewer is that author: `(label, page, deleted, is_viewer)`. An IRI is a
/// user looked up in the system store; a literal is a pre-v3 username kept
/// as written (nobody matches it, so it is never editable).
fn creator_view(
    system: &Store,
    creator: Option<&Term>,
    viewer: &Viewer<'_>,
) -> (String, Option<String>, bool, bool) {
    match creator {
        Some(Term::NamedNode(n)) => {
            let record = auth::user_by_iri(system, n.as_str());
            let is_viewer =
                viewer.user_iri == Some(n.as_str()) && record.as_ref().is_some_and(|r| !r.deleted);
            let v = auth::view_of(record.as_ref(), n.as_str(), viewer);
            (v.label, v.href, v.deleted, is_viewer)
        }
        Some(Term::Literal(l)) => (l.value().to_string(), None, false, false),
        _ => ("anonymous".to_string(), None, false, false),
    }
}

/// Notes targeting `subject_iri`, oldest first (Epic H). Read from the
/// dedicated annotations graph only; authors are resolved in `system`.
/// `viewer` decides how each author is labelled and the UI-level `editable`
/// flag of each row.
fn annotations_of(
    store: &Store,
    system: &Store,
    subject_iri: &str,
    viewer: &Viewer<'_>,
) -> Vec<AnnotationRow> {
    let q = format!(
        r#"SELECT ?a ?body ?creator ?created ?modified WHERE {{
            GRAPH <{ANNOTATIONS_GRAPH}> {{
                ?a <{OA_HAS_TARGET}> <{subject_iri}> ; <{OA_HAS_BODY}> ?body .
                OPTIONAL {{ ?a <{DCTERMS_CREATOR}> ?creator }}
                OPTIONAL {{ ?a <{DCTERMS_CREATED}> ?created }}
                OPTIONAL {{ ?a <{DCTERMS_MODIFIED}> ?modified }}
            }}
        }} ORDER BY ?created"#
    );
    let mut rows = Vec::new();
    if let Ok(QueryResults::Solutions(sols)) = sparql_query_union(store, &q) {
        for sol in sols.flatten() {
            let Some(body) = literal_value(sol.get("body")) else {
                continue;
            };
            let ann_iri = match sol.get("a") {
                Some(Term::NamedNode(n)) => n.as_str(),
                _ => "",
            };
            let id = ann_iri
                .strip_prefix(ANNOTATION_BASE)
                .filter(|local| is_uuid(local))
                .unwrap_or("")
                .to_string();
            let (creator, creator_href, creator_deleted, is_viewer) =
                creator_view(system, sol.get("creator"), viewer);
            let editable = !id.is_empty() && is_viewer;
            rows.push(AnnotationRow {
                anchor: annotation_anchor(ann_iri, rows.len() + 1),
                id,
                creator,
                creator_href,
                creator_deleted,
                created: literal_value(sol.get("created")).unwrap_or_default(),
                modified: literal_value(sol.get("modified")),
                editable,
                body_html: crate::markdown::render_note_html(&body),
                body,
            });
        }
    }
    rows
}

/// The canonical IRI of the entity `_entity/{id}` addresses.
pub fn entity_iri(id: &str) -> String {
    format!("{ENTITY_BASE}{id}")
}

/// Request header that asks a note POST for an in-place fragment instead of
/// the redirect (issue #9): `X-Concon-Fragment: note`. Sent only by
/// `static/concon-notes.js`; a plain form POST never carries it, so the
/// no-script path is unchanged. (As a custom header it also cannot be sent by
/// a cross-origin HTML form.)
pub const NOTE_FRAGMENT_HEADER: &str = "x-concon-fragment";

/// How a note POST answers (issue #9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoteReply {
    /// The plain form POST: 303 back to the view (onto the note's anchor
    /// after an add or edit).
    Redirect,
    /// The background request from `concon-notes.js`: 200 with the note
    /// rendered as the page renders it (`templates/entity_note.html`) after
    /// an add or edit, 204 after a delete; errors keep their status codes but
    /// are never redirects, so the script can show them next to the form.
    Fragment,
}

impl NoteReply {
    /// [`NoteReply::Fragment`] when the request carries
    /// `X-Concon-Fragment: note`, else [`NoteReply::Redirect`].
    pub fn from_headers(headers: &HeaderMap) -> Self {
        match headers
            .get(NOTE_FRAGMENT_HEADER)
            .and_then(|v| v.to_str().ok())
        {
            Some("note") => NoteReply::Fragment,
            _ => NoteReply::Redirect,
        }
    }
}

/// Render one note as the entity page renders it — the `<li class="annotation">`
/// of `templates/entity_note.html`, the same template the page includes in
/// its discussion loop, so the fragment cannot drift from the page. `viewer`
/// is the session user (the note's author here), so the fragment carries the
/// edit/delete controls like the page would.
fn render_note_fragment(
    state: &AppState,
    store: &Store,
    subject_iri: &str,
    note_id: &str,
    viewer: &Viewer<'_>,
    url_prefix: &str,
) -> Response {
    let Some(row) = annotations_of(store, &state.store_manager.system, subject_iri, viewer)
        .into_iter()
        .find(|a| a.id == note_id)
    else {
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Note not found after saving",
        )
            .into_response();
    };
    let tmpl = match state.templates.get_template("entity_note.html") {
        Ok(t) => t,
        Err(_) => {
            return (StatusCode::INTERNAL_SERVER_ERROR, "Template missing").into_response();
        }
    };
    match tmpl.render(minijinja::context! {
        a => &row,
        self_href => native_href(subject_iri, url_prefix),
    }) {
        Ok(html) => (
            StatusCode::OK,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            html,
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Render error: {e}"),
        )
            .into_response(),
    }
}

/// What an author does to one of their notes (issue #2).
#[derive(Clone, Copy)]
pub enum NoteAction<'a> {
    /// Replace the text; stamps `dcterms:modified`.
    Edit { text: &'a str },
    /// Remove the note's triples (no tombstone, no history).
    Delete,
}

/// The author recorded on a note attached to `subject_iri`: `None` when no
/// such note targets that resource (unknown note, or a note of another
/// resource — both 404 to the caller), `Some(None)` when the note carries no
/// `dcterms:creator` (then nobody is its author). The author is a user IRI
/// (issue #18); a pre-v3 name literal matches no user.
fn annotation_author(store: &Store, ann_iri: &str, subject_iri: &str) -> Option<Option<Term>> {
    let q = format!(
        r#"SELECT ?creator WHERE {{
            GRAPH <{ANNOTATIONS_GRAPH}> {{
                <{ann_iri}> <{OA_HAS_TARGET}> <{subject_iri}> ; <{OA_HAS_BODY}> ?body .
                OPTIONAL {{ <{ann_iri}> <{DCTERMS_CREATOR}> ?creator }}
            }}
        }} LIMIT 1"#
    );
    match sparql_query_union(store, &q) {
        Ok(QueryResults::Solutions(sols)) => {
            sols.flatten().next().map(|sol| sol.get("creator").cloned())
        }
        _ => None,
    }
}

/// SPARQL Update that replaces the text of one note and stamps
/// `dcterms:modified` (replacing any earlier stamp). `ann_iri`, `subject_iri`
/// and `author_iri` are pre-validated IRIs, `text` is escaped as a literal.
/// The WHERE restates target and author, so even in a race the update can
/// only touch a note that is attached to `subject_iri` and owned by the user
/// `author_iri`.
fn build_annotation_edit(ann_iri: &str, subject_iri: &str, text: &str, author_iri: &str) -> String {
    let body = escape_sparql_literal(text);
    format!(
        r#"DELETE {{ GRAPH <{ANNOTATIONS_GRAPH}> {{
            <{ann_iri}> <{OA_HAS_BODY}> ?old ; <{DCTERMS_MODIFIED}> ?oldmod .
        }} }}
        INSERT {{ GRAPH <{ANNOTATIONS_GRAPH}> {{
            <{ann_iri}> <{OA_HAS_BODY}> "{body}" ; <{DCTERMS_MODIFIED}> ?now .
        }} }}
        WHERE {{
            GRAPH <{ANNOTATIONS_GRAPH}> {{
                <{ann_iri}> <{OA_HAS_TARGET}> <{subject_iri}> ;
                            <{DCTERMS_CREATOR}> <{author_iri}> ;
                            <{OA_HAS_BODY}> ?old .
                OPTIONAL {{ <{ann_iri}> <{DCTERMS_MODIFIED}> ?oldmod }}
            }}
            BIND(NOW() AS ?now)
        }}"#
    )
}

/// SPARQL Update that removes every triple of one note (the note as subject,
/// in the annotations graph only), guarded by target and author like
/// [`build_annotation_edit`].
fn build_annotation_delete(ann_iri: &str, subject_iri: &str, author_iri: &str) -> String {
    format!(
        r#"DELETE {{ GRAPH <{ANNOTATIONS_GRAPH}> {{ <{ann_iri}> ?p ?o }} }}
        WHERE {{
            GRAPH <{ANNOTATIONS_GRAPH}> {{
                <{ann_iri}> <{OA_HAS_TARGET}> <{subject_iri}> ;
                            <{DCTERMS_CREATOR}> <{author_iri}> ;
                            ?p ?o .
            }}
        }}"#
    )
}

/// Edit or delete one note on `subject_iri` (issue #2) — the `action=edit` /
/// `action=delete` branch of the `_entity/{id}` and `_view?iri=` POSTs.
/// `store` is the dataset the caller was granted to read (issue #17).
/// `note_id` is the client-supplied `<uuid>` of the note. Authorization is
/// decided here, against the store: 401 without a session, 404 when no note
/// with that id is attached to `subject_iri` (malformed, unknown, or another
/// resource's note — indistinguishable on purpose), 403 unless the session
/// user's IRI is the stored `dcterms:creator` (identity, not name — issue
/// #18; a note whose author was deleted is nobody's, and a pre-v3 name
/// literal matches no one). Only that note's triples in the annotations
/// graph are touched. With [`NoteReply::Redirect`] this redirects (PRG) back
/// to the view, onto the edited note's anchor; with [`NoteReply::Fragment`]
/// (issue #9) it returns the edited note rendered, or 204 after a delete.
// Eight parameters: the seven of issue #2 plus the reply mode. Bundling them
// into a request struct would only move the same names one level down.
#[allow(clippy::too_many_arguments)]
pub async fn mutate_annotation(
    state: &AppState,
    store: &Store,
    url_prefix: &str,
    subject_iri: &str,
    principal: &Principal,
    note_id: &str,
    action: NoteAction<'_>,
    reply: NoteReply,
) -> Response {
    if NamedNode::new(subject_iri).is_err() {
        return (StatusCode::BAD_REQUEST, "Malformed resource IRI").into_response();
    }
    let Some(user_iri) = principal.user_iri() else {
        return (StatusCode::UNAUTHORIZED, "Log in to edit or delete notes").into_response();
    };
    let Some(ann_iri) = annotation_iri_from_id(note_id) else {
        return (StatusCode::NOT_FOUND, "Unknown note").into_response();
    };
    let Some(author) = annotation_author(store, &ann_iri, subject_iri) else {
        return (StatusCode::NOT_FOUND, "Unknown note").into_response();
    };
    let system = &state.store_manager.system;
    let is_author = matches!(&author, Some(Term::NamedNode(n)) if n.as_str() == user_iri)
        && auth::user_by_iri(system, user_iri).is_some_and(|u| !u.deleted);
    if !is_author {
        return (
            StatusCode::FORBIDDEN,
            "Only the author of a note can edit or delete it",
        )
            .into_response();
    }
    let viewer = principal.viewer(system);
    let view_href = native_href(subject_iri, url_prefix);
    let update = match action {
        NoteAction::Edit { text } => {
            let text = text.trim();
            if text.is_empty() {
                // Nothing to save — keep the note as it is (deleting is a
                // separate, explicit action).
                return match reply {
                    NoteReply::Redirect => {
                        Redirect::to(&format!("{view_href}#note-{note_id}")).into_response()
                    }
                    NoteReply::Fragment => {
                        (StatusCode::BAD_REQUEST, "Note is empty").into_response()
                    }
                };
            }
            if text.len() > crate::markdown::MAX_NOTE_BYTES {
                return (
                    StatusCode::PAYLOAD_TOO_LARGE,
                    format!(
                        "Note too long: {} bytes, maximum {} bytes",
                        text.len(),
                        crate::markdown::MAX_NOTE_BYTES
                    ),
                )
                    .into_response();
            }
            build_annotation_edit(&ann_iri, subject_iri, text, user_iri)
        }
        NoteAction::Delete => build_annotation_delete(&ann_iri, subject_iri, user_iri),
    };
    match sparql_update(store, &update) {
        Ok(()) => match (reply, action) {
            (NoteReply::Redirect, NoteAction::Edit { .. }) => {
                Redirect::to(&format!("{view_href}#note-{note_id}")).into_response()
            }
            (NoteReply::Redirect, NoteAction::Delete) => Redirect::to(&view_href).into_response(),
            (NoteReply::Fragment, NoteAction::Edit { .. }) => {
                render_note_fragment(state, store, subject_iri, note_id, &viewer, url_prefix)
            }
            (NoteReply::Fragment, NoteAction::Delete) => StatusCode::NO_CONTENT.into_response(),
        },
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Update error: {e}"),
        )
            .into_response(),
    }
}

/// Add a note to an arbitrary resource `subject_iri` (Epic H, generalised to
/// all resource/term views — the `_view?iri=` POST). Caller MUST have enforced
/// a logged-in session (both POST routes do — neither `_entity` nor `_view` is
/// in the write-exempt list, so anonymous is redirected to login) and the
/// read permission on the dataset (`store` comes from its grant, issue #17);
/// `principal` is that user, recorded as the note's `dcterms:creator` by IRI
/// (issue #18). INSERTs an `oa:Annotation` into the annotations graph with
/// the text escaped and the timestamp taken server-side via SPARQL `NOW()`.
/// The note id is minted here ([`mint_note_id`]), so with
/// [`NoteReply::Redirect`] the PRG redirect lands on the new note's anchor
/// (`#note-<uuid>`), and with [`NoteReply::Fragment`] (issue #9) the new note
/// is returned rendered.
pub async fn add_annotation_iri(
    state: &AppState,
    store: &Store,
    url_prefix: &str,
    subject_iri: &str,
    principal: &Principal,
    note: &str,
    reply: NoteReply,
) -> Response {
    if NamedNode::new(subject_iri).is_err() {
        return (StatusCode::BAD_REQUEST, "Malformed resource IRI").into_response();
    }
    let Some(user_iri) = principal.user_iri().filter(|u| NamedNode::new(*u).is_ok()) else {
        return (StatusCode::UNAUTHORIZED, "Log in to add a note").into_response();
    };
    let note = note.trim();
    let view_href = native_href(subject_iri, url_prefix);
    if note.is_empty() {
        // Nothing to add — just bounce back to the view.
        return match reply {
            NoteReply::Redirect => Redirect::to(&view_href).into_response(),
            NoteReply::Fragment => (StatusCode::BAD_REQUEST, "Note is empty").into_response(),
        };
    }
    if note.len() > crate::markdown::MAX_NOTE_BYTES {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            format!(
                "Note too long: {} bytes, maximum {} bytes",
                note.len(),
                crate::markdown::MAX_NOTE_BYTES
            ),
        )
            .into_response();
    }
    let note_id = mint_note_id();
    let update = build_annotation_insert(subject_iri, note, user_iri, &note_id);
    match sparql_update(store, &update) {
        Ok(()) => match reply {
            NoteReply::Redirect => {
                Redirect::to(&format!("{view_href}#note-{note_id}")).into_response()
            }
            NoteReply::Fragment => {
                let viewer = principal.viewer(&state.store_manager.system);
                render_note_fragment(state, store, subject_iri, &note_id, &viewer, url_prefix)
            }
        },
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, format!("Insert error: {e}")).into_response(),
    }
}

/// A resource's broad kind, which selects the extra per-kind content of its
/// view (Epic G2): a class lists its instances, a property lists its usage.
fn resource_kind(types: &[TypeRef]) -> &'static str {
    let is = |iri: &str| types.iter().any(|t| t.iri == iri);
    if is("http://www.w3.org/2002/07/owl#Class") || is("http://www.w3.org/2000/01/rdf-schema#Class")
    {
        "class"
    } else if is("http://www.w3.org/2002/07/owl#ObjectProperty")
        || is("http://www.w3.org/2002/07/owl#DatatypeProperty")
        || is("http://www.w3.org/1999/02/22-rdf-syntax-ns#Property")
    {
        "property"
    } else {
        "individual"
    }
}

/// A link to another resource (instance-list / usage-list rows), with its
/// native (view→view) href resolved.
#[derive(Serialize, Debug, PartialEq)]
struct LinkRow {
    iri: String,
    href: String,
    display: String,
    label: Option<String>,
}

/// Run a `SELECT ?<var> (SAMPLE(?l) AS ?lab)` list query and map each row to a
/// `LinkRow` (native href + short display + optional label). Shared by the
/// class-instance and property-usage lists.
fn link_rows(store: &Store, query: &str, var: &str, url_prefix: &str) -> Vec<LinkRow> {
    let mut rows = Vec::new();
    // Bounded like the public `_sparql` endpoint: a page of a very large
    // class must not hold a worker indefinitely.
    if let Ok(QueryResults::Solutions(sols)) =
        sparql_query_union_timeout(store, query, QUERY_TIMEOUT)
    {
        for sol in sols.flatten() {
            if let Some(Term::NamedNode(n)) = sol.get(var) {
                let iri = n.as_str().to_string();
                rows.push(LinkRow {
                    href: native_href(&iri, url_prefix),
                    display: short_form(&iri),
                    label: literal_value(sol.get("lab")),
                    iri,
                });
            }
        }
    }
    rows
}

/// Run a `SELECT (COUNT(DISTINCT ?x) AS ?n)` query and return the count.
/// A failed or timed-out query counts as 0 (the list then renders empty), and
/// is logged so that state is diagnosable.
fn count_query(store: &Store, query: &str) -> usize {
    match sparql_query_union_timeout(store, query, QUERY_TIMEOUT) {
        Ok(QueryResults::Solutions(mut sols)) => match sols.next() {
            Some(Ok(sol)) => match sol.get("n") {
                Some(Term::Literal(lit)) => lit.value().parse().unwrap_or(0),
                _ => 0,
            },
            Some(Err(e)) => {
                tracing::warn!("resource-list count failed: {e}");
                0
            }
            None => 0,
        },
        Ok(_) => 0,
        Err(e) => {
            tracing::warn!("resource-list count failed: {e}");
            0
        }
    }
}

/// Number of distinct (subclass-aware) instances of a class. Deliberately
/// label-free: no `OPTIONAL`/`GROUP BY`, so it stays cheap on a large class.
/// Counts IRIs only, like the page query (blank-node instances have no link
/// to render), so the total and the rows agree.
fn class_instance_count(store: &Store, class_iri: &str) -> usize {
    let q = format!(
        r#"SELECT (COUNT(DISTINCT ?i) AS ?n) WHERE {{
            ?i a/<{RDFS_SUBCLASS_OF}>* <{class_iri}> .
            FILTER(isIRI(?i))
        }}"#
    );
    count_query(store, &q)
}

/// One page of the subclass-aware instance list for a class view (the B2
/// Explore query, with the merged `GROUP BY`+`SAMPLE` label dedup), ordered
/// by IRI so pages are stable.
fn class_instances(
    store: &Store,
    class_iri: &str,
    url_prefix: &str,
    offset: usize,
    limit: usize,
) -> Vec<LinkRow> {
    let q = format!(
        r#"SELECT ?i (SAMPLE(?l) AS ?lab) WHERE {{
            ?i a/<{RDFS_SUBCLASS_OF}>* <{class_iri}> .
            FILTER(isIRI(?i))
            OPTIONAL {{ ?i <{RDFS_LABEL}> ?l }}
        }} GROUP BY ?i ORDER BY ?i LIMIT {limit} OFFSET {offset}"#
    );
    link_rows(store, &q, "i", url_prefix)
}

/// Number of distinct IRI subjects that use a property (blank-node subjects
/// are not listed, so they are not counted).
fn property_usage_count(store: &Store, property_iri: &str) -> usize {
    let q = format!(
        r#"SELECT (COUNT(DISTINCT ?s) AS ?n) WHERE {{
            ?s <{property_iri}> ?o .
            FILTER(isIRI(?s))
        }}"#
    );
    count_query(store, &q)
}

/// One page of the distinct subjects that use a property (its usage list for
/// a property view), ordered by IRI so pages are stable.
fn property_usages(
    store: &Store,
    property_iri: &str,
    url_prefix: &str,
    offset: usize,
    limit: usize,
) -> Vec<LinkRow> {
    let q = format!(
        r#"SELECT ?s (SAMPLE(?l) AS ?lab) WHERE {{
            ?s <{property_iri}> ?o .
            FILTER(isIRI(?s))
            OPTIONAL {{ ?s <{RDFS_LABEL}> ?l }}
        }} GROUP BY ?s ORDER BY ?s LIMIT {limit} OFFSET {offset}"#
    );
    link_rows(store, &q, "s", url_prefix)
}

/// A collapsible, server-paginated resource list (a class's instances or a
/// property's usages — issue #4). The template renders it as a `<details>`
/// block whose summary carries `total`, with `prev_href`/`next_href` page
/// links; no client-side script is involved.
#[derive(Serialize, Debug, PartialEq)]
struct ResourceList {
    /// The rows of the current page.
    rows: Vec<LinkRow>,
    /// Total number of rows across all pages.
    total: usize,
    /// Current page (1-based, clamped into `1..=pages`).
    page: usize,
    /// Number of pages (at least 1, so an empty list still has "page 1 of 1").
    pages: usize,
    /// 1-based index of the first / last row on this page (`0`/`0` when empty).
    first: usize,
    last: usize,
    prev_href: Option<String>,
    next_href: Option<String>,
    /// Whether the `<details>` starts expanded: the list is collapsed when the
    /// view is opened, and expanded when the user has asked for a page
    /// (`?page=N`), so following a page link lands on a visible list.
    open: bool,
}

/// Build the page `page` (1-based; `None` = page 1, collapsed) of a list with
/// `total` rows, `page_size` rows per page. `fetch(offset, limit)` loads the
/// rows of the chosen page; it is called exactly once, after the page has been
/// clamped, so a `?page=` beyond the end shows the last page rather than an
/// empty one (`Some(0)` is clamped to page 1 and, like any explicit page,
/// expanded — the route maps `?page=0` to `None` before it gets here). Page
/// links are `self_href` + `page=N` + `#fragment`.
fn paginate(
    total: usize,
    page: Option<u32>,
    page_size: usize,
    self_href: &str,
    fragment: &str,
    fetch: impl FnOnce(usize, usize) -> Vec<LinkRow>,
) -> ResourceList {
    let page_size = page_size.max(1);
    let pages = total.div_ceil(page_size).max(1);
    let current = (page.unwrap_or(1) as usize).clamp(1, pages);
    let offset = (current - 1) * page_size;
    let rows = if total == 0 {
        Vec::new()
    } else {
        fetch(offset, page_size)
    };
    let href = |n: usize| {
        let sep = if self_href.contains('?') { '&' } else { '?' };
        format!("{self_href}{sep}page={n}#{fragment}")
    };
    ResourceList {
        first: if rows.is_empty() { 0 } else { offset + 1 },
        last: if rows.is_empty() {
            0
        } else {
            offset + rows.len()
        },
        total,
        page: current,
        pages,
        prev_href: (current > 1).then(|| href(current - 1)),
        next_href: (current < pages).then(|| href(current + 1)),
        open: page.is_some(),
        rows,
    }
}

/// Extract the lexical value of a literal term, if the term is a literal.
fn literal_value(term: Option<&Term>) -> Option<String> {
    match term {
        Some(Term::Literal(lit)) => Some(lit.value().to_string()),
        _ => None,
    }
}

fn entity_not_found(state: &AppState, subject_iri: &str, format: &str) -> Response {
    // For any RDF representation, a plain-text 404 (no HTML body with the wrong
    // content type).
    if rdf_format_for(format).is_some() {
        return (
            StatusCode::NOT_FOUND,
            format!("No triples for <{subject_iri}>"),
        )
            .into_response();
    }
    let body = state
        .templates
        .get_template("entity_not_found.html")
        .and_then(|t| t.render(minijinja::context! { subject_iri => subject_iri }))
        .unwrap_or_else(|_| {
            format!(
                "<!DOCTYPE html><html><body><h1>404 Not Found</h1>\
                 <p>No triples for <code>{}</code> in the current release.</p></body></html>",
                subject_iri
            )
        });
    (
        StatusCode::NOT_FOUND,
        // Entity pages are generated HTML (the base.html chrome, no CDATA), so
        // text/html — the HTML5 parser handles base.html's void elements, which
        // are not XML-well-formed. (Only the curated doc is served xhtml+xml.)
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
        body,
    )
        .into_response()
}

/// Dereference the entity `<ENTITY_BASE>{id}` (the short `_entity/{id}` route).
/// A thin wrapper over the generic [`serve_resource`]; the entity route is kept
/// as the canonical, ergonomic form for our own `entity/` namespace.
#[allow(clippy::too_many_arguments)] // mirrors `serve_resource`
pub async fn serve_entity(
    state: &AppState,
    store: &Store,
    url_prefix: &str,
    id: &str,
    headers: &HeaderMap,
    principal: &Principal,
    is_admin: bool,
    page: Option<u32>,
) -> Response {
    let subject_iri = format!("{ENTITY_BASE}{id}");
    serve_resource(
        state,
        store,
        url_prefix,
        &subject_iri,
        headers,
        principal,
        is_admin,
        page,
    )
    .await
}

/// Serve a local view of an arbitrary resource `subject_iri` (the generic
/// `_view?iri=<encoded>` route — Epic G) in the granted dataset `store`.
/// Negotiates the representation from `Accept` exactly like the entity route;
/// the HTML view is the generalised per-resource page. `url_prefix` is the
/// dataset base used to build native (view→view) links, e.g.
/// `/mlips/_ds/mlips`.
#[allow(clippy::too_many_arguments)] // route-dispatch signature: request facts + `?page=`
pub async fn serve_resource(
    state: &AppState,
    store: &Store,
    url_prefix: &str,
    subject_iri: &str,
    headers: &HeaderMap,
    principal: &Principal,
    is_admin: bool,
    page: Option<u32>,
) -> Response {
    let format = negotiate_format(headers);
    let username = principal.username();

    // Validate the IRI with oxigraph before it is interpolated into any SPARQL
    // (`<{subject_iri}>`): a valid IRI cannot contain the `<`/`>`/whitespace
    // that would let arbitrary `?iri=` input break out of the term. Reject
    // rather than 404 so a malformed request is not mistaken for a missing one.
    if NamedNode::new(subject_iri).is_err() {
        return (StatusCode::BAD_REQUEST, "Malformed resource IRI").into_response();
    }

    let subject_iri = subject_iri.to_string();

    // Existence: at least one forward or reverse triple.
    let exists = matches!(
        sparql_query_union(store, &format!("ASK {{ <{subject_iri}> ?p ?o }}")),
        Ok(QueryResults::Boolean(true))
    ) || matches!(
        sparql_query_union(store, &format!("ASK {{ ?s ?p <{subject_iri}> }}")),
        Ok(QueryResults::Boolean(true))
    );
    if !exists {
        return entity_not_found(state, &subject_iri, format);
    }

    match rdf_format_for(format) {
        Some(rdf_format) => {
            // Concise Bounded Description: forward triples of the subject.
            let q = format!(
                r#"CONSTRUCT {{ <{subject_iri}> ?p ?o }} WHERE {{ <{subject_iri}> ?p ?o }}"#
            );
            let triples = match sparql_query_union(store, &q) {
                Ok(QueryResults::Graph(t)) => t,
                _ => return (StatusCode::INTERNAL_SERVER_ERROR, "Query error").into_response(),
            };
            let mut serializer = RdfSerializer::from_format(rdf_format).for_writer(Vec::new());
            for t in triples.flatten() {
                if serializer.serialize_triple(t.as_ref()).is_err() {
                    return (StatusCode::INTERNAL_SERVER_ERROR, "Serialize error").into_response();
                }
            }
            match serializer.finish() {
                Ok(buf) => (
                    StatusCode::OK,
                    [(header::CONTENT_TYPE, content_type_for(format))],
                    buf,
                )
                    .into_response(),
                Err(_) => (StatusCode::INTERNAL_SERVER_ERROR, "Finish error").into_response(),
            }
        }
        None => {
            // HTML view (default). Rewrite native hrefs against this dataset.
            let mut forward = forward_rows(store, &subject_iri);
            for r in &mut forward {
                if r.kind == "iri" {
                    r.target_href = native_href(&r.target_iri, url_prefix);
                }
            }
            let types = types_of(store, &subject_iri);
            let kind = resource_kind(&types);
            // On a class view the `rdf:type` back-links are the instance list
            // (collapsed and paginated below), so the table leaves them out.
            let mut reverse = reverse_rows(store, &subject_iri, kind == "class");
            for r in &mut reverse {
                if r.source_kind == "iri" {
                    r.source_href = native_href(&r.source_iri, url_prefix);
                }
            }
            let label = lookup_label(store, &subject_iri);

            // Self permalink (the concon-native view URL: `_entity/{id}` for
            // an entity, `_view?iri=…` for any other resource); also the base
            // for the "Other formats" content-negotiated fetches and for the
            // list page links.
            let self_href = native_href(&subject_iri, url_prefix);

            // Per-kind content (G2): a class lists its (subclass-aware)
            // instances; a property lists the subjects that use it. Both are
            // collapsed and paginated (issue #4); `?page=` selects the page.
            let instances = (kind == "class").then(|| {
                paginate(
                    class_instance_count(store, &subject_iri),
                    page,
                    RESOURCE_LIST_PAGE_SIZE,
                    &self_href,
                    "instances",
                    |offset, limit| {
                        class_instances(store, &subject_iri, url_prefix, offset, limit)
                    },
                )
            });
            let usages = (kind == "property").then(|| {
                paginate(
                    property_usage_count(store, &subject_iri),
                    page,
                    RESOURCE_LIST_PAGE_SIZE,
                    &self_href,
                    "usages",
                    |offset, limit| {
                        property_usages(store, &subject_iri, url_prefix, offset, limit)
                    },
                )
            });

            // Epic H — annotations. Notes are readable by anyone who can read
            // the view; the add-note form is shown to any logged-in user, on
            // every resource/term view (the POST routes handle both
            // `_entity/{id}` and `_view?iri=`). The form posts to `self_href`.
            let viewer = Viewer::new(principal.user_iri(), is_admin);
            let annotations =
                annotations_of(store, &state.store_manager.system, &subject_iri, &viewer);
            let can_annotate = principal.is_logged_in();

            // Breadcrumb (Home / <team> / <dataset> / <entity>), same parts as
            // the ontology-doc chrome; the entity itself is the <h1> text.
            let (team_href, team_label, dataset_label) = ontology::breadcrumb_parts(url_prefix);

            let tmpl = match state.templates.get_template("entity.html") {
                Ok(t) => t,
                Err(_) => {
                    return (StatusCode::INTERNAL_SERVER_ERROR, "Template missing").into_response();
                }
            };
            let html = match tmpl.render(minijinja::context! {
                subject_iri => &subject_iri,
                subject_short => short_form(&subject_iri),
                subject_local => local_name(&subject_iri),
                self_href => &self_href,
                // "↗ canonical URL": the subject's own canonical IRI (Epic G3).
                // For a term this resolves to its defining authority (our doc,
                // or schema.org, …); for an entity, to itself.
                defined_at => &subject_iri,
                team_href => team_href,
                team_label => team_label,
                dataset_label => dataset_label,
                label => label,
                kind => kind,
                types => &types,
                forward => &forward,
                reverse => &reverse,
                forward_count => forward.len(),
                reverse_count => reverse.len(),
                instances => &instances,
                usages => &usages,
                annotations => &annotations,
                annotation_count => annotations.len(),
                can_annotate => can_annotate,
                // Dataset base for the client-side graph explorer (Epic J):
                // it derives `_sparql` from this and centres on `subject_iri`.
                dataset_base => url_prefix,
                username => username,
                is_admin => is_admin,
            }) {
                Ok(s) => s,
                Err(e) => {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("Render error: {e}"),
                    )
                        .into_response();
                }
            };
            (
                StatusCode::OK,
                // Entity pages are generated HTML (the base.html chrome, no CDATA), so
        // text/html — the HTML5 parser handles base.html's void elements, which
        // are not XML-well-formed. (Only the curated doc is served xhtml+xml.)
        [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                html,
            )
                .into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::TEST_BASE_URL;

    /// The IRI of the test user `name` in `system`, created on first use.
    /// Notes name their author by IRI (issue #18), so every test author is a
    /// real account of the system store.
    fn user(system: &Store, name: &str) -> String {
        match auth::user_by_username(system, name) {
            Some(u) => u.iri,
            None => auth::create_user(system, TEST_BASE_URL, name, "pw", None, None)
                .unwrap()
                .into_string(),
        }
    }

    /// A logged-in principal for `name`, or anonymous for `None`.
    fn who(system: &Store, name: Option<&str>) -> Principal {
        match name {
            Some(n) => Principal::user(&user(system, n), n),
            None => Principal::Anonymous,
        }
    }

    /// The notes on `subject` as `viewer` (a username, or `None` for an
    /// anonymous visitor) sees them.
    fn notes(
        store: &Store,
        system: &Store,
        subject: &str,
        viewer: Option<&str>,
    ) -> Vec<AnnotationRow> {
        let iri = viewer.map(|n| user(system, n));
        annotations_of(store, system, subject, &Viewer::new(iri.as_deref(), false))
    }

    /// The notes as a root admin sees them: usernames are visible.
    fn notes_as_admin(store: &Store, system: &Store, subject: &str) -> Vec<AnnotationRow> {
        annotations_of(store, system, subject, &Viewer::new(None, true))
    }

    #[test]
    fn test_short_form() {
        assert_eq!(short_form("https://w3id.org/mlips#MLIPMethod"), "mlips:MLIPMethod");
        assert_eq!(
            short_form("https://w3id.org/mlips/entity/kumar2025"),
            "entity:kumar2025"
        );
        assert_eq!(short_form("https://example.org/x"), "https://example.org/x");
    }

    #[test]
    fn test_local_name() {
        assert_eq!(local_name("https://w3id.org/mlips#MLIPMethod"), "MLIPMethod");
        assert_eq!(local_name("https://w3id.org/mlips/entity/kumar2025"), "kumar2025");
    }

    #[test]
    fn test_native_href() {
        // Entities keep the short `_entity/{id}` dereference URL.
        assert_eq!(
            native_href("https://w3id.org/mlips/entity/kumar2025", "/mlips/_ds/mlips"),
            "/mlips/_ds/mlips/_entity/kumar2025"
        );
        // A local domain term now routes to its generic resource view (Epic G),
        // keeping navigation inside concon (view→view).
        assert_eq!(
            native_href("https://w3id.org/mlips#MLIPMethod", "/mlips/_ds/mlips"),
            "/mlips/_ds/mlips/_view?iri=https%3A%2F%2Fw3id.org%2Fmlips%23MLIPMethod"
        );
        // An external *domain* vocab term also earns a local view.
        assert_eq!(
            native_href("https://schema.org/ScholarlyArticle", "/mlips/_ds/mlips"),
            "/mlips/_ds/mlips/_view?iri=https%3A%2F%2Fschema.org%2FScholarlyArticle"
        );
        // Structural built-ins do NOT — they resolve to their own spec.
        assert_eq!(
            native_href("http://www.w3.org/2002/07/owl#Class", "/mlips/_ds/mlips"),
            "http://www.w3.org/2002/07/owl#Class"
        );
        assert_eq!(
            native_href("http://www.w3.org/2001/XMLSchema#string", "/mlips/_ds/mlips"),
            "http://www.w3.org/2001/XMLSchema#string"
        );
    }

    #[test]
    fn test_earns_local_view() {
        assert!(earns_local_view("https://w3id.org/mlips#MLIPMethod"));
        assert!(earns_local_view("https://schema.org/ScholarlyArticle"));
        assert!(earns_local_view("http://www.w3.org/ns/prov#Entity"));
        assert!(earns_local_view("https://purls.helmholtz-metadaten.de/cmso/Sample"));
        // Built-ins and annotation vocabs are excluded.
        assert!(!earns_local_view("http://www.w3.org/2002/07/owl#Class"));
        assert!(!earns_local_view("http://www.w3.org/2000/01/rdf-schema#label"));
        assert!(!earns_local_view("http://www.w3.org/2001/XMLSchema#string"));
        assert!(!earns_local_view("http://purl.org/dc/terms/title"));
    }

    #[test]
    fn test_literal_annotation() {
        assert_eq!(literal_annotation(Some("en"), XSD_STRING), "@en");
        assert_eq!(literal_annotation(None, XSD_STRING), "");
        assert_eq!(
            literal_annotation(None, "http://www.w3.org/2001/XMLSchema#integer"),
            "^^xsd:integer"
        );
    }

    /// A term with several `rdfs:label`s (here a plain copy and an `@en` copy
    /// of the same text, as seen on `mlips:numLayers`) must not duplicate the
    /// property row in the entity view. Regression for the doubled
    /// "for hyperparameter / number of layers" row.
    #[test]
    fn forward_rows_dedups_multi_labelled_object() {
        let store = Store::new().unwrap();
        let ttl = r#"@prefix mlips: <https://w3id.org/mlips#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
<https://w3id.org/mlips/entity/s> mlips:forHyperparameter mlips:numLayers .
mlips:numLayers rdfs:label "number of layers" ;
                rdfs:label "number of layers"@en ."#;
        store
            .load_from_reader(RdfFormat::Turtle, ttl.as_bytes())
            .unwrap();
        let rows = forward_rows(&store, "https://w3id.org/mlips/entity/s");
        let hp: Vec<_> = rows
            .iter()
            .filter(|r| r.predicate_iri == "https://w3id.org/mlips#forHyperparameter")
            .collect();
        assert_eq!(hp.len(), 1, "multi-labelled object duplicated the property row");
        assert_eq!(hp[0].target_label.as_deref(), Some("number of layers"));
    }

    /// G2 per-kind content: a class view lists its subclass-aware instances
    /// (deduped, native hrefs), a property view lists its usage subjects, and
    /// resource_kind classifies from the rdf:type set.
    #[test]
    fn class_instances_and_property_usages() {
        let store = Store::new().unwrap();
        let ttl = r#"@prefix mlips: <https://w3id.org/mlips#> .
@prefix owl: <http://www.w3.org/2002/07/owl#> .
@prefix rdf: <http://www.w3.org/1999/02/22-rdf-syntax-ns#> .
@prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .
mlips:Method a owl:Class .
mlips:MLMethod a owl:Class ; rdfs:subClassOf mlips:Method .
mlips:usesFramework a owl:ObjectProperty .
<https://w3id.org/mlips/entity/a> a mlips:Method ; mlips:usesFramework <https://w3id.org/mlips/entity/tf> .
<https://w3id.org/mlips/entity/b> a mlips:MLMethod ; rdfs:label "B" ; rdfs:label "B"@en .
<https://w3id.org/mlips/entity/c> a mlips:Method ; mlips:usesFramework <https://w3id.org/mlips/entity/tf> .
[] a mlips:Method ; mlips:usesFramework <https://w3id.org/mlips/entity/tf> ."#;
        store
            .load_from_reader(RdfFormat::Turtle, ttl.as_bytes())
            .unwrap();
        let prefix = "/mlips/_ds/mlips";

        // Subclass-aware: a, b (via MLMethod ⊑ Method), c — three distinct, and
        // the multi-labelled b appears once (dedup), with a native _entity href.
        // The count query agrees with the list (same subclass-aware pattern,
        // DISTINCT so the double label does not double-count b; the blank-node
        // instance is neither listed nor counted).
        assert_eq!(
            class_instance_count(&store, "https://w3id.org/mlips#Method"),
            3
        );
        assert_eq!(
            class_instance_count(&store, "https://w3id.org/mlips#MLMethod"),
            1
        );
        let instances = class_instances(&store, "https://w3id.org/mlips#Method", prefix, 0, 50);
        assert_eq!(
            instances.len(),
            3,
            "expected 3 distinct instances (b not doubled)"
        );
        let b = instances
            .iter()
            .find(|r| r.iri.ends_with("/b"))
            .expect("instance b present");
        assert_eq!(b.label.as_deref(), Some("B"));
        assert_eq!(b.href, "/mlips/_ds/mlips/_entity/b");

        // Property usage: a and c use usesFramework → two distinct subjects.
        assert_eq!(
            property_usage_count(&store, "https://w3id.org/mlips#usesFramework"),
            2
        );
        let usages = property_usages(
            &store,
            "https://w3id.org/mlips#usesFramework",
            prefix,
            0,
            50,
        );
        assert_eq!(usages.len(), 2);

        // Paging slices (issue #4): ordered by IRI (a, b, c), offset/limit
        // select a stable window, and an offset past the end is empty.
        let ids = |rows: &[LinkRow]| -> Vec<String> {
            rows.iter()
                .map(|r| r.iri.rsplit('/').next().unwrap().to_string())
                .collect()
        };
        assert_eq!(ids(&instances), ["a", "b", "c"]);
        let page2 = class_instances(&store, "https://w3id.org/mlips#Method", prefix, 2, 2);
        assert_eq!(ids(&page2), ["c"]);
        assert_eq!(
            ids(&class_instances(
                &store,
                "https://w3id.org/mlips#Method",
                prefix,
                1,
                1
            )),
            ["b"]
        );
        assert!(class_instances(&store, "https://w3id.org/mlips#Method", prefix, 3, 2).is_empty());
        let u2 = property_usages(&store, "https://w3id.org/mlips#usesFramework", prefix, 1, 5);
        assert_eq!(ids(&u2), ["c"]);

        // "Referenced by" on a class: the rdf:type back-links (a, c, and the
        // blank node) are the instance list, so a class view drops them and
        // keeps the other reverse links (MLMethod ⊑ Method).
        let all = reverse_rows(&store, "https://w3id.org/mlips#Method", false);
        assert_eq!(all.len(), 4, "{all:?}");
        let non_type = reverse_rows(&store, "https://w3id.org/mlips#Method", true);
        assert_eq!(non_type.len(), 1, "{non_type:?}");
        assert_eq!(non_type[0].predicate_iri, RDFS_SUBCLASS_OF);
        assert!(non_type[0].source_iri.ends_with("#MLMethod"));

        // Kind classification.
        assert_eq!(resource_kind(&types_of(&store, "https://w3id.org/mlips#Method")), "class");
        assert_eq!(
            resource_kind(&types_of(&store, "https://w3id.org/mlips#usesFramework")),
            "property"
        );
        assert_eq!(
            resource_kind(&types_of(&store, "https://w3id.org/mlips/entity/a")),
            "individual"
        );
    }

    /// Epic H: the annotation INSERT actually writes to the annotations graph
    /// and reads back via annotations_of — validates NOW()/STRUUID()/GRAPH
    /// against oxigraph, and that a note with quotes/newlines is stored intact
    /// (escaping did not corrupt or break out of the literal).
    #[test]
    fn annotation_insert_and_read_roundtrip() {
        let store = Store::new().unwrap();
        let sys = Store::new().unwrap();
        let entity = "https://w3id.org/mlips/entity/kumar2025";
        let note = "great work!\nsays \"me\" — needs \\escaping";
        let upd = build_annotation_insert(entity, note, &user(&sys, "alice"), &mint_note_id());
        sparql_update(&store, &upd).expect("annotation insert");

        let rows = notes(&store, &sys, entity, None);
        assert_eq!(rows.len(), 1, "one note should be stored and read back");
        assert_eq!(
            rows[0].body, note,
            "note text preserved through escape/store"
        );
        // The author is stored by IRI; an anonymous visitor sees a neutral
        // label linking to the user's page, a root admin the username.
        let alice = user(&sys, "alice");
        assert!(rows[0].creator.starts_with("user "), "{}", rows[0].creator);
        assert!(!rows[0].creator.contains("alice"));
        assert_eq!(rows[0].creator_href, auth::user_page_path(&alice));
        assert!(!rows[0].creator_deleted);
        assert_eq!(notes_as_admin(&store, &sys, entity)[0].creator, "alice");
        assert_eq!(
            notes(&store, &sys, entity, Some("alice"))[0].creator,
            "alice"
        );
        assert!(!rows[0].created.is_empty(), "NOW() stamped a created time");
        // The anchor comes from the STRUUID-minted annotation IRI, and the
        // body is also served as rendered Markdown (newline → <br>, quotes
        // intact, nothing script-like).
        assert!(rows[0].anchor.starts_with("note-"), "{}", rows[0].anchor);
        assert!(rows[0].anchor.len() > "note-".len(), "{}", rows[0].anchor);
        let html = &rows[0].body_html;
        assert!(html.contains("great work!<br />"), "{html}");
        assert!(html.contains("says \"me\""), "{html}");

        // Targets are isolated: a different entity has no notes.
        assert!(notes(&store, &sys, "https://w3id.org/mlips/entity/other", None).is_empty());
    }

    /// Epic H-ext: annotations round-trip for a non-entity (term/class) IRI
    /// too — the same INSERT/read path works for any resource view, not only
    /// `entity/` subjects.
    #[test]
    fn annotation_roundtrip_on_a_term_iri() {
        let store = Store::new().unwrap();
        let sys = Store::new().unwrap();
        let term = "https://w3id.org/mlips#Hyperparameter";
        sparql_update(
            &store,
            &build_annotation_insert(
                term,
                "a note on a class",
                &user(&sys, "bob"),
                &mint_note_id(),
            ),
        )
        .expect("insert on term");
        let rows = notes_as_admin(&store, &sys, term);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].body, "a note on a class");
        assert_eq!(rows[0].creator, "bob");
    }

    /// Markdown in a stored note is rendered (link + code) and sanitised
    /// (script dropped) on read-back; the raw source is kept as-is.
    #[test]
    fn annotation_markdown_is_rendered_and_sanitised() {
        let store = Store::new().unwrap();
        let sys = Store::new().unwrap();
        let term = "https://w3id.org/mlips#Method";
        let note = "see [the paper](https://example.org/p) and `run()` <script>alert(1)</script>";
        sparql_update(
            &store,
            &build_annotation_insert(term, note, &user(&sys, "bob"), &mint_note_id()),
        )
        .expect("insert");
        let rows = notes(&store, &sys, term, None);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].body, note, "raw Markdown source is stored untouched");
        let html = &rows[0].body_html;
        assert!(html.contains(r#"<a href="https://example.org/p""#), "{html}");
        assert!(html.contains("<code>run()</code>"), "{html}");
        assert!(!html.contains("<script"), "{html}");
        assert!(html.contains("&lt;script&gt;alert(1)"), "{html}");
    }

    /// The add-note POST refuses a note over `MAX_NOTE_BYTES` with 413 and
    /// stores nothing; a note exactly at the cap is accepted.
    #[tokio::test]
    async fn oversized_note_is_rejected_before_storing() {
        use crate::markdown::MAX_NOTE_BYTES;
        let state = AppState::new().unwrap();
        state.store_manager.create_dataset("t/d").unwrap();
        let store = state.store_manager.get_dataset("t/d").unwrap();
        let sys = state.store_manager.system.clone();
        let subject = "https://w3id.org/mlips#Method";
        let too_long = "x".repeat(MAX_NOTE_BYTES + 1);
        let resp = add_annotation_iri(
            &state,
            &store,
            "/t/_ds/d",
            subject,
            &who(&state.store_manager.system, Some("alice")),
            &too_long,
            NoteReply::Redirect,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(
            notes(&store, &sys, subject, None).is_empty(),
            "nothing stored"
        );

        let at_cap = "y".repeat(MAX_NOTE_BYTES);
        let resp = add_annotation_iri(
            &state,
            &store,
            "/t/_ds/d",
            subject,
            &who(&state.store_manager.system, Some("alice")),
            &at_cap,
            NoteReply::Redirect,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(notes(&store, &sys, subject, None).len(), 1);
    }

    #[test]
    fn annotation_anchor_is_fragment_safe() {
        assert_eq!(
            annotation_anchor("https://w3id.org/mlips/annotation/0b1c-2d3e", 7),
            "note-0b1c-2d3e"
        );
        // Unsafe or missing local part → positional fallback.
        assert_eq!(annotation_anchor("https://x/annotation/a b", 3), "note-3");
        assert_eq!(annotation_anchor("https://x/annotation/\"><x", 4), "note-4");
        assert_eq!(annotation_anchor("", 5), "note-5");
    }

    #[test]
    fn escape_sparql_literal_neutralizes_quotes() {
        assert_eq!(escape_sparql_literal(r#"a"b\c"#), r#"a\"b\\c"#);
        assert_eq!(escape_sparql_literal("line1\nline2"), "line1\\nline2");
    }

    #[test]
    fn test_negotiate_format() {
        let mut h = HeaderMap::new();
        h.insert(header::ACCEPT, "text/turtle".parse().unwrap());
        assert_eq!(negotiate_format(&h), "ttl");
        h.insert(header::ACCEPT, "application/rdf+xml".parse().unwrap());
        assert_eq!(negotiate_format(&h), "owl");
        h.insert(header::ACCEPT, "application/n-triples".parse().unwrap());
        assert_eq!(negotiate_format(&h), "nt");
        h.insert(header::ACCEPT, "application/ld+json".parse().unwrap());
        assert_eq!(negotiate_format(&h), "jsonld");
        // q-values / parameters are stripped; first recognized type wins.
        h.insert(
            header::ACCEPT,
            "application/ld+json;q=0.9, text/turtle".parse().unwrap(),
        );
        assert_eq!(negotiate_format(&h), "jsonld");
        h.insert(
            header::ACCEPT,
            "text/html,application/xhtml+xml".parse().unwrap(),
        );
        assert_eq!(negotiate_format(&h), "xhtml");
        // Unknown / missing → default xhtml.
        assert_eq!(negotiate_format(&HeaderMap::new()), "xhtml");
    }

    /// Every negotiated RDF format must actually serialize a triple at runtime
    /// (not just resolve) — guards the JSON-LD/N-Triples codecs end-to-end so a
    /// serialize failure can't surface only in production.
    #[test]
    fn rdf_formats_serialize_a_triple() {
        use oxigraph::io::RdfSerializer;
        use oxigraph::model::{LiteralRef, NamedNodeRef, TripleRef};
        let s = NamedNodeRef::new("https://w3id.org/mlips/entity/x").unwrap();
        let p = NamedNodeRef::new("https://w3id.org/mlips#settingValue").unwrap();
        let o = LiteralRef::new_simple_literal("4");
        let triple = TripleRef::new(s, p, o);
        for code in ["ttl", "owl", "nt", "jsonld"] {
            let fmt = rdf_format_for(code).unwrap();
            let mut ser = RdfSerializer::from_format(fmt).for_writer(Vec::new());
            ser.serialize_triple(triple).unwrap();
            let buf = ser.finish().unwrap();
            assert!(!buf.is_empty(), "{code} serialized to empty output");
        }
    }

    #[test]
    fn test_rdf_format_for() {
        use oxigraph::io::RdfFormat;
        assert_eq!(rdf_format_for("ttl"), Some(RdfFormat::Turtle));
        assert_eq!(rdf_format_for("owl"), Some(RdfFormat::RdfXml));
        assert_eq!(rdf_format_for("nt"), Some(RdfFormat::NTriples));
        // JSON-LD resolves (codec present) and round-trips its media type.
        let jsonld = rdf_format_for("jsonld").expect("jsonld supported");
        assert_eq!(jsonld.media_type(), "application/ld+json");
        // Non-RDF codes map to None (→ HTML/doc path).
        assert_eq!(rdf_format_for("xhtml"), None);
        assert_eq!(rdf_format_for("nonsense"), None);
        // content_type_for stays consistent with the new codes.
        assert_eq!(
            content_type_for("nt"),
            "application/n-triples; charset=utf-8"
        );
        assert_eq!(
            content_type_for("jsonld"),
            "application/ld+json; charset=utf-8"
        );
    }

    /// The `<details id="{id}">…</details>` block of a rendered entity view
    /// (the list under test), so row assertions are not confused by the same
    /// labels appearing in the "Referenced by" table.
    fn list_block(body: &str, id: &str) -> String {
        let start = body
            .find(&format!(r#"<details id="{id}""#))
            .unwrap_or_else(|| panic!("no <details id={id}> in:\n{body}"));
        let end = body[start..]
            .find("</details>")
            .expect("closing </details>");
        body[start..start + end].to_string()
    }

    fn fake_rows(offset: usize, limit: usize) -> Vec<LinkRow> {
        (offset..offset + limit)
            .map(|i| LinkRow {
                iri: format!("https://x/{i}"),
                href: format!("/x/{i}"),
                display: format!("x:{i}"),
                label: None,
            })
            .collect()
    }

    /// Issue #4 paging boundaries: page clamping, first/last indices, prev/next
    /// links, and the collapsed-by-default rule (`open` only with `?page=`).
    #[test]
    fn paginate_boundaries() {
        // `fetch` receives the clamped window and is told the page size.
        let calls = std::cell::Cell::new(0);
        let fetch = |offset: usize, limit: usize| {
            calls.set(calls.get() + 1);
            fake_rows(offset, limit.min(7usize.saturating_sub(offset)))
        };

        // Empty list: one page, no rows, no links, collapsed, fetch not called.
        let l = paginate(0, None, 3, "/d/_entity/C", "instances", fetch);
        assert_eq!(calls.get(), 0);
        assert_eq!((l.total, l.page, l.pages, l.first, l.last), (0, 1, 1, 0, 0));
        assert!(l.rows.is_empty() && l.prev_href.is_none() && l.next_href.is_none());
        assert!(!l.open, "collapsed when no page was requested");

        // 7 rows, page size 3 → 3 pages. Page 1 (implicit): rows 1–3, next only.
        let l = paginate(7, None, 3, "/d/_entity/C", "instances", fetch);
        assert_eq!((l.page, l.pages, l.first, l.last), (1, 3, 1, 3));
        assert_eq!(l.rows.len(), 3);
        assert_eq!(l.prev_href, None);
        assert_eq!(
            l.next_href.as_deref(),
            Some("/d/_entity/C?page=2#instances")
        );
        assert!(!l.open);

        // Explicit page 1: same page, but expanded.
        let l = paginate(7, Some(1), 3, "/d/_entity/C", "instances", fetch);
        assert_eq!((l.page, l.first, l.last), (1, 1, 3));
        assert!(l.open, "expanded when a page was requested");

        // Middle page: both links.
        let l = paginate(7, Some(2), 3, "/d/_entity/C", "instances", fetch);
        assert_eq!((l.first, l.last), (4, 6));
        assert_eq!(
            l.prev_href.as_deref(),
            Some("/d/_entity/C?page=1#instances")
        );
        assert_eq!(
            l.next_href.as_deref(),
            Some("/d/_entity/C?page=3#instances")
        );

        // Last (partial) page: one row, prev only.
        let l = paginate(7, Some(3), 3, "/d/_entity/C", "instances", fetch);
        assert_eq!((l.first, l.last), (7, 7));
        assert_eq!(l.rows.len(), 1);
        assert!(l.prev_href.is_some() && l.next_href.is_none());

        // Out of range clamps: 0 → 1, 99 → last page (never an empty page).
        let l = paginate(7, Some(0), 3, "/d/_entity/C", "instances", fetch);
        assert_eq!((l.page, l.first), (1, 1));
        let l = paginate(7, Some(99), 3, "/d/_entity/C", "instances", fetch);
        assert_eq!((l.page, l.first, l.last), (3, 7, 7));
        assert!(l.open);

        // Exact multiple: 6 rows / 3 → 2 pages, page 2 is full and last.
        let l = paginate(6, Some(2), 3, "/d/_entity/C", "instances", fetch);
        assert_eq!((l.pages, l.first, l.last), (2, 4, 6));
        assert!(l.next_href.is_none());

        // A `_view?iri=…` self href already has a query string → `&page=`.
        let l = paginate(
            7,
            Some(1),
            3,
            "/d/_view?iri=https%3A%2F%2Fx%23C",
            "usages",
            fetch,
        );
        assert_eq!(
            l.next_href.as_deref(),
            Some("/d/_view?iri=https%3A%2F%2Fx%23C&page=2#usages")
        );

        // A zero page size cannot divide by zero: it is treated as 1.
        let l = paginate(2, None, 0, "/d/_entity/C", "instances", fetch);
        assert_eq!((l.pages, l.rows.len()), (2, 1));
    }

    /// Issue #4 end to end: the class view serves the instance list collapsed
    /// (no `open`), with the total in the summary; `?page=N` expands it and
    /// pages through the rows at `RESOURCE_LIST_PAGE_SIZE`; a page past the end
    /// clamps to the last page; an individual's `_entity` view is unaffected.
    #[tokio::test]
    async fn class_view_instances_collapsed_and_paginated() {
        use crate::routes::create_router;
        use axum_test::TestServer;

        let state = AppState::new().unwrap();
        state.store_manager.create_dataset("root/pub").unwrap();
        state
            .store_manager
            .insert_dataset_metadata("root/pub")
            .unwrap();
        let store = state.store_manager.get_dataset("root/pub").unwrap();
        let n = RESOURCE_LIST_PAGE_SIZE + 1;
        let mut ttl = String::from(
            "@prefix mlips: <https://w3id.org/mlips#> .\n\
             @prefix owl: <http://www.w3.org/2002/07/owl#> .\n\
             @prefix rdfs: <http://www.w3.org/2000/01/rdf-schema#> .\n\
             mlips:Method a owl:Class .\n\
             mlips:MLMethod a owl:Class ; rdfs:subClassOf mlips:Method .\n\
             mlips:Empty a owl:Class .\n\
             mlips:usesFramework a owl:ObjectProperty .\n\
             [] a mlips:Method ; rdfs:label \"Anon\" ; mlips:usesFramework <https://w3id.org/mlips/entity/tf> .\n",
        );
        for i in 0..n {
            // Zero-padded ids so IRI order == numeric order; the last one is an
            // instance via the subclass, to keep the count subclass-aware.
            let cls = if i == n - 1 {
                "mlips:MLMethod"
            } else {
                "mlips:Method"
            };
            ttl.push_str(&format!(
                "<https://w3id.org/mlips/entity/i{i:03}> a {cls} ; rdfs:label \"Inst {i:03}\" ; \
                 mlips:usesFramework <https://w3id.org/mlips/entity/tf> .\n"
            ));
        }
        store
            .load_from_reader(RdfFormat::Turtle, ttl.as_bytes())
            .unwrap();
        drop(store);

        let server = TestServer::new(create_router(state));
        let class_iri = "https://w3id.org/mlips#Method";
        let get = |page: Option<&str>, iri: &str| {
            let mut req = server.get("/_ds/pub/_view").add_query_param("iri", iri);
            if let Some(p) = page {
                req = req.add_query_param("page", p);
            }
            req
        };

        // Collapsed by default: a <details> without `open`, total in summary,
        // first page of rows present, next link but no previous. The blank-node
        // instance is neither counted nor listed. The "Referenced by" table no
        // longer repeats the instances (their rdf:type back-links), so the
        // labels of the instances appear only inside the list.
        let r = get(None, class_iri).await;
        r.assert_status_ok();
        let body = r.text();
        assert_eq!(
            body.matches("Inst 000").count(),
            1,
            "instance only in the list"
        );
        assert!(!body.contains("Anon"), "blank-node instance not rendered");
        assert!(
            body.contains("Referenced by (1)"),
            "only the subclass back-link remains"
        );
        let list = list_block(&body, "instances");
        assert!(
            list.starts_with(r#"<details id="instances" class="resource-list-box">"#),
            "collapsed (no `open`): {list}"
        );
        assert!(
            list.contains(&format!("Instances ({n})")),
            "total in summary"
        );
        assert!(
            list.contains("Inst 000") && list.contains("Inst 049"),
            "first page rows: {list}"
        );
        assert!(
            !list.contains("Inst 050"),
            "row beyond the page not on page 1"
        );
        assert!(
            list.contains(&format!("Showing 1–{} of {n} instances", n - 1)),
            "{list}"
        );
        assert!(list.contains(r#"rel="next""#) && !list.contains(r#"rel="prev""#));
        assert!(
            list.contains("page=2#instances"),
            "next link points at page 2"
        );

        // Page 2: expanded, the one remaining row, previous link only.
        let r = get(Some("2"), class_iri).await;
        r.assert_status_ok();
        let list = list_block(&r.text(), "instances");
        assert!(
            list.starts_with(r#"<details id="instances" class="resource-list-box" open="">"#),
            "expanded: {list}"
        );
        assert!(
            list.contains("Inst 050") && !list.contains("Inst 049"),
            "{list}"
        );
        assert!(
            list.contains(&format!("Showing {n}–{n} of {n} instances")),
            "{list}"
        );
        assert!(list.contains("Page 2 of 2"));
        assert!(list.contains(r#"rel="prev""#) && !list.contains(r#"rel="next""#));

        // Past the end clamps to the last page (expanded), including a number
        // beyond u32; garbage and `0` mean "no page" (page 1, collapsed).
        for huge in ["99", "99999999999", "18446744073709551615"] {
            let r = get(Some(huge), class_iri).await;
            r.assert_status_ok();
            let list = list_block(&r.text(), "instances");
            assert!(
                list.contains("Page 2 of 2") && list.contains(" open=\"\""),
                "{huge}: {list}"
            );
        }
        for junk in ["x", "0", "-1", "1.5", "99999999999999999999999"] {
            let r = get(Some(junk), class_iri).await;
            r.assert_status_ok();
            let list = list_block(&r.text(), "instances");
            assert!(
                list.contains("Inst 000") && !list.contains(r#"resource-list-box" open"#),
                "{junk}: {list}"
            );
        }

        // The property view gets the same treatment, under its own fragment id.
        let r = get(None, "https://w3id.org/mlips#usesFramework").await;
        r.assert_status_ok();
        let list = list_block(&r.text(), "usages");
        assert!(list.starts_with(r#"<details id="usages" class="resource-list-box">"#));
        assert!(
            list.contains(&format!("Used by ({n})")),
            "bnode subject not counted: {list}"
        );
        assert!(list.contains("page=2#usages"));
        let r = get(Some("2"), "https://w3id.org/mlips#usesFramework").await;
        let list = list_block(&r.text(), "usages");
        assert!(
            list.contains(&format!("Showing {n}–{n} of {n} subjects")),
            "{list}"
        );

        // A class without instances: a collapsed, empty list with a zero count.
        let r = get(None, "https://w3id.org/mlips#Empty").await;
        r.assert_status_ok();
        let list = list_block(&r.text(), "instances");
        assert!(list.starts_with(r#"<details id="instances" class="resource-list-box">"#));
        assert!(list.contains("Instances (0)"), "{list}");
        assert!(list.contains("No instances in this dataset."));
        assert!(!list.contains("pager"), "no pager on an empty list");

        // A single-page list (the subclass has one direct instance) shows its
        // range but no page position / links.
        let r = get(None, "https://w3id.org/mlips#MLMethod").await;
        r.assert_status_ok();
        let list = list_block(&r.text(), "instances");
        assert!(
            list.contains("Instances (1)") && list.contains("Inst 050"),
            "{list}"
        );
        assert!(list.contains("Showing 1–1 of 1 instances"));
        assert!(!list.contains("pager-pos") && !list.contains("rel="));

        // An individual's `_entity` view has neither list and still works.
        let r = server.get("/_ds/pub/_entity/i000").await;
        r.assert_status_ok();
        let body = r.text();
        assert!(
            !body.contains("<details id="),
            "no instance/usage list on an individual"
        );
        assert!(body.contains("Inst 000"));
    }

    // ---- Issue #2: editing and deleting one's own notes ----

    /// A dataset `t/d` holding one note by `author` on `subject`; returns
    /// the state and the note's id.
    fn state_with_note(subject: &str, author: &str, text: &str) -> (AppState, String) {
        let state = AppState::new().unwrap();
        state.store_manager.create_dataset("t/d").unwrap();
        let store = state.store_manager.get_dataset("t/d").unwrap();
        let sys = state.store_manager.system.clone();
        sparql_update(
            &store,
            &build_annotation_insert(subject, text, &user(&sys, author), &mint_note_id()),
        )
        .expect("insert");
        let rows = notes(&store, &sys, subject, None);
        assert_eq!(rows.len(), 1);
        let id = rows[0].id.clone();
        assert!(is_uuid(&id), "STRUUID-minted id: {id}");
        (state, id)
    }

    /// Number of quads in the annotations graph whose subject is the note
    /// `id` (0 once it is deleted).
    fn note_quad_count(store: &Store, id: &str) -> usize {
        let iri = NamedNode::new(format!("{ANNOTATION_BASE}{id}")).unwrap();
        let graph = NamedNode::new(ANNOTATIONS_GRAPH).unwrap();
        store
            .quads_for_pattern(
                Some(iri.as_ref().into()),
                None,
                None,
                Some(graph.as_ref().into()),
            )
            .count()
    }

    #[test]
    fn uuid_shape_is_checked_strictly() {
        assert!(is_uuid("0b1c2d3e-4f50-4617-8899-aabbccddeeff"));
        assert!(!is_uuid("0B1C2D3E-4F50-4617-8899-AABBCCDDEEFF")); // canonical form only
        assert!(!is_uuid(""));
        assert!(!is_uuid("0b1c2d3e-4f50-4617-8899-aabbccddeef")); // short
        assert!(!is_uuid("0b1c2d3e-4f50-4617-8899-aabbccddeefg")); // non-hex
        assert!(!is_uuid("0b1c2d3e4f5046178899aabbccddeeff")); // no dashes
        assert!(!is_uuid("../x>")); // nothing IRI-breaking gets through
        assert_eq!(
            annotation_iri_from_id("0b1c2d3e-4f50-4617-8899-aabbccddeeff").as_deref(),
            Some("https://w3id.org/mlips/annotation/0b1c2d3e-4f50-4617-8899-aabbccddeeff")
        );
        assert!(annotation_iri_from_id("x> . <y").is_none());
    }

    /// The author edits: the text and its rendering change, `dcterms:modified`
    /// appears, and created/creator/IRI/anchor stay as they were. The viewer
    /// flag `editable` is true only for the author.
    #[tokio::test]
    async fn author_edits_own_note() {
        let subject = "https://w3id.org/mlips#Method";
        let (state, id) = state_with_note(subject, "alice", "first *draft*");
        let store = state.store_manager.get_dataset("t/d").unwrap();
        let sys = state.store_manager.system.clone();
        let before = notes(&store, &sys, subject, Some("alice")).remove(0);
        assert!(before.editable);
        assert!(before.modified.is_none());
        assert!(!notes(&store, &sys, subject, Some("bob"))[0].editable);
        assert!(!notes(&store, &sys, subject, None)[0].editable);

        let resp = mutate_annotation(
            &state,
            &store,
            "/t/_ds/d",
            subject,
            &who(&state.store_manager.system, Some("alice")),
            &id,
            NoteAction::Edit {
                text: "  final \"text\" with `code`\n",
            },
            NoteReply::Redirect,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let location = resp.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .to_string();
        assert!(location.ends_with(&format!("#note-{id}")), "{location}");

        let rows = notes(&store, &sys, subject, Some("alice"));
        assert_eq!(rows.len(), 1, "edit replaced the note, did not add one");
        let after = &rows[0];
        assert_eq!(
            after.body, "final \"text\" with `code`",
            "trimmed new text stored"
        );
        assert!(
            after.body_html.contains("<code>code</code>"),
            "{}",
            after.body_html
        );
        assert_eq!(after.anchor, before.anchor, "anchor is stable across edits");
        assert_eq!(after.id, id);
        assert_eq!(after.creator, "alice");
        assert_eq!(after.created, before.created, "dcterms:created untouched");
        let modified = after.modified.as_deref().expect("dcterms:modified stamped");
        assert!(
            modified.starts_with("20"),
            "xsd:dateTime from NOW(): {modified}"
        );
        // Exactly the five original triples plus one modified stamp.
        assert_eq!(note_quad_count(&store, &id), 6);

        // A second edit replaces the stamp instead of accumulating stamps.
        let resp = mutate_annotation(
            &state,
            &store,
            "/t/_ds/d",
            subject,
            &who(&state.store_manager.system, Some("alice")),
            &id,
            NoteAction::Edit { text: "third" },
            NoteReply::Redirect,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        assert_eq!(note_quad_count(&store, &id), 6);
        assert_eq!(notes(&store, &sys, subject, None)[0].body, "third");
    }

    /// Only the stored `dcterms:creator` may edit or delete: another user is
    /// refused (403) and the note is left exactly as it was; anonymous is 401.
    #[tokio::test]
    async fn non_author_and_anonymous_are_refused() {
        let subject = "https://w3id.org/mlips#Method";
        let (state, id) = state_with_note(subject, "alice", "alice's note");
        let store = state.store_manager.get_dataset("t/d").unwrap();
        let sys = state.store_manager.system.clone();
        for (user, action, expected) in [
            (
                Some("bob"),
                NoteAction::Edit { text: "hijacked" },
                StatusCode::FORBIDDEN,
            ),
            (Some("bob"), NoteAction::Delete, StatusCode::FORBIDDEN),
            (
                None,
                NoteAction::Edit { text: "hijacked" },
                StatusCode::UNAUTHORIZED,
            ),
            (None, NoteAction::Delete, StatusCode::UNAUTHORIZED),
        ] {
            let resp = mutate_annotation(
                &state,
                &store,
                "/t/_ds/d",
                subject,
                &who(&state.store_manager.system, user),
                &id,
                action,
                NoteReply::Redirect,
            )
            .await;
            assert_eq!(resp.status(), expected, "{user:?}");
            let rows = notes(&store, &sys, subject, None);
            assert_eq!(rows.len(), 1);
            assert_eq!(rows[0].body, "alice's note");
            assert!(rows[0].modified.is_none());
            assert_eq!(note_quad_count(&store, &id), 5);
        }
    }

    /// A note that is not attached to the POSTed resource is 404 for its own
    /// author too: an unknown uuid, a malformed id, or a note of another
    /// resource (so the subject in the URL cannot be used to reach a note
    /// elsewhere). A note without a creator has no author (403 for everyone).
    #[tokio::test]
    async fn unknown_or_foreign_note_is_404() {
        let subject = "https://w3id.org/mlips#Method";
        let other = "https://w3id.org/mlips#Other";
        let (state, id) = state_with_note(subject, "alice", "on Method");
        let store = state.store_manager.get_dataset("t/d").unwrap();
        for bad in [
            "0b1c2d3e-4f50-4617-8899-aabbccddeeff",
            "",
            "not-a-uuid",
            "0b1c2d3e-4f50-4617-8899-aabbccddeeff> . <x",
        ] {
            let resp = mutate_annotation(
                &state,
                &store,
                "/t/_ds/d",
                subject,
                &who(&state.store_manager.system, Some("alice")),
                bad,
                NoteAction::Delete,
                NoteReply::Redirect,
            )
            .await;
            assert_eq!(resp.status(), StatusCode::NOT_FOUND, "{bad:?}");
        }
        // The real note, addressed through another resource's view.
        let resp = mutate_annotation(
            &state,
            &store,
            "/t/_ds/d",
            other,
            &who(&state.store_manager.system, Some("alice")),
            &id,
            NoteAction::Edit { text: "moved?" },
            NoteReply::Redirect,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        let resp = mutate_annotation(
            &state,
            &store,
            "/t/_ds/d",
            other,
            &who(&state.store_manager.system, Some("alice")),
            &id,
            NoteAction::Delete,
            NoteReply::Redirect,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
        assert_eq!(note_quad_count(&store, &id), 5, "nothing touched");
        // A creator-less note (written outside the application) belongs to
        // nobody.
        let orphan = format!("{ANNOTATION_BASE}0b1c2d3e-4f50-4617-8899-aabbccddeeff");
        sparql_update(
            &store,
            &format!(
                r#"INSERT DATA {{ GRAPH <{ANNOTATIONS_GRAPH}> {{
                    <{orphan}> <{OA_HAS_TARGET}> <{subject}> ; <{OA_HAS_BODY}> "orphan" }} }}"#
            ),
        )
        .unwrap();
        let resp = mutate_annotation(
            &state,
            &store,
            "/t/_ds/d",
            subject,
            &who(&state.store_manager.system, Some("anonymous")),
            "0b1c2d3e-4f50-4617-8899-aabbccddeeff",
            NoteAction::Delete,
            NoteReply::Redirect,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }

    /// Deleting removes every triple of that note and nothing else: the
    /// author's other note and another user's note on the same resource stay.
    #[tokio::test]
    async fn delete_removes_only_that_note() {
        let subject = "https://w3id.org/mlips#Method";
        let (state, id) = state_with_note(subject, "alice", "to delete");
        let store = state.store_manager.get_dataset("t/d").unwrap();
        let sys = state.store_manager.system.clone();
        sparql_update(
            &store,
            &build_annotation_insert(
                subject,
                "alice keeps",
                &user(&sys, "alice"),
                &mint_note_id(),
            ),
        )
        .unwrap();
        sparql_update(
            &store,
            &build_annotation_insert(subject, "bob keeps", &user(&sys, "bob"), &mint_note_id()),
        )
        .unwrap();
        let total_before = store.len().unwrap();
        assert_eq!(notes(&store, &sys, subject, None).len(), 3);

        let resp = mutate_annotation(
            &state,
            &store,
            "/t/_ds/d",
            subject,
            &who(&state.store_manager.system, Some("alice")),
            &id,
            NoteAction::Delete,
            NoteReply::Redirect,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let location = resp.headers()[header::LOCATION].to_str().unwrap();
        assert_eq!(
            location,
            "/t/_ds/d/_view?iri=https%3A%2F%2Fw3id.org%2Fmlips%23Method"
        );

        assert_eq!(
            note_quad_count(&store, &id),
            0,
            "no tombstone, no leftovers"
        );
        assert_eq!(
            store.len().unwrap(),
            total_before - 5,
            "exactly the note's five triples went"
        );
        let rest: Vec<String> = notes(&store, &sys, subject, None)
            .into_iter()
            .map(|r| r.body)
            .collect();
        assert_eq!(rest, ["alice keeps", "bob keeps"]);

        // Deleting it again is 404.
        let resp = mutate_annotation(
            &state,
            &store,
            "/t/_ds/d",
            subject,
            &who(&state.store_manager.system, Some("alice")),
            &id,
            NoteAction::Delete,
            NoteReply::Redirect,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);
    }

    /// The 32 KiB cap applies to edits (413, note unchanged); an edit at the
    /// cap is accepted; an empty edit changes nothing and bounces back.
    #[tokio::test]
    async fn edit_size_limit_and_empty_edit() {
        use crate::markdown::MAX_NOTE_BYTES;
        let subject = "https://w3id.org/mlips#Method";
        let (state, id) = state_with_note(subject, "alice", "short");
        let store = state.store_manager.get_dataset("t/d").unwrap();
        let sys = state.store_manager.system.clone();

        let too_long = "x".repeat(MAX_NOTE_BYTES + 1);
        let resp = mutate_annotation(
            &state,
            &store,
            "/t/_ds/d",
            subject,
            &who(&state.store_manager.system, Some("alice")),
            &id,
            NoteAction::Edit { text: &too_long },
            NoteReply::Redirect,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
        let row = notes(&store, &sys, subject, None).remove(0);
        assert_eq!(row.body, "short");
        assert!(row.modified.is_none());

        let resp = mutate_annotation(
            &state,
            &store,
            "/t/_ds/d",
            subject,
            &who(&state.store_manager.system, Some("alice")),
            &id,
            NoteAction::Edit { text: "   \n\t " },
            NoteReply::Redirect,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let row = notes(&store, &sys, subject, None).remove(0);
        assert_eq!(row.body, "short", "empty edit is a no-op");
        assert!(row.modified.is_none());

        let at_cap = "y".repeat(MAX_NOTE_BYTES);
        let resp = mutate_annotation(
            &state,
            &store,
            "/t/_ds/d",
            subject,
            &who(&state.store_manager.system, Some("alice")),
            &id,
            NoteAction::Edit { text: &at_cap },
            NoteReply::Redirect,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let row = notes(&store, &sys, subject, None).remove(0);
        assert_eq!(row.body.len(), MAX_NOTE_BYTES);
        assert!(row.modified.is_some());
    }

    /// Issue #18: a note whose author's account was deleted reads "deleted
    /// user", links nowhere, and can no longer be edited by anyone — not even
    /// by a session that still carries the deleted user's IRI; the edit
    /// check compares identities, so a new account with the same display
    /// name is not the author either.
    #[tokio::test]
    async fn notes_of_a_deleted_author_are_frozen() {
        let subject = "https://w3id.org/mlips#Method";
        let (state, id) = state_with_note(subject, "alice", "by alice");
        let sys = state.store_manager.system.clone();
        let store = state.store_manager.get_dataset("t/d").unwrap();
        let alice_iri = user(&sys, "alice");
        let stale = Principal::user(&alice_iri, "alice");
        assert!(notes(&store, &sys, subject, Some("alice"))[0].editable);

        auth::delete_user(&sys, &alice_iri).unwrap();
        for viewer in [None, Some("alice"), Some("bob")] {
            let row = notes(&store, &sys, subject, viewer).remove(0);
            assert_eq!(row.creator, "deleted user", "{viewer:?}");
            assert!(row.creator_href.is_none() && row.creator_deleted);
            assert!(!row.editable, "{viewer:?}");
        }
        assert_eq!(
            notes_as_admin(&store, &sys, subject)[0].creator,
            "deleted user"
        );
        for p in [
            &stale,
            &who(&sys, Some("bob")),
            &Principal::user("https://kg.example.org/_users/x", "alice"),
        ] {
            let resp = mutate_annotation(
                &state,
                &store,
                "/t/_ds/d",
                subject,
                p,
                &id,
                NoteAction::Edit { text: "hijack" },
                NoteReply::Redirect,
            )
            .await;
            assert_eq!(resp.status(), StatusCode::FORBIDDEN, "{p:?}");
        }
        assert_eq!(notes(&store, &sys, subject, None)[0].body, "by alice");
        assert_eq!(note_quad_count(&store, &id), 5);
    }

    // ---- Issue #9: ids minted in Rust; redirect onto the anchor; fragments ----

    /// The note id is minted before the INSERT, is UUID-shaped (so it passes
    /// `is_uuid` on the way back in), and names the stored note's IRI and
    /// anchor.
    #[test]
    fn note_id_is_minted_before_insert() {
        let store = Store::new().unwrap();
        let sys = Store::new().unwrap();
        let subject = "https://w3id.org/mlips/entity/kumar2025";
        let id = mint_note_id();
        assert!(is_uuid(&id), "{id}");
        assert_ne!(id, mint_note_id(), "fresh per note");
        sparql_update(
            &store,
            &build_annotation_insert(subject, "hi", &user(&sys, "alice"), &id),
        )
        .unwrap();
        assert_eq!(note_quad_count(&store, &id), 5, "the note's five triples");
        let rows = notes(&store, &sys, subject, Some("alice"));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, id);
        assert_eq!(rows[0].anchor, format!("note-{id}"));
        assert!(rows[0].editable);
    }

    /// `X-Concon-Fragment: note` selects the fragment reply; anything else
    /// (absent, another value) is the plain redirect.
    #[test]
    fn note_reply_is_chosen_by_the_fragment_header() {
        let mut headers = HeaderMap::new();
        assert_eq!(NoteReply::from_headers(&headers), NoteReply::Redirect);
        headers.insert(NOTE_FRAGMENT_HEADER, "page".parse().unwrap());
        assert_eq!(NoteReply::from_headers(&headers), NoteReply::Redirect);
        headers.insert(NOTE_FRAGMENT_HEADER, "note".parse().unwrap());
        assert_eq!(NoteReply::from_headers(&headers), NoteReply::Fragment);
    }

    /// The plain add redirects onto the new note's anchor, which is the id
    /// of the note that was stored.
    #[tokio::test]
    async fn add_redirects_onto_the_new_note() {
        let state = AppState::new().unwrap();
        state.store_manager.create_dataset("t/d").unwrap();
        let store = state.store_manager.get_dataset("t/d").unwrap();
        let sys = state.store_manager.system.clone();
        let subject = "https://w3id.org/mlips/entity/kumar2025";
        let resp = add_annotation_iri(
            &state,
            &store,
            "/t/_ds/d",
            subject,
            &who(&state.store_manager.system, Some("alice")),
            "a note",
            NoteReply::Redirect,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let location = resp.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .to_string();
        let (back, id) = location.split_once("#note-").expect("anchor");
        assert_eq!(back, "/t/_ds/d/_entity/kumar2025");
        assert!(is_uuid(id), "{id}");
        let rows = notes(&store, &sys, subject, None);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, id);
    }

    /// The fragment reply of an add/edit is the note's `<li>` rendered by
    /// `entity_note.html`, and of a delete an empty 204.
    #[tokio::test]
    async fn fragment_reply_is_the_rendered_note() {
        let state = AppState::new().unwrap();
        state.store_manager.create_dataset("t/d").unwrap();
        let store = state.store_manager.get_dataset("t/d").unwrap();
        let sys = state.store_manager.system.clone();
        let subject = "https://w3id.org/mlips/entity/kumar2025";
        let resp = add_annotation_iri(
            &state,
            &store,
            "/t/_ds/d",
            subject,
            &who(&state.store_manager.system, Some("alice")),
            "a *note*",
            NoteReply::Fragment,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(
            resp.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .starts_with("text/html")
        );
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        // minijinja escapes `/` as `&#x2f;` in attribute values.
        let li = String::from_utf8(body.to_vec())
            .unwrap()
            .replace("&#x2f;", "/");
        assert!(
            li.trim_start()
                .starts_with(r#"<li class="annotation" id="note-"#),
            "{li}"
        );
        assert!(li.contains("a <em>note</em>"), "{li}");
        assert!(
            li.contains(r#"action="/t/_ds/d/_entity/kumar2025""#),
            "{li}"
        );
        let id = notes(&store, &sys, subject, None)[0].id.clone();
        assert!(li.contains(&format!(r#"id="note-{id}""#)));

        let resp = mutate_annotation(
            &state,
            &store,
            "/t/_ds/d",
            subject,
            &who(&state.store_manager.system, Some("alice")),
            &id,
            NoteAction::Edit { text: "edited" },
            NoteReply::Fragment,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        let li = String::from_utf8(body.to_vec()).unwrap();
        assert!(li.contains(&format!(r#"id="note-{id}""#)) && li.contains("edited"));
        assert!(li.contains(r#"class="annotation-edited""#), "{li}");

        let resp = mutate_annotation(
            &state,
            &store,
            "/t/_ds/d",
            subject,
            &who(&state.store_manager.system, Some("alice")),
            &id,
            NoteAction::Delete,
            NoteReply::Fragment,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::NO_CONTENT);
        assert_eq!(note_quad_count(&store, &id), 0);
    }
}
