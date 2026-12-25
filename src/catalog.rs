//! The file catalog of a team: the record of each uploaded file (issue #21).
//!
//! Every read and write goes through the Oxigraph model API, as user and
//! team records do. A file name, a title or an abstract is data here: it is
//! stored as a literal value and never becomes part of SPARQL text, so a
//! line break, a quote, a backslash or any other character is saved and
//! read back as it is. Each change to a record is one transaction, so a
//! record is never half-written. A field without a value is left out of
//! the store (no empty literals); an empty literal left by an older version
//! is read as no value.
//!
//! A file id is a UUID in its canonical form ([`is_file_id`]); the record's
//! IRI is [`FILE_IRI_PREFIX`] followed by the id. Anything else names no
//! file, so an id taken from a URL is checked before it reaches the store
//! or the disk.

use std::fmt;

use oxigraph::model::vocab::{rdf, xsd};
use oxigraph::model::{GraphNameRef, Literal, NamedNode, Quad, QuadRef, Term};
use oxigraph::store::{StorageError, Store};
use serde::Deserialize;

use crate::grobid::PaperMetadata;
use crate::store::MLIPE_NS;

/// IRI prefix of file records (`…/files/<uuid>`).
pub const FILE_IRI_PREFIX: &str = "https://mlipe.2mia.org/files/";
/// The MIME type every stored file has.
pub const PDF_MIME_TYPE: &str = "application/pdf";

const DCTERMS: &str = "http://purl.org/dc/terms/";
const BIBO: &str = "http://purl.org/ontology/bibo/";
const DOI_PREFIX: &str = "https://doi.org/";

/// Whether `s` is a file id: a UUID in its canonical form (32 lowercase
/// hexadecimal digits in five hyphenated groups), the form an upload mints.
/// Any other spelling, even of the same UUID, names no file.
pub fn is_file_id(s: &str) -> bool {
    s.len() == 36 && uuid::Uuid::try_parse(s).is_ok_and(|u| u.hyphenated().to_string() == s)
}

/// The IRI of the record of `file_id`, or `None` when the id is not a file
/// id.
pub fn file_iri(file_id: &str) -> Option<NamedNode> {
    is_file_id(file_id).then(|| NamedNode::new_unchecked(format!("{FILE_IRI_PREFIX}{file_id}")))
}

/// A vocabulary term. Every namespace here is a constant valid IRI and the
/// local names are ASCII identifiers, so the result is well-formed.
fn term(ns: &str, local: &str) -> NamedNode {
    NamedNode::new_unchecked(format!("{ns}{local}"))
}

/// The editable, text-valued metadata of a file: what the edit form submits
/// and what GROBID extracts. A field is "no value" when it is empty or only
/// white space; such a field is not stored.
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct FileMetadata {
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

/// One metadata field: its predicate and where it lives in [`FileMetadata`].
struct Field {
    ns: &'static str,
    local: &'static str,
    get: fn(&FileMetadata) -> &str,
    get_mut: fn(&mut FileMetadata) -> &mut String,
}

impl Field {
    fn predicate(&self) -> NamedNode {
        term(self.ns, self.local)
    }
}

macro_rules! field {
    ($ns:ident, $local:literal, $name:ident) => {
        Field {
            ns: $ns,
            local: $local,
            get: |m| &m.$name,
            get_mut: |m| &mut m.$name,
        }
    };
}

/// The fields of [`FileMetadata`] with their predicates, in form order.
const FIELDS: [Field; 14] = [
    field!(DCTERMS, "title", title),
    field!(DCTERMS, "creator", authors),
    field!(DCTERMS, "date", year),
    field!(BIBO, "doi", doi),
    field!(DCTERMS, "abstract", abstract_text),
    field!(DCTERMS, "isPartOf", journal),
    field!(BIBO, "volume", volume),
    field!(BIBO, "issue", issue),
    field!(BIBO, "pages", pages),
    field!(DCTERMS, "publisher", publisher),
    field!(BIBO, "issn", issn),
    field!(DCTERMS, "identifier", arxiv_id),
    field!(DCTERMS, "subject", keywords),
    field!(MLIPE_NS, "affiliation", affiliations),
];

impl FileMetadata {
    /// Whether no field has a value.
    pub fn is_empty(&self) -> bool {
        FIELDS.iter().all(|f| (f.get)(self).trim().is_empty())
    }
}

impl From<&PaperMetadata> for FileMetadata {
    fn from(m: &PaperMetadata) -> Self {
        FileMetadata {
            title: m.title.clone(),
            authors: m.authors.clone(),
            year: m.year.clone(),
            doi: m.doi.clone(),
            abstract_text: m.abstract_text.clone(),
            journal: m.journal.clone(),
            volume: m.volume.clone(),
            issue: m.issue.clone(),
            pages: m.pages.clone(),
            publisher: m.publisher.clone(),
            issn: m.issn.clone(),
            arxiv_id: m.arxiv_id.clone(),
            keywords: m.keywords.clone(),
            affiliations: m.affiliations.clone(),
        }
    }
}

/// The record of a file as read from a catalog.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct FileRecord {
    /// The name the file was uploaded under (empty when unknown).
    pub file_name: String,
    pub metadata: FileMetadata,
    /// The DOIs the file cites (`bibo:cites`), sorted.
    pub references: Vec<String>,
}

/// Why a catalog write failed.
#[derive(Debug)]
pub enum CatalogError {
    /// The id is not a file id, or the catalog has no such file.
    NotFound,
    /// A value that must be an IRI is not one.
    Invalid(String),
    /// The store failed (transaction, write).
    Store(String),
}

impl fmt::Display for CatalogError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CatalogError::NotFound => write!(f, "No such file"),
            CatalogError::Invalid(m) | CatalogError::Store(m) => f.write_str(m),
        }
    }
}

impl From<StorageError> for CatalogError {
    fn from(e: StorageError) -> Self {
        CatalogError::Store(e.to_string())
    }
}

/// Record a newly uploaded PDF: `<file> a mlipe:File ; mlipe:fileName ;
/// mlipe:fileSize ; mlipe:mimeType ; mlipe:uploadedBy ; mlipe:uploadedAt`,
/// in one transaction. `uploaded_by` is the user's IRI (with or without
/// `<…>`). An empty file name is left out.
pub fn insert_file(
    catalog: &Store,
    file_id: &str,
    file_name: &str,
    size: u64,
    uploaded_by: &str,
    uploaded_at: chrono::DateTime<chrono::Utc>,
) -> Result<(), CatalogError> {
    let file = file_iri(file_id)
        .ok_or_else(|| CatalogError::Invalid(format!("'{file_id}' is not a file id")))?;
    let user = NamedNode::new(uploaded_by.trim_matches(|c| c == '<' || c == '>'))
        .map_err(|e| CatalogError::Invalid(format!("Invalid user IRI: {e}")))?;
    let g = GraphNameRef::DefaultGraph;
    let mut tx = catalog.start_transaction()?;
    tx.insert(QuadRef::new(&file, rdf::TYPE, &term(MLIPE_NS, "File"), g));
    if !file_name.is_empty() {
        let name = Literal::new_simple_literal(file_name);
        tx.insert(QuadRef::new(&file, &term(MLIPE_NS, "fileName"), &name, g));
    }
    let size = Literal::new_typed_literal(size.to_string(), xsd::INTEGER);
    tx.insert(QuadRef::new(&file, &term(MLIPE_NS, "fileSize"), &size, g));
    let mime = Literal::new_simple_literal(PDF_MIME_TYPE);
    tx.insert(QuadRef::new(&file, &term(MLIPE_NS, "mimeType"), &mime, g));
    tx.insert(QuadRef::new(&file, &term(MLIPE_NS, "uploadedBy"), &user, g));
    let at = Literal::new_typed_literal(uploaded_at.to_rfc3339(), xsd::DATE_TIME);
    tx.insert(QuadRef::new(&file, &term(MLIPE_NS, "uploadedAt"), &at, g));
    tx.commit()?;
    Ok(())
}

/// Replace the metadata of a file with `metadata` and add `cites` (DOIs) to
/// its references, in one transaction. Every field of `metadata` is
/// written: a field with a value replaces the stored one, a field without
/// removes it. A DOI that does not make a valid IRI is skipped with a
/// warning. `NotFound` when the catalog has no file `file_id`.
pub fn replace_metadata(
    catalog: &Store,
    file_id: &str,
    metadata: &FileMetadata,
    cites: &[String],
) -> Result<(), CatalogError> {
    let file = file_iri(file_id).ok_or(CatalogError::NotFound)?;
    let g = GraphNameRef::DefaultGraph;
    let mut tx = catalog.start_transaction()?;
    if !tx.contains(QuadRef::new(&file, rdf::TYPE, &term(MLIPE_NS, "File"), g))? {
        return Err(CatalogError::NotFound);
    }
    for field in &FIELDS {
        let predicate = field.predicate();
        let old: Vec<Quad> = tx
            .quads_for_pattern(
                Some(file.as_ref().into()),
                Some(predicate.as_ref()),
                None,
                None,
            )
            .collect::<Result<_, _>>()?;
        for q in &old {
            tx.remove(q);
        }
        let value = (field.get)(metadata);
        if !value.trim().is_empty() {
            let literal = Literal::new_simple_literal(value);
            tx.insert(QuadRef::new(&file, &predicate, &literal, g));
        }
    }
    let cites_p = term(BIBO, "cites");
    for doi in cites {
        match NamedNode::new(format!("{DOI_PREFIX}{doi}")) {
            Ok(cited) => tx.insert(QuadRef::new(&file, &cites_p, &cited, g)),
            Err(e) => tracing::warn!("Skipping reference '{doi}' of {file_id}: {e}"),
        }
    }
    tx.commit()?;
    Ok(())
}

/// Remove the record of a file (every quad with the file as subject) in one
/// transaction. `NotFound` when there is none.
pub fn delete_file(catalog: &Store, file_id: &str) -> Result<(), CatalogError> {
    let file = file_iri(file_id).ok_or(CatalogError::NotFound)?;
    let mut tx = catalog.start_transaction()?;
    let quads: Vec<Quad> = tx
        .quads_for_pattern(Some(file.as_ref().into()), None, None, None)
        .collect::<Result<_, _>>()?;
    if quads.is_empty() {
        return Err(CatalogError::NotFound);
    }
    for q in &quads {
        tx.remove(q);
    }
    tx.commit()?;
    Ok(())
}

/// The record of `file_id`, or `None` when the id is not a file id or the
/// catalog has no `mlipe:File` with it. Literal values come back as stored;
/// an empty literal counts as no value. Should a predicate carry several
/// values (older data), the first found is kept.
pub fn read_file(catalog: &Store, file_id: &str) -> Option<FileRecord> {
    let file = file_iri(file_id)?;
    let c_file = term(MLIPE_NS, "File");
    let p_file_name = term(MLIPE_NS, "fileName");
    let p_cites = term(BIBO, "cites");
    let fields: Vec<(NamedNode, &Field)> = FIELDS.iter().map(|f| (f.predicate(), f)).collect();
    let mut record = FileRecord::default();
    let mut is_file = false;
    let quads = catalog
        .quads_for_pattern(Some(file.as_ref().into()), None, None, None)
        .filter_map(Result::ok);
    for q in quads {
        match &q.object {
            Term::NamedNode(n) if q.predicate == rdf::TYPE => {
                is_file |= *n == c_file;
            }
            Term::NamedNode(n) if q.predicate == p_cites => {
                let iri = n.as_str();
                record
                    .references
                    .push(iri.strip_prefix(DOI_PREFIX).unwrap_or(iri).to_string());
            }
            Term::Literal(l) => {
                let value = l.value();
                if value.is_empty() {
                    continue;
                }
                if q.predicate == p_file_name {
                    if record.file_name.is_empty() {
                        record.file_name = value.to_string();
                    }
                } else if let Some((_, field)) = fields.iter().find(|(p, _)| q.predicate == *p) {
                    let slot = (field.get_mut)(&mut record.metadata);
                    if slot.is_empty() {
                        *slot = value.to_string();
                    }
                }
            }
            _ => {}
        }
    }
    record.references.sort();
    is_file.then_some(record)
}

/// The lexical value of a literal term (any other term: its display form).
/// Unlike stripping the quotes off `term.to_string()`, this gives the stored
/// value itself: a quote or a line break comes back unescaped.
pub fn term_value(term: &Term) -> String {
    match term {
        Term::Literal(l) => l.value().to_string(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::sparql_update;

    const ID: &str = "11111111-1111-4111-8111-111111111111";
    const USER: &str = "https://mlipe.2mia.org/users/alice";

    /// Values with every character class the issue names.
    fn nasty() -> FileMetadata {
        FileMetadata {
            title: "A \"quoted\" title \\ with backslash".to_string(),
            authors: "Müller, J.; 李, 雷".to_string(),
            year: "2026".to_string(),
            doi: "10.1234/ab\"c".to_string(),
            abstract_text:
                "First paragraph.\n\nSecond paragraph with a tab\tand a \"quote\".\r\nThird."
                    .to_string(),
            journal: "Journal of 'Everything'".to_string(),
            volume: "1".to_string(),
            issue: String::new(),
            pages: "1–10".to_string(),
            publisher: "   ".to_string(),
            issn: "1234-5678".to_string(),
            arxiv_id: "2601.00001".to_string(),
            keywords: "a; b\nc".to_string(),
            affiliations: "Universität Stuttgart\nUniversidad de Chile".to_string(),
        }
    }

    fn catalog_with_file() -> Store {
        let store = Store::new().unwrap();
        insert_file(
            &store,
            ID,
            "my \"paper\"\n.pdf",
            12,
            &format!("<{USER}>"),
            chrono::Utc::now(),
        )
        .unwrap();
        store
    }

    fn count(store: &Store, predicate: &NamedNode) -> usize {
        store
            .quads_for_pattern(None, Some(predicate.as_ref()), None, None)
            .count()
    }

    #[test]
    fn file_ids_are_canonical_uuids() {
        assert!(is_file_id(ID));
        assert!(is_file_id(&uuid::Uuid::new_v4().to_string()));
        for bad in [
            "",
            "abc",
            "11111111-1111-4111-8111-11111111111", // too short
            "11111111-1111-4111-8111-1111111111111", // too long
            "11111111-1111-4111-8111-11111111111G", // not hex
            "11111111111141118111111111111111",    // no hyphens
            "11111111-1111-4111-8111-111111111111/", // trailing path
            "11111111-1111-4111-8111-111111111111.pdf",
            "{11111111-1111-4111-8111-111111111111}",
            "11111111-1111-4111-8111-11111111111A", // upper case
            "../11111111-1111-4111-8111-111111111",
        ] {
            assert!(!is_file_id(bad), "{bad:?} must not be a file id");
            assert!(file_iri(bad).is_none());
            assert!(read_file(&catalog_with_file(), bad).is_none());
        }
        assert_eq!(
            file_iri(ID).unwrap().as_str(),
            format!("{FILE_IRI_PREFIX}{ID}")
        );
    }

    #[test]
    fn upload_record_is_typed_and_has_no_empty_field() {
        let store = catalog_with_file();
        let rec = read_file(&store, ID).unwrap();
        assert_eq!(rec.file_name, "my \"paper\"\n.pdf");
        assert_eq!(rec.metadata, FileMetadata::default());
        assert!(rec.references.is_empty());
        let file = file_iri(ID).unwrap();
        let typed = |local: &str| -> Literal {
            let q = store
                .quads_for_pattern(
                    Some(file.as_ref().into()),
                    Some(term(MLIPE_NS, local).as_ref()),
                    None,
                    None,
                )
                .next()
                .unwrap()
                .unwrap();
            match q.object {
                Term::Literal(l) => l,
                other => panic!("{local} is {other}"),
            }
        };
        assert_eq!(typed("fileSize").value(), "12");
        assert_eq!(typed("fileSize").datatype(), xsd::INTEGER);
        assert_eq!(typed("uploadedAt").datatype(), xsd::DATE_TIME);
        assert_eq!(typed("mimeType").value(), PDF_MIME_TYPE);
        assert!(
            store
                .contains(QuadRef::new(
                    &file,
                    &term(MLIPE_NS, "uploadedBy"),
                    &NamedNode::new(USER).unwrap(),
                    GraphNameRef::DefaultGraph
                ))
                .unwrap()
        );
        // No empty literal anywhere, and only the fields given.
        let empty = store
            .iter()
            .filter_map(Result::ok)
            .filter(|q| matches!(&q.object, Term::Literal(l) if l.value().is_empty()))
            .count();
        assert_eq!(empty, 0);
        assert_eq!(store.len().unwrap(), 6);

        // An upload without a file name stores none.
        let store = Store::new().unwrap();
        insert_file(&store, ID, "", 1, USER, chrono::Utc::now()).unwrap();
        assert_eq!(count(&store, &term(MLIPE_NS, "fileName")), 0);
        assert_eq!(read_file(&store, ID).unwrap().file_name, "");

        // An id that is not a file id, or a user that is not an IRI, is refused.
        assert!(matches!(
            insert_file(&store, "nope", "a.pdf", 1, USER, chrono::Utc::now()),
            Err(CatalogError::Invalid(_))
        ));
        assert!(matches!(
            insert_file(&store, ID, "a.pdf", 1, "not an iri", chrono::Utc::now()),
            Err(CatalogError::Invalid(_))
        ));
    }

    #[test]
    fn metadata_round_trips_unchanged_and_empty_fields_are_left_out() {
        let store = catalog_with_file();
        let meta = nasty();
        replace_metadata(&store, ID, &meta, &[]).unwrap();
        let rec = read_file(&store, ID).unwrap();
        let mut expected = meta.clone();
        expected.publisher.clear(); // white space only: no value
        assert_eq!(rec.metadata, expected);
        assert_eq!(count(&store, &term(BIBO, "issue")), 0);
        assert_eq!(count(&store, &term(DCTERMS, "publisher")), 0);
        assert_eq!(count(&store, &term(DCTERMS, "abstract")), 1);
        // The file's own record is untouched.
        assert_eq!(rec.file_name, "my \"paper\"\n.pdf");

        // A second edit replaces every field; a cleared field disappears.
        let second = FileMetadata {
            title: "Plain".to_string(),
            ..FileMetadata::default()
        };
        replace_metadata(&store, ID, &second, &[]).unwrap();
        let rec = read_file(&store, ID).unwrap();
        assert_eq!(rec.metadata, second);
        assert_eq!(count(&store, &term(DCTERMS, "abstract")), 0);
        assert_eq!(count(&store, &term(DCTERMS, "title")), 1);
    }

    #[test]
    fn extracted_metadata_and_references_are_written_in_one_go() {
        let store = catalog_with_file();
        let n = nasty();
        let paper = PaperMetadata {
            title: n.title.clone(),
            authors: n.authors.clone(),
            year: n.year.clone(),
            doi: n.doi.clone(),
            abstract_text: n.abstract_text.clone(),
            journal: n.journal.clone(),
            volume: n.volume.clone(),
            issue: n.issue.clone(),
            pages: n.pages.clone(),
            publisher: n.publisher.clone(),
            issn: n.issn.clone(),
            arxiv_id: n.arxiv_id.clone(),
            keywords: n.keywords.clone(),
            affiliations: n.affiliations.clone(),
            references: vec![
                "10.1000/zeta".to_string(),
                "10.1000/alpha".to_string(),
                "10.1000/bad doi>".to_string(), // not an IRI: skipped
            ],
            tei_xml: "<TEI/>".to_string(),
        };
        let meta = FileMetadata::from(&paper);
        assert!(!meta.is_empty());
        replace_metadata(&store, ID, &meta, &paper.references).unwrap();
        let rec = read_file(&store, ID).unwrap();
        let mut expected = n;
        expected.publisher.clear();
        assert_eq!(rec.metadata, expected);
        assert_eq!(rec.references, vec!["10.1000/alpha", "10.1000/zeta"]);
        assert!(FileMetadata::default().is_empty());
        assert!(FileMetadata::from(&PaperMetadata::default()).is_empty());
    }

    #[test]
    fn legacy_empty_literals_read_as_no_value() {
        let store = Store::new().unwrap();
        sparql_update(
            &store,
            &format!(
                r#"PREFIX mlipe: <https://mlipe.2mia.org/ontology#>
                   PREFIX dcterms: <http://purl.org/dc/terms/>
                   INSERT DATA {{
                     <{FILE_IRI_PREFIX}{ID}> a mlipe:File ; mlipe:fileName "" ;
                         dcterms:title "" ; dcterms:creator "Someone" ; dcterms:date "" .
                   }}"#
            ),
        )
        .unwrap();
        let rec = read_file(&store, ID).unwrap();
        assert_eq!(rec.file_name, "");
        assert_eq!(rec.metadata.title, "");
        assert_eq!(rec.metadata.authors, "Someone");
        // Rewriting such a record drops the empty literals.
        replace_metadata(&store, ID, &rec.metadata, &[]).unwrap();
        assert_eq!(count(&store, &term(DCTERMS, "title")), 0);
        assert_eq!(count(&store, &term(DCTERMS, "date")), 0);
        assert_eq!(count(&store, &term(DCTERMS, "creator")), 1);
    }

    #[test]
    fn unknown_files_are_not_found_and_nothing_is_written() {
        let store = catalog_with_file();
        let other = "22222222-2222-4222-8222-222222222222";
        let before = store.len().unwrap();
        assert!(matches!(
            replace_metadata(&store, other, &nasty(), &[]),
            Err(CatalogError::NotFound)
        ));
        assert!(matches!(
            replace_metadata(&store, "not-a-uuid", &nasty(), &[]),
            Err(CatalogError::NotFound)
        ));
        assert!(matches!(
            delete_file(&store, other),
            Err(CatalogError::NotFound)
        ));
        assert!(matches!(
            delete_file(&store, "x"),
            Err(CatalogError::NotFound)
        ));
        assert_eq!(store.len().unwrap(), before);
        // A node that is not a mlipe:File is not a file either.
        sparql_update(
            &store,
            &format!("INSERT DATA {{ <{FILE_IRI_PREFIX}{other}> <urn:p> \"x\" }}"),
        )
        .unwrap();
        assert!(read_file(&store, other).is_none());
    }

    #[test]
    fn delete_removes_the_whole_record() {
        let store = catalog_with_file();
        replace_metadata(&store, ID, &nasty(), &["10.1/x".to_string()]).unwrap();
        assert!(store.len().unwrap() > 6);
        delete_file(&store, ID).unwrap();
        assert_eq!(store.len().unwrap(), 0);
        assert!(read_file(&store, ID).is_none());
    }

    #[test]
    fn term_values_are_unescaped() {
        let lit = Literal::new_simple_literal("a \"b\"\nc");
        assert_eq!(term_value(&Term::from(lit)), "a \"b\"\nc");
        let iri = NamedNode::new("urn:x").unwrap();
        assert_eq!(term_value(&Term::from(iri)), "<urn:x>");
    }

    /// Guard for the issue: the file routes and this module build no
    /// SPARQL update, so no request value or extracted text can reach
    /// update text. (Test modules, after `#[cfg(test)]`, may.)
    #[test]
    fn file_metadata_is_never_written_as_sparql_text() {
        for (name, source) in [
            ("src/catalog.rs", include_str!("catalog.rs")),
            ("src/routes/files.rs", include_str!("routes/files.rs")),
            ("src/routes/web.rs", include_str!("routes/web.rs")),
            ("src/access.rs", include_str!("access.rs")),
        ] {
            let code = source.split("#[cfg(test)]").next().unwrap();
            for forbidden in [
                "sparql_update(",
                "INSERT DATA",
                "DELETE WHERE",
                "INSERT {",
                "DELETE {",
            ] {
                assert!(
                    !code.contains(forbidden),
                    "{name} contains {forbidden:?} outside its tests"
                );
            }
        }
    }
}
