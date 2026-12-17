//! Compiler errors and warnings as structured diagnostics: spans, line and column conversion,
//! the JSON form tools read, and the joined string the `compile*` functions return.

use std::{error, fmt, iter};

use crate::diagnostics::codes::ErrorCode;
use lints::Lint;

pub mod codes;
pub(crate) mod lints;

/// A byte-offset range into one file's source text.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Span {
    pub start: usize,
    pub end: usize,
}

/// An error of any phase, with where it happened when that is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Located<K> {
    pub kind: K,
    pub span: Option<Span>,
    /// The file `span` is in, when another than the one being compiled wrote it: an inherited
    /// member's.
    pub file: Option<String>,
}

impl<K> Located<K> {
    /// Locates the error at `span` unless a narrower span already does.
    pub(crate) fn at(mut self, span: Span) -> Self {
        self.span.get_or_insert(span);
        self
    }
}

impl<K> From<K> for Located<K> {
    fn from(kind: K) -> Self {
        Located {
            kind,
            span: None,
            file: None,
        }
    }
}

impl<K: fmt::Display> fmt::Display for Located<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.kind.fmt(f)
    }
}

impl<K: fmt::Debug + fmt::Display> error::Error for Located<K> {}

/// The 1-based line and column of byte `offset` in `source`, counting columns in UTF-16 code
/// units as editors do; `None` past the end or inside a character.
pub fn position(source: &str, offset: usize) -> Option<(usize, usize)> {
    Lines::new(source).position(offset)
}

/// Where each line of a source starts, so that locating many offsets in it takes time linear
/// in the source rather than in the offsets times the source.
pub struct Lines<'a> {
    source: &'a str,
    starts: Vec<usize>,
}

impl<'a> Lines<'a> {
    pub fn new(source: &'a str) -> Self {
        let newlines = source.match_indices('\n').map(|(at, _)| at + 1);
        let starts = iter::once(0).chain(newlines).collect();
        Lines { source, starts }
    }

    /// The 1-based line of `offset` and the text of that line before it.
    fn line_and_prefix(&self, offset: usize) -> Option<(usize, &'a str)> {
        self.source.get(..offset)?;
        let line = self.starts.partition_point(|&start| start <= offset);
        Some((line, &self.source[self.starts[line - 1]..offset]))
    }

    /// As [`position`].
    pub fn position(&self, offset: usize) -> Option<(usize, usize)> {
        let (line, before) = self.line_and_prefix(offset)?;
        Some((line, before.encode_utf16().count() + 1))
    }

    /// As [`Lines::position`], the column counted in characters, as text for a reader is.
    pub fn char_position(&self, offset: usize) -> Option<(usize, usize)> {
        let (line, before) = self.line_and_prefix(offset)?;
        Some((line, before.chars().count() + 1))
    }

    /// `message` prefixed with the line and column of `span`'s start, columns in characters.
    pub(crate) fn located(&self, message: &str, span: Option<Span>) -> String {
        match span.and_then(|span| self.char_position(span.start)) {
            Some((line, column)) => format!("line {line}, column {column}: {message}"),
            None => message.to_string(),
        }
    }
}

/// The byte offset of 1-based `line` and UTF-16 `column` in `source`; `None` past its end.
pub fn offset(source: &str, line: usize, column: usize) -> Option<usize> {
    let start = match line {
        0 => return None,
        1 => 0,
        _ => source.match_indices('\n').nth(line - 2)?.0 + 1,
    };
    let text = &source[start..];
    let text = &text[..text.find('\n').unwrap_or(text.len())];
    let mut units = 1;
    for (index, character) in text.char_indices() {
        if units >= column {
            return Some(start + index);
        }
        units += character.len_utf16();
    }
    (units >= column).then_some(start + text.len())
}

/// `diagnostic` as JSON for tools: `severity`, `code`, `message`, `file`, `start` and `end` as
/// `{ line, column }` when it is located and `source` is its file's text, and `suggestions`, each
/// with `message`, `start`, `end` and `replacement`.
pub fn to_json(diagnostic: &Diagnostic, source: Option<&str>) -> serde_json::Value {
    to_json_in(diagnostic, source.map(Lines::new).as_ref())
}

/// As [`to_json`], locating in `lines`, which callers reuse across one file's diagnostics.
pub fn to_json_in(diagnostic: &Diagnostic, lines: Option<&Lines>) -> serde_json::Value {
    let [start, end] = range_json(lines, diagnostic.span);
    serde_json::json!({
        "severity": match diagnostic.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        },
        "code": diagnostic.code,
        "message": diagnostic.message,
        "file": diagnostic.file,
        "start": start,
        "end": end,
        "suggestions": diagnostic.suggestions.iter().map(|suggestion| {
            let [start, end] = range_json(lines, Some(suggestion.span));
            serde_json::json!({
                "message": suggestion.message,
                "start": start,
                "end": end,
                "replacement": suggestion.replacement,
            })
        }).collect::<Vec<_>>(),
    })
}

/// `span`'s start and end in `lines` as `{ line, column }`, both `null` unless both resolve.
pub(crate) fn range_json(lines: Option<&Lines>, span: Option<Span>) -> [serde_json::Value; 2] {
    let at = |offset| {
        let (line, column) = lines?.position(offset)?;
        Some(serde_json::json!({ "line": line, "column": column }))
    };
    span.and_then(|span| Some([at(span.start)?, at(span.end)?]))
        .unwrap_or_default()
}

impl From<pest::Span<'_>> for Span {
    fn from(span: pest::Span<'_>) -> Self {
        Self {
            start: span.start(),
            end: span.end(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    Error,
    Warning,
}

/// One error or warning, tied to its file and, where known, its byte span there.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Diagnostic {
    pub severity: Severity,
    /// A lint's id, an error code's id such as `"unknown-name"` (see [`crate::diagnostics::codes::ErrorCode`]),
    /// or else the pass that raised this: `"validation"` (semantic checks), `"type"` (type
    /// checker), `"emission"` (code generation) or `"internal"` (a compiler bug). `None` for file,
    /// pragma, syntax and import errors, and for a library, abstract contract or test contract
    /// compiled as the entry.
    pub code: Option<String>,
    pub message: String,
    pub file: String,
    pub span: Option<Span>,
    /// The lint this reports, whose level decides its severity.
    pub lint: Option<Lint>,
    /// Edits that may fix it, for editors to offer and agents to apply.
    pub suggestions: Vec<Suggestion>,
}

/// Replacing `span` with `replacement`, described by `message`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Suggestion {
    pub message: String,
    pub span: Span,
    pub replacement: String,
}

impl Diagnostic {
    pub(crate) fn error(file: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            severity: Severity::Error,
            code: None,
            message: message.into(),
            file: file.into(),
            span: None,
            lint: None,
            suggestions: Vec::new(),
        }
    }

    pub(crate) fn warning(file: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            severity: Severity::Warning,
            code: None,
            message: message.into(),
            file: file.into(),
            span: None,
            lint: None,
            suggestions: Vec::new(),
        }
    }

    pub(crate) fn with_span(mut self, span: impl Into<Option<Span>>) -> Self {
        self.span = span.into();
        self
    }

    pub(crate) fn with_code(mut self, code: &str) -> Self {
        self.code = Some(code.to_string());
        self
    }

    pub(crate) fn with_suggestions(mut self, suggestions: Vec<Suggestion>) -> Self {
        self.suggestions = suggestions;
        self
    }

    pub(crate) fn with_lint(mut self, lint: Lint) -> Self {
        self.code = Some(lint.id().to_string());
        self.lint = Some(lint);
        self
    }
}

/// The `"; "`-joined error string the `compile*` functions return: each error's message,
/// prefixed by its kind (`validation error: `, `type error: `, `error[<lint>]: `) and, when
/// located, its line and column. Every diagnostic must belong to the file `source` is.
pub(crate) fn render_errors(diagnostics: &[Diagnostic], source: &str) -> String {
    let lines = Lines::new(source);
    diagnostics
        .iter()
        .filter(|d| d.severity == Severity::Error)
        .map(|d| {
            let message = lines.located(&d.message, d.span);
            match d.code.as_deref() {
                Some(code) if code == "validation" || code.parse::<ErrorCode>().is_ok() => {
                    format!("validation error: {message}")
                }
                Some("type") => format!("type error: {message}"),
                Some(code) if d.lint.is_some() => format!("error[{code}]: {message}"),
                _ => message,
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Prefixes `message` with the 1-based line and column of `span`'s start in `source`.
pub(crate) fn located(message: &str, span: Option<Span>, source: &str) -> String {
    Lines::new(source).located(message, span)
}

/// The candidate closest to `name`, when one is within a third of the name's length in edits,
/// so names under three characters get none.
pub(crate) fn closest_name<'a>(
    name: &str,
    candidates: impl IntoIterator<Item = &'a str>,
) -> Option<&'a str> {
    let limit = name.chars().count() / 3;
    candidates
        .into_iter()
        .filter(|candidate| *candidate != name)
        .map(|candidate| (edit_distance(name, candidate), candidate))
        .filter(|(distance, _)| *distance <= limit)
        .min()
        .map(|(_, candidate)| candidate)
}

/// Edits (insert, delete, replace, swap two neighbours) that turn `a` into `b`.
fn edit_distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut rows = vec![(0..=b.len()).collect::<Vec<_>>()];
    for i in 1..=a.len() {
        let mut row = vec![i; b.len() + 1];
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            row[j] = (rows[i - 1][j] + 1)
                .min(row[j - 1] + 1)
                .min(rows[i - 1][j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                row[j] = row[j].min(rows[i - 2][j - 2] + 1);
            }
        }
        rows.push(row);
    }
    rows[a.len()][b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggests_only_close_names() {
        assert_eq!(closest_name("ownr", ["owner", "exit"]), Some("owner"));
        assert_eq!(closest_name("sha265", ["sha256", "sha1"]), Some("sha256"));
        assert_eq!(closest_name("x", ["y"]), None);
        assert_eq!(closest_name("amount", ["owner", "exit"]), None);
        assert_eq!(closest_name("owner", ["owner"]), None);
    }

    #[test]
    fn lines_locate_as_pest_does() {
        let source = "a\r\nbé\rc\n\nżx\r\n";
        let lines = Lines::new(source);
        for offset in 0..=source.len() + 1 {
            let span = Some(Span {
                start: offset,
                end: offset,
            });
            let expected = pest::Position::new(source, offset).map(|at| {
                let (line, column) = at.line_col();
                format!("line {line}, column {column}: m")
            });
            assert_eq!(
                lines.located("m", span),
                expected.unwrap_or("m".into()),
                "{offset}"
            );
            assert_eq!(
                lines.position(offset),
                position_by_scan(source, offset),
                "{offset}"
            );
        }
    }

    fn position_by_scan(source: &str, offset: usize) -> Option<(usize, usize)> {
        let before = source.get(..offset)?;
        let start = before.rfind('\n').map_or(0, |newline| newline + 1);
        let column = before[start..].encode_utf16().count() + 1;
        Some((before.matches('\n').count() + 1, column))
    }

    #[test]
    fn offsets_and_positions_round_trip_in_utf16_columns() {
        let source = "ab\né😀x\n\nend";
        for (at, _) in source.char_indices().chain([(source.len(), ' ')]) {
            let (line, column) = position(source, at).unwrap();
            assert_eq!(offset(source, line, column), Some(at), "{line}:{column}");
        }
        assert_eq!(position(source, source.find('x').unwrap()), Some((2, 4)));
        assert_eq!(offset(source, 2, 9), None);
        assert_eq!(offset(source, 9, 1), None);
    }

    #[test]
    fn a_diagnostic_has_both_ends_or_neither() {
        let diagnostic =
            Diagnostic::error("main.ark", "bad").with_span(Some(Span { start: 1, end: 9 }));
        let json = to_json(&diagnostic, Some("abc"));
        assert!(json["start"].is_null() && json["end"].is_null());
        let json = to_json(&diagnostic, Some("abc\ndefgh"));
        assert_eq!(json["end"], serde_json::json!({ "line": 2, "column": 6 }));
    }
}
