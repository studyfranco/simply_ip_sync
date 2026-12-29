//! Repository policy checks for the Cargo manifest, Rust sources, and dashboard.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use oxc_allocator::Allocator;
use oxc_parser::{Parser, config::TokensParserConfig};
use oxc_span::SourceType;
use regex::Regex;

fn regex(pattern: &str) -> Regex {
    Regex::new(pattern).expect("valid policy regex")
}

fn repo_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}

fn read(relative: &str) -> String {
    std::fs::read_to_string(repo_path(relative))
        .unwrap_or_else(|e| panic!("{relative} must be readable: {e}"))
}

fn files_under(directory: &str, recursive: bool) -> Vec<PathBuf> {
    fn visit(directory: &Path, recursive: bool, files: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(directory).expect("read policy directory") {
            let entry = entry.expect("read directory entry");
            let kind = entry.file_type().expect("read directory entry type");
            if kind.is_dir() && recursive {
                let name = entry.file_name();
                if matches!(
                    name.to_str(),
                    Some(".git" | ".claude" | "target" | "__pycache__" | "example")
                ) {
                    continue;
                }
                visit(&entry.path(), true, files);
            } else if kind.is_file() {
                files.push(entry.path());
            }
        }
    }

    let root = repo_path("");
    let mut files = Vec::new();
    visit(&root.join(directory), recursive, &mut files);
    for file in &mut files {
        *file = file
            .strip_prefix(&root)
            .expect("repository file")
            .to_owned();
    }
    files.sort();
    files
}

fn rust_files(directory: &str) -> impl Iterator<Item = PathBuf> {
    files_under(directory, true)
        .into_iter()
        .filter(|path| path.extension().is_some_and(|ext| ext == "rs"))
}

// Cargo validates the document before running this test. Read the policy keys
// from TOML tokens so comments, quoted keys, and multiline arrays are handled.
fn manifest_tokens(source: &str) -> Vec<&str> {
    static TOKEN: LazyLock<Regex> = LazyLock::new(|| {
        regex(concat!(
            r#"(?s)"""(?:\\.|.)*?""""{0,2}|'''.*?'''\x27{0,2}"#,
            r#"|"(?:\\.|[^"\\])*"|'[^']*'|\#[^\n]*|\n|[^\s\[\]{}.,="'#]+|[\[\]{}.,=]"#
        ))
    });
    TOKEN
        .find_iter(source)
        .map(|token| token.as_str())
        .filter(|token| !token.starts_with('#'))
        .collect()
}

fn toml_text(token: &str) -> String {
    if token.starts_with('"') {
        serde_json::from_str(token).unwrap_or_else(|_| token.to_owned())
    } else {
        token.trim_matches('\'').to_owned()
    }
}

fn value_end(tokens: &[&str], separators: &[&str]) -> usize {
    let mut depth = 0;
    for (index, token) in tokens.iter().enumerate() {
        if depth == 0 && separators.contains(token) {
            return index;
        }
        match *token {
            "[" | "{" | "(" => depth += 1,
            "]" | "}" | ")" => depth -= 1,
            token if token.starts_with('`') && token.ends_with("${") => depth += 1,
            token if token.starts_with('}') && token.ends_with('`') => depth -= 1,
            _ => (),
        }
    }
    tokens.len()
}

fn toml_path(tokens: &[&str]) -> impl Iterator<Item = String> {
    tokens
        .iter()
        .filter(|token| **token != ".")
        .map(|token| toml_text(token))
}

fn manifest_values<'a>(tokens: &'a [&'a str]) -> BTreeMap<Vec<String>, &'a [&'a str]> {
    fn insert_values<'a>(
        mut tokens: &'a [&'a str],
        prefix: &[String],
        separators: &[&str],
        values: &mut BTreeMap<Vec<String>, &'a [&'a str]>,
    ) {
        let mut prefix = prefix.to_vec();
        while let Some((first, rest)) = tokens.split_first() {
            if separators.contains(first) || *first == "\n" {
                tokens = rest;
            } else if *first == "[" {
                let end = rest
                    .iter()
                    .position(|token| *token == "\n")
                    .unwrap_or(rest.len());
                let header = &rest[..end];
                prefix = if header.first() == Some(&"[") {
                    // An array of tables cannot declare a manifest policy key.
                    vec!["[[".to_owned()]
                } else {
                    toml_path(&header[..header.len() - 1]).collect()
                };
                tokens = &rest[end..];
            } else {
                let equals = tokens
                    .iter()
                    .position(|token| *token == "=")
                    .expect("TOML assignment");
                let key: Vec<_> = prefix
                    .iter()
                    .cloned()
                    .chain(toml_path(&tokens[..equals]))
                    .collect();
                let tail = &tokens[equals + 1..];
                let end = value_end(tail, separators);
                let value = &tail[..end];
                values.insert(key.clone(), value);
                if let ["{", fields @ .., "}"] = value {
                    insert_values(fields, &key, &[","], values);
                }
                tokens = &tail[end..];
            }
        }
    }

    let mut values = BTreeMap::new();
    insert_values(tokens, &[], &["\n"], &mut values);
    values
}

fn manifest_policy(source: &str) -> Vec<String> {
    let tokens = manifest_tokens(source);
    let values = manifest_values(&tokens);
    let get = |path: &[&str]| {
        values
            .get(&path.iter().map(ToString::to_string).collect::<Vec<_>>())
            .copied()
    };
    let level = |value: Option<&[&str]>| match value {
        Some([token]) => toml_text(token),
        _ => String::new(),
    };
    let lint_level = |lint| {
        level(get(&["lints", "clippy", lint, "level"]).or_else(|| get(&["lints", "clippy", lint])))
    };
    let mut violations = Vec::new();
    if level(get(&["package", "edition"])) != "2024" {
        violations.push("package.edition must be 2024".to_owned());
    }
    if get(&["package", "rust-version"]).is_some() {
        violations.push("package.rust-version must be absent".to_owned());
    }
    if level(
        get(&["lints", "rust", "unsafe_code", "level"])
            .or_else(|| get(&["lints", "rust", "unsafe_code"])),
    ) != "forbid"
    {
        violations.push("lints.rust.unsafe_code must be forbid".to_owned());
    }
    if level(
        get(&["lints", "rust", "missing_docs", "level"])
            .or_else(|| get(&["lints", "rust", "missing_docs"])),
    ) != "warn"
    {
        violations.push("lints.rust.missing_docs must be warn".to_owned());
    }
    for (lint, priority) in [("all", "-2"), ("pedantic", "-1")] {
        if lint_level(lint) != "warn" {
            violations.push(format!("lints.clippy.{lint} must be warn"));
        }
        if level(get(&["lints", "clippy", lint, "priority"])) != priority {
            violations.push(format!("lints.clippy.{lint} must have priority {priority}"));
        }
    }
    for key in values.keys() {
        if let [lints, clippy, lint] | [lints, clippy, lint, _] = key.as_slice()
            && lints == "lints"
            && clippy == "clippy"
            && (key.len() == 3 || get(&["lints", "clippy", lint]).is_none())
            && lint_level(lint) == "allow"
        {
            violations.push(format!("lints.clippy.{lint} must not be allow"));
        }
    }
    for dependency in FORBIDDEN_CRATES {
        if values.keys().any(|path| {
            path.windows(2)
                .any(|pair| pair[0].ends_with("dependencies") && pair[1] == dependency)
        }) {
            violations.push(format!("forbidden Cargo dependency {dependency}"));
        }
    }
    let sqlx_features = |dependency| -> BTreeSet<_> {
        get(&["dependencies", dependency, "features"])
            .into_iter()
            .flatten()
            .map(|token| toml_text(token))
            .filter(|feature| feature.starts_with("sqlx-"))
            .collect()
    };
    let orm = sqlx_features("sea-orm");
    let migration = sqlx_features("sea-schema");
    for feature in orm.difference(&migration) {
        violations.push(format!("sea-schema is missing {feature}"));
    }
    for feature in migration.difference(&orm) {
        violations.push(format!("sea-orm is missing {feature}"));
    }
    if get(&["dependencies", "time", "features"])
        .into_iter()
        .flatten()
        .any(|token| toml_text(token) == "local-offset")
    {
        violations.push("time feature local-offset is forbidden".to_owned());
    }
    violations
}

#[test]
fn cargo_manifest_enforces_ecosystem_policy() {
    let violations = manifest_policy(&read("Cargo.toml"));
    assert_eq!(violations, [] as [String; 0], "{}", violations.join("\n"));
}

#[test]
fn manifest_policy_rejects_drift() {
    let manifest = r#"
        [package]
        edition = '2024' # A comment is not a key.
        [lints.rust]
        unsafe_code = "forbid"
        missing_docs = "warn"
        [lints.clippy]
        all = { priority = -2, level = 'warn' }
        pedantic = { level = "warn", priority = -1 }
        [dependencies.sea-orm]
        features = ["sqlx-sqlite", # Keep database support in sync.
            "sqlx-postgres"]
        [dependencies]
        sea-schema = { features = ['sqlx-postgres', 'sqlx-sqlite'] }
    "#;
    assert_eq!(manifest_policy(manifest), [] as [String; 0]);
    for (before, after, diagnostic) in [
        ("'2024'", "'2021'", "package.edition"),
        (
            "'2024'",
            "'2024'\nrust-version = '1.95'",
            "package.rust-version",
        ),
        ("forbid", "warn", "unsafe_code"),
        (
            "missing_docs = \"warn\"",
            "missing_docs = \"allow\"",
            "missing_docs",
        ),
        ("level = 'warn'", "level = 'allow'", "clippy.all"),
        ("priority = -2", "priority = 0", "clippy.all"),
        ("priority = -1", "priority = 0", "clippy.pedantic"),
        (
            "level = \"warn\", priority = -1",
            "level = \"deny\", priority = -1",
            "clippy.pedantic",
        ),
        (
            "[dependencies.sea-orm]",
            "needless_pass_by_value.level = 'allow'\n[dependencies.sea-orm]",
            "clippy.needless_pass_by_value",
        ),
        ("'sqlx-sqlite'", "'with-uuid'", "missing sqlx-sqlite"),
    ] {
        let violations = manifest_policy(&manifest.replace(before, after));
        assert!(
            violations.iter().any(|error| error.contains(diagnostic)),
            "{violations:?}"
        );
    }
}

struct RustSource<'a> {
    code: String,
    strings: Vec<(Range<usize>, &'a str)>,
}

fn quoted_end(bytes: &[u8], quote: u8) -> usize {
    let mut index = 1;
    while index < bytes.len() {
        match bytes[index] {
            byte if byte == quote => return index + 1,
            b'\\' => index += 2,
            _ => index += 1,
        }
    }
    bytes.len()
}

fn block_comment_end(bytes: &[u8]) -> usize {
    let mut depth = 1;
    let mut index = 2;
    while depth > 0 && index + 1 < bytes.len() {
        match &bytes[index..index + 2] {
            b"/*" => {
                depth += 1;
                index += 2;
            }
            b"*/" => {
                depth -= 1;
                index += 2;
            }
            _ => index += 1,
        }
    }
    if depth == 0 { index } else { bytes.len() }
}

fn rust_source(source: &str) -> RustSource<'_> {
    static RAW_OPENING: LazyLock<Regex> = LazyLock::new(|| regex(r#"^(?:br|cr|r)(#*)""#));
    static CHARACTER: LazyLock<Regex> =
        LazyLock::new(|| regex(r"^'(?:[^'\\\r\n]|\\(?:u\{[\da-fA-F_]+\}|x[\da-fA-F]{2}|.))'"));
    let bytes = source.as_bytes();
    let mut code = bytes.to_vec();
    let mut strings = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let tail = &bytes[index..];
        let mut content = None;
        let length = match tail {
            [b'/', b'/', ..] => tail
                .iter()
                .position(|byte| *byte == b'\n')
                .unwrap_or(tail.len()),
            [b'/', b'*', ..] => block_comment_end(tail),
            [b'"', ..] => {
                let end = quoted_end(tail, b'"');
                content = Some(1..end.saturating_sub(1).max(1));
                end
            }
            [b'\'', ..] => CHARACTER.find(&source[index..]).map_or(0, |m| m.end()),
            [b'r' | b'b' | b'c', ..]
                if index == 0
                    || !matches!(bytes[index - 1], b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | 128..=255) =>
            {
                RAW_OPENING.captures(&source[index..]).map_or(0, |opening| {
                    let start = opening.get(0).expect("raw opening").end();
                    let delimiter = format!("\"{}", &opening[1]);
                    let end = source[index + start..]
                        .find(&delimiter)
                        .map_or(tail.len(), |offset| start + offset);
                    content = Some(start..end);
                    (end + delimiter.len()).min(tail.len())
                })
            }
            _ => 0,
        };
        if length == 0 {
            index += 1;
            continue;
        }
        let span = index..index + length;
        if let Some(content) = content {
            strings.push((
                span.clone(),
                &source[index + content.start..index + content.end],
            ));
        }
        for byte in &mut code[span] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
        if tail[0] == b'\'' {
            // Keep a placeholder for a character token while hiding its contents.
            code[index] = b'_';
        }
        index += length;
    }
    RustSource {
        code: String::from_utf8(code).expect("source masking preserves UTF-8"),
        strings,
    }
}

fn closing_delimiter(code: &str, open: usize, opening: u8, closing: u8) -> Option<usize> {
    let mut depth = 0;
    for (index, byte) in code.bytes().enumerate().skip(open) {
        if byte == opening {
            depth += 1;
        }
        if byte == closing {
            depth -= 1;
            if depth == 0 {
                return Some(index);
            }
        }
    }
    None
}

fn test_module_offset(rust: &RustSource<'_>) -> Result<Option<usize>, &'static str> {
    static CFG_TEST: LazyLock<Regex> =
        LazyLock::new(|| regex(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]"));
    static MODULE: LazyLock<Regex> = LazyLock::new(|| regex(r"^\s*mod\s+tests\s*\{"));
    let code = &rust.code;
    let mut depth = 0;
    let mut previous = 0;
    for cfg in CFG_TEST.find_iter(code) {
        for byte in code[previous..cfg.start()].bytes() {
            match byte {
                b'{' => depth += 1,
                b'}' => depth -= 1,
                _ => (),
            }
        }
        previous = cfg.end();
        if depth != 0 {
            continue;
        }
        let module = MODULE
            .find(&code[cfg.end()..])
            .ok_or("top-level cfg(test) must precede mod tests")?;
        let close = closing_delimiter(code, cfg.end() + module.end() - 1, b'{', b'}')
            .ok_or("mod tests has no closing brace")?;
        if !code[close + 1..].trim().is_empty()
            || rust.strings.iter().any(|(span, _)| span.start > close)
        {
            return Err("only comments and whitespace may follow mod tests");
        }
        return Ok(Some(cfg.start()));
    }
    Ok(None)
}

#[test]
fn every_source_file_places_its_test_module_last() {
    for path in rust_files("src") {
        let source = read(path.to_str().expect("UTF-8 path"));
        if let Err(error) = test_module_offset(&rust_source(&source)) {
            panic!("{}: {error}", path.display());
        }
    }
}

#[test]
fn test_module_check_rejects_misplaced_tests() {
    for source in [
        "#[cfg(test)] fn test_helper() {}",
        "#[cfg(test)] mod tests { fn f() {} } fn production() {}",
        "#[cfg(test)] mod tests { fn missing_closing_brace() {}",
        "#[cfg(test)] mod tests {} \"trailing literal\"",
        "#[cfg(test)] mod tests {} 'x'",
    ] {
        assert!(
            test_module_offset(&rust_source(source)).is_err(),
            "{source}"
        );
    }
    let source = r##"fn production() {} #[cfg(test)] mod tests { const TEXT: &str = r#"}"#; /* { /* } */ { */ } // }"##;
    assert_eq!(
        test_module_offset(&rust_source(source)),
        Ok(source.find("#[cfg(test)]"))
    );
}

fn entity_model_with_bool_fields(code: &str, attributes: &str) -> bool {
    static DERIVE: LazyLock<Regex> =
        LazyLock::new(|| regex(r"#\s*\[\s*derive\s*\([^)]*\bDeriveEntityModel\s*[,)]"));
    static MODEL: LazyLock<Regex> = LazyLock::new(|| regex(r"^\s*pub\s+struct\s+Model\s*\{"));
    static BOOL_FIELD: LazyLock<Regex> = LazyLock::new(|| regex(r"\b\w+\s*:\s*bool\s*(?:,|$)"));
    if !DERIVE.is_match(attributes) {
        return false;
    }
    let Some(model) = MODEL.find(code) else {
        return false;
    };
    let Some(end) = closing_delimiter(code, model.end() - 1, b'{', b'}') else {
        return false;
    };
    BOOL_FIELD.find_iter(&code[model.end()..end]).count() >= 4
}

const ENTITY_EXPECT_REASON: &str =
    "SeaORM DeriveEntityModel requires flat 1:1 fields for SQL BOOLEAN columns";

fn is_ignore_attribute(contents: &str) -> bool {
    static IGNORE: LazyLock<Regex> = LazyLock::new(|| regex(r"^\s*(?:r#)?ignore\s*(?:[=(,]|$)"));
    static CONDITIONAL: LazyLock<Regex> = LazyLock::new(|| regex(r"^\s*(?:r#)?cfg_attr\s*\("));
    if IGNORE.is_match(contents) {
        return true;
    }
    let Some(header) = CONDITIONAL.find(contents) else {
        return false;
    };
    let open = header.end() - 1;
    let Some(close) = closing_delimiter(contents, open, b'(', b')') else {
        return false;
    };
    let arguments = &contents[open + 1..close];
    // Only top-level commas introduce attributes. The first argument is the cfg predicate.
    let mut depth = 0;
    for (index, byte) in arguments.bytes().enumerate() {
        match byte {
            b'(' => depth += 1,
            b')' => depth -= 1,
            b',' if depth == 0 && is_ignore_attribute(&arguments[index + 1..]) => return true,
            _ => (),
        }
    }
    false
}

#[test]
fn rust_sources_forbid_ignored_tests() {
    let attribute = regex(r"#\s*(?:!\s*)?\[");
    for path in rust_files("src").chain(rust_files("tests")) {
        let source = read(path.to_str().expect("UTF-8 path"));
        let rust = rust_source(&source);
        for header in attribute.find_iter(&rust.code) {
            if let Some(end) = closing_delimiter(&rust.code, header.end() - 1, b'[', b']') {
                assert!(
                    !is_ignore_attribute(&rust.code[header.end()..end]),
                    "{}: forbidden ignore attribute at byte offset {}",
                    path.display(),
                    header.start()
                );
            }
        }
    }
}

#[test]
fn ignore_policy_covers_direct_and_conditional_attributes() {
    for contents in [
        "ignore",
        " /* comment */ ignore = \"reason\"",
        "r#ignore",
        "ignore()",
        "cfg_attr(test, ignore)",
        "cfg_attr(all(test, unix), inline, cfg_attr(unix, ignore = \"reason\"))",
    ] {
        assert!(
            is_ignore_attribute(&rust_source(contents).code),
            "{contents}"
        );
    }
    for contents in [
        "ignore_other",
        "cfg_attr(any(test, ignore), inline)",
        "doc = \"#[ignore]\"",
    ] {
        assert!(
            !is_ignore_attribute(&rust_source(contents).code),
            "{contents}"
        );
    }
}

fn lint_attribute_violations(path: &Path, rust: &RustSource<'_>) -> Vec<usize> {
    static ATTRIBUTE: LazyLock<Regex> = LazyLock::new(|| regex(r"#\s*(!\s*)?\["));
    static LINT: LazyLock<Regex> = LazyLock::new(|| {
        regex(concat!(
            r"\b(",
            "allow",
            "|",
            "expect",
            "|warn|deny|forbid",
            r")\s*\(([^)]*)\)"
        ))
    });
    static EXPECTED: LazyLock<Regex> = LazyLock::new(|| {
        regex(concat!(
            r"^\s*clippy",
            r"\s*::\s*struct_excessive_bools\s*,\s*reason\s*(=)\s*,?\s*$"
        ))
    });
    let code = &rust.code;
    let attributes: Vec<_> = ATTRIBUTE
        .captures_iter(code)
        .filter_map(|capture| {
            let header = capture.get(0)?;
            let end = closing_delimiter(code, header.end() - 1, b'[', b']')?;
            Some((
                header.start()..end + 1,
                header.end()..end,
                capture.get(1).is_some(),
            ))
        })
        .collect();
    let mut violations = Vec::new();
    for (index, (span, body, inner)) in attributes.iter().enumerate() {
        let contents = &code[body.clone()];
        let Some(lint) = LINT.captures(contents) else {
            continue;
        };
        let direct = contents.trim() == &lint[0];
        if !direct && !contents.trim_start().starts_with("cfg_attr") {
            continue;
        }
        let mut start = span.start;
        let mut end = span.end;
        for (previous, _, _) in attributes[..index].iter().rev() {
            if previous.end > start || !code[previous.end..start].trim().is_empty() {
                break;
            }
            start = previous.start;
        }
        for (following, _, _) in &attributes[index + 1..] {
            if following.start < end || !code[end..following.start].trim().is_empty() {
                break;
            }
            end = following.end;
        }
        let arguments = lint.get(2).expect("lint arguments");
        let valid_reason = EXPECTED
            .captures(arguments.as_str())
            .is_some_and(|expected| {
                let equals = expected.get(1).expect("reason assignment").end();
                let reason_start = body.start + arguments.start() + equals;
                let reason_end = body.start + arguments.end();
                let mut reasons = rust
                    .strings
                    .iter()
                    .filter(|(span, _)| span.start >= reason_start && span.end <= reason_end);
                reasons
                    .next()
                    .is_some_and(|(_, text)| *text == ENTITY_EXPECT_REASON)
                    && reasons.next().is_none()
            });
        if path.parent() != Some(Path::new("src/entities"))
            || *inner
            || !direct
            || &lint[1] != "expect"
            || !valid_reason
            || !entity_model_with_bool_fields(&code[end..], &code[start..end])
        {
            violations.push(span.start);
        }
    }
    violations
}

#[test]
fn rust_sources_only_use_the_entity_lint_expectation() {
    for path in rust_files("src").chain(rust_files("tests")) {
        let source = read(path.to_str().expect("UTF-8 path"));
        let violations = lint_attribute_violations(&path, &rust_source(&source));
        assert_eq!(
            violations,
            [] as [usize; 0],
            "{}: forbidden lint attributes at byte offsets {violations:?}",
            path.display()
        );
    }
}

#[test]
fn lint_policy_rejects_attributes_outside_the_entity_exception() {
    let permitted = format!(
        concat!(
            "#[derive(Debug, DeriveEntityModel)]\n",
            "#[",
            "expect(clippy::",
            "struct_excessive_bools, reason = {:?})]\n",
            "pub struct Model {{ a: bool, b: bool, c: bool, d: bool }}",
        ),
        ENTITY_EXPECT_REASON
    );
    let entity = Path::new("src/entities/example.rs");
    assert_eq!(
        lint_attribute_violations(entity, &rust_source(&permitted)),
        [] as [usize; 0]
    );
    for path in [
        "src/api/example.rs",
        "tests/example.rs",
        "src/entities/nested/example.rs",
    ] {
        assert_ne!(
            lint_attribute_violations(Path::new(path), &rust_source(&permitted)),
            [] as [usize; 0]
        );
    }
    for source in [
        concat!("#[", "allow(clippy::", "all)] fn f() {}").to_owned(),
        concat!("#![", "allow(clippy::", "all)]").to_owned(),
        concat!("#![", "allow(dead_code)]").to_owned(),
        concat!("#![", "expect(clippy::", "all)]").to_owned(),
        concat!("#[cfg_attr(test, ", "allow(clippy::", "all))] fn f() {}").to_owned(),
        permitted.replace("pub struct Model", "struct Model"),
        permitted.replace("struct Model", "struct Other"),
        permitted.replace("DeriveEntityModel", "Clone"),
        permitted.replace("d: bool", "d: u8"),
        permitted.replace(ENTITY_EXPECT_REASON, "different reason"),
    ] {
        assert_ne!(
            lint_attribute_violations(entity, &rust_source(&source)),
            [] as [usize; 0],
            "{source}"
        );
    }
}

fn production_code_violations(code: &str) -> Vec<&str> {
    static FORBIDDEN: LazyLock<Regex> = LazyLock::new(|| {
        regex(concat!(
            r"\.\s*(?:unwrap|expect)\s*\(",
            r"|\b(?:panic|todo|unimplemented|dbg)\s*!\s*[(\[{]",
            r"|\bunsafe",
            r"\s*(?:\{|\b(?:fn|impl)\b)",
        ))
    });
    FORBIDDEN.find_iter(code).map(|m| m.as_str()).collect()
}

#[test]
fn rust_production_code_is_panic_free_and_safe() {
    for path in rust_files("src") {
        let source = read(path.to_str().expect("UTF-8 path"));
        let rust = rust_source(&source);
        let end = test_module_offset(&rust)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()))
            .unwrap_or(rust.code.len());
        let violations = production_code_violations(&rust.code[..end]);
        assert_eq!(
            violations,
            [] as [&str; 0],
            "{}: forbidden Rust constructs {violations:?}",
            path.display()
        );
    }
}

#[test]
fn production_check_rejects_panics_and_unsafe_code() {
    for source in [
        concat!("value.", "unwrap /* comment */ ()"),
        concat!("value.", "expect(\"message\")"),
        concat!("panic", "!(\"message\")"),
        concat!("todo", "!()"),
        concat!("unimplemented", "!()"),
        concat!("dbg", "!(value)"),
        concat!("unsafe", " { operation(); }"),
        concat!("unsafe", " fn f() {}"),
        concat!("unsafe", " impl Trait for Type {}"),
    ] {
        assert_eq!(
            production_code_violations(&rust_source(source).code).len(),
            1,
            "{source}"
        );
    }
    let ignored = concat!(
        "// value.",
        "unwrap()\n",
        "/* outer /* ",
        "panic!() */ ",
        "todo!() */\n",
        "let cooked = \"\\\"value.",
        "expect()\";\n",
        "let raw = r##\"unsafe",
        " { } \"#\"##;\n",
        "let character = '\"'; let label = 'x';",
    );
    assert_eq!(
        production_code_violations(&rust_source(ignored).code),
        [] as [&str; 0]
    );
}

const RAW_SQL_MARKERS: &str = concat!(
    r"\bStatement",
    r"\s*::\s*from_\w*\b",
    r"|\b(?:execute_raw|query_raw|query_one_raw|query_all_raw|execute_unprepared|from_raw_sql)\b",
    r"|\bExpr",
    r"\s*::\s*cust\w*\b",
);
const SQL_SHAPES: &str = concat!(
    r"(?is)\b(?:INSERT",
    r"(?:\s|\\[nrt])+INTO\b|DELETE",
    r"(?:\s|\\[nrt])+FROM\b",
    r"|UPDATE",
    r"\b[^;]*?(?:\b|\\[nrt])SET\b|SELECT",
    r"\b[^;]*?(?:\b|\\[nrt])FROM\b)",
    r"|^\s*(?:SELECT\s+|PRAGMA\s+|(?:CREATE|ALTER|DROP)\s+(?:TEMP(?:ORARY)?\s+)?(?:TABLE|INDEX|VIEW|TRIGGER|SCHEMA|DATABASE)\b)",
);
const RAW_SQL_ALLOWED: &[&str] = &[];

fn raw_sql_violations<'a>(rust: &'a RustSource<'_>, end: usize) -> Vec<&'a str> {
    static MARKER: LazyLock<Regex> = LazyLock::new(|| regex(RAW_SQL_MARKERS));
    static SQL: LazyLock<Regex> = LazyLock::new(|| regex(SQL_SHAPES));
    let code_matches = MARKER.find_iter(&rust.code[..end]);
    let string_matches = rust
        .strings
        .iter()
        .take_while(|(span, _)| span.start < end)
        .filter(|(_, text)| *text != "SELECT 1")
        .flat_map(|(_, text)| SQL.find_iter(text));
    code_matches
        .chain(string_matches)
        .map(|m| m.as_str())
        .collect()
}

fn raw_sql_allowance(path: &str) -> Option<&'static str> {
    RAW_SQL_ALLOWED.iter().copied().find(|entry| path == *entry)
}

fn production_raw_sql() -> impl Iterator<Item = (String, Vec<String>)> {
    rust_files("src").map(|path| {
        let path = path
            .iter()
            .map(|part| part.to_str().expect("UTF-8 path"))
            .collect::<Vec<_>>()
            .join("/");
        let source = read(&path);
        let rust = rust_source(&source);
        let violations = raw_sql_violations(&rust, rust.code.len())
            .into_iter()
            .map(str::to_owned)
            .collect();
        (path, violations)
    })
}

#[test]
fn source_uses_typed_queries() {
    for (path, violations) in production_raw_sql() {
        assert!(
            violations.is_empty() || raw_sql_allowance(&path).is_some(),
            "{path}: raw SQL {violations:?}"
        );
    }
}

#[test]
fn raw_sql_check_rejects_raw_apis_and_sql_literals() {
    for source in [
        concat!("Statement::", "from_string(db, query)"),
        concat!("Statement::", "from_sql_and_values(db, query, values)"),
        concat!("db.execute_", "raw(statement)"),
        concat!("db.query_", "raw(statement)"),
        concat!("db.query_one_", "raw(statement)"),
        concat!("db.query_all_", "raw(statement)"),
        concat!("db.execute_", "unprepared(query)"),
        concat!("Entity::from_", "raw_sql(statement)"),
        concat!("Expr::", "cust_with_values(query, values)"),
        concat!("\"insert", " into records values (1)\""),
        concat!("\"UPDATE", " records\\nSET active = true\""),
        concat!("r#\"SELECT", " *\nFROM records\"#"),
        concat!("\"DELETE", " FROM records\""),
        concat!("\"ALTER", " TABLE records ADD COLUMN active BOOLEAN\""),
        concat!("\"PRAGMA", " foreign_keys\""),
        concat!("\"SELECT", " 1 + 1\""),
    ] {
        let rust = rust_source(source);
        assert_eq!(raw_sql_violations(&rust, source.len()).len(), 1, "{source}");
    }
    let source = r#""SELECT 1""#;
    assert_eq!(
        raw_sql_violations(&rust_source(source), source.len()),
        [] as [&str; 0]
    );
    let source = concat!(
        "// SELECT",
        " * FROM records\n\"Statement::",
        "from_string\""
    );
    assert_eq!(
        raw_sql_violations(&rust_source(source), source.len()),
        [] as [&str; 0]
    );
}

fn syntax_errors(relative: &str, source: &str) -> Vec<String> {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, SourceType::cjs()).parse();
    parsed
        .diagnostics
        .iter()
        .map(|error| {
            let offset = (error
                .labels
                .first()
                .map_or(0, oxc_span::LabeledSpan::offset) as usize)
                .min(source.len());
            let prefix = &source.as_bytes()[..offset];
            let line = prefix.split(|byte| *byte == b'\n').count();
            let column = prefix
                .iter()
                .rposition(|byte| *byte == b'\n')
                .map_or(offset + 1, |newline| offset - newline);
            format!("{relative}:{line}:{column} {error}")
        })
        .collect()
}

#[test]
fn dashboard_assets_exist() {
    for path in ["static/app.js", "static/index.html", "static/style.css"] {
        assert!(repo_path(path).is_file(), "missing dashboard asset {path}");
    }
}

#[test]
fn app_js_parses_without_syntax_errors() {
    let errors = syntax_errors("static/app.js", &read("static/app.js"));
    assert_eq!(errors, [] as [String; 0], "{}", errors.join("\n"));
}

#[test]
fn the_syntax_check_rejects_broken_javascript() {
    let errors = syntax_errors("fixture.js", "const ok = true;\nconst broken = ;");
    assert!(
        errors
            .iter()
            .any(|error| error.starts_with("fixture.js:2:")),
        "{errors:?}"
    );
}

fn js_tokens(source: &str) -> Vec<&str> {
    let allocator = Allocator::default();
    let parsed = Parser::new(&allocator, source, SourceType::mjs())
        .with_config(TokensParserConfig)
        .parse();
    parsed
        .tokens
        .iter()
        .map(|token| &source[token.start() as usize..token.end() as usize])
        .collect()
}

fn quoted_capture<'a>(captures: &regex::Captures<'a>) -> &'a str {
    captures
        .iter()
        .skip(1)
        .flatten()
        .next()
        .expect("quoted value")
        .as_str()
}

fn html_ids(source: &str) -> impl Iterator<Item = &str> {
    static ID: LazyLock<Regex> =
        LazyLock::new(|| regex(r#"(?:^|[\s<])id\s*=\s*(?:"([^"]+)"|'([^']+)')"#));
    ID.captures_iter(source)
        .map(|captures| quoted_capture(&captures))
        .filter(|id| !id.contains("${"))
}

fn missing_dom_ids<'a>(html: &'a str, js: &'a str) -> BTreeSet<&'a str> {
    static ASSIGNED: LazyLock<Regex> =
        LazyLock::new(|| regex(r#"\.id\s*=\s*(?:"([^"]+)"|'([^']+)'|`([^`]+)`)"#));
    static LOOKUP: LazyLock<Regex> =
        LazyLock::new(|| regex(r#"\b(?:el|getElementById)\s*\(\s*(?:"([^"]+)"|'([^']+)')\s*\)"#));
    let declared: BTreeSet<_> = html_ids(html)
        .chain(html_ids(js))
        .chain(
            ASSIGNED
                .captures_iter(js)
                .map(|captures| quoted_capture(&captures)),
        )
        .filter(|id| !id.contains("${"))
        .collect();
    LOOKUP
        .captures_iter(js)
        .map(|captures| quoted_capture(&captures))
        .filter(|id| !id.contains("${") && !declared.contains(id))
        .collect()
}

#[test]
fn every_get_element_by_id_target_is_declared_in_html_or_rendered_by_js() {
    let html = read("static/index.html");
    let js = read("static/app.js");
    let missing = missing_dom_ids(&html, &js);
    assert!(
        missing.is_empty(),
        "DOM lookups have no declared IDs: {missing:?}"
    );
}

#[test]
fn dom_id_check_rejects_missing_single_and_double_quoted_ids() {
    let js = r#"
        el('single-el'); el("double-el");
        document.getElementById('single-get'); document.getElementById("double-get");
        panel("no"); model('no'); el('${dynamic}');
        el('html'); el("rendered"); el('assigned');
        node.innerHTML = `<div id='rendered'></div>`; node.id = "assigned";
    "#;
    assert_eq!(
        missing_dom_ids(r#"<div id="html"></div>"#, js),
        BTreeSet::from(["single-el", "double-el", "single-get", "double-get"])
    );
}

#[test]
fn rendered_form_ids_are_referenced() {
    let html = read("static/index.html");
    let js = read("static/app.js");
    let static_ids: BTreeSet<_> = html_ids(&html).collect();
    let lookup = regex(
        r##"\b(?:getElementById\s*\(\s*(?:"([^"]+)"|'([^']+)')\s*\)|querySelector\s*\(\s*(?:"#([\w-]+)|'#([\w-]+)))"##,
    );
    let queried: BTreeSet<_> = lookup
        .captures_iter(&js)
        .map(|capture| quoted_capture(&capture))
        .collect();
    let unqueried: BTreeSet<_> = html_ids(&js)
        .filter(|id| !static_ids.contains(id) && !queried.contains(id))
        .collect();
    assert!(
        unqueried.is_empty(),
        "unqueried rendered IDs: {unqueried:?}"
    );
}

fn missing_tab_panels(html: &str) -> BTreeSet<String> {
    static TAB: LazyLock<Regex> =
        LazyLock::new(|| regex(r#"(?:^|\s)data-tab\s*=\s*(?:"([\w-]+)"|'([\w-]+)')"#));
    let ids: BTreeSet<_> = html_ids(html).collect();
    TAB.captures_iter(html)
        .map(|captures| format!("tab-{}", quoted_capture(&captures)))
        .filter(|panel| !ids.contains(panel.as_str()))
        .collect()
}

#[test]
fn every_tab_button_in_index_html_has_a_matching_panel() {
    let js = read("static/app.js");
    let lookup = regex(r#"getElementById\(\s*["']tab-["']\s*\+\s*tabName\s*\)"#);
    assert!(
        lookup.is_match(&js),
        "expected the dynamic tab panel lookup"
    );
    let html = read("static/index.html");
    assert!(html.contains("data-tab="), "expected dashboard tabs");
    let missing = missing_tab_panels(&html);
    assert!(missing.is_empty(), "missing tab panels: {missing:?}");
}

#[test]
fn tab_pairing_rejects_a_missing_panel() {
    let html = r#"<button data-tab="keys"></button><button data-tab='rules'></button><div id='tab-rules'></div>"#;
    assert_eq!(
        missing_tab_panels(html),
        BTreeSet::from(["tab-keys".to_owned()])
    );
}

fn subpath_violations(js: &str) -> Vec<&'static str> {
    let mut violations = Vec::new();
    let fetches = regex(r"\bfetch\s*\(").find_iter(js).count();
    let prefixed = regex(r"\bfetch\s*\(\s*`\$\{this\.requestBase\}\$\{path\}`\s*,")
        .find_iter(js)
        .count();
    if fetches == 0 || fetches != prefixed {
        violations.push("fetch URL must interpolate this.requestBase and path");
    }
    let expected = [
        (
            "this.requestBase = SyncClient.deriveRequestBase()",
            "derive the request base",
        ),
        (
            "const path = window.location.pathname",
            "read the dashboard location",
        ),
        (
            "this.signingBase = SyncClient.normalizeBasePath(override)",
            "initialize an independent signing base",
        ),
        (
            "this.signingBase = normalized",
            "apply the signing override",
        ),
        (
            r#"localStorage.getItem("simply_ip_sync_api_base")"#,
            "read the stored override",
        ),
        (
            r#"localStorage.setItem("simply_ip_sync_api_base", normalized)"#,
            "persist the override",
        ),
        (
            r"encode(`${method}\n${this.signingBase}${path}\n${timestamp}\n`)",
            "sign the path with the signing base",
        ),
        (
            "concatBytes(message, bodyBytes)",
            "include the body in the signature",
        ),
        (
            "hmacSha256Hex(this.signingSecret, full)",
            "sign the encoded message",
        ),
    ];
    violations.extend(
        expected
            .into_iter()
            .filter_map(|(fragment, diagnostic)| (!js.contains(fragment)).then_some(diagnostic)),
    );
    violations
}

#[test]
fn dashboard_requests_and_signatures_use_independent_bases() {
    let violations = subpath_violations(&read("static/app.js"));
    assert_eq!(violations, [] as [&str; 0], "{violations:?}");
}

#[test]
fn subpath_check_rejects_root_relative_fetches_and_shared_bases() {
    let js = read("static/app.js");
    for (original, broken, diagnostic) in [
        ("`${this.requestBase}${path}`", "'/api/keys'", "fetch URL"),
        (
            r"encode(`${method}\n${this.signingBase}${path}",
            r"encode(`${method}\n${this.requestBase}${path}",
            "sign the path",
        ),
    ] {
        let violations = subpath_violations(&js.replace(original, broken));
        assert!(
            violations.iter().any(|error| error.starts_with(diagnostic)),
            "{violations:?}"
        );
    }
}

const HTML_TAG_TAIL: &str = r#"(?:[^>"']|"[^"]*"|'[^']*')*>"#;

fn html_attributes(tag: &str) -> impl Iterator<Item = (&str, Option<&str>)> {
    static ATTRIBUTE: LazyLock<Regex> = LazyLock::new(|| {
        regex(r#"\s+([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+)))?"#)
    });
    ATTRIBUTE.captures_iter(tag).map(|attr| {
        (
            attr.get(1).expect("attribute name").as_str(),
            attr.iter()
                .skip(2)
                .flatten()
                .next()
                .map(|value| value.as_str()),
        )
    })
}

#[test]
fn login_form_exposes_an_optional_api_base_override_field() {
    let html = read("static/index.html");
    let input = regex(&format!(r"(?i)<input\b{HTML_TAG_TAIL}"));
    let field = input
        .find_iter(&html)
        .find(|tag| {
            html_attributes(tag.as_str()).any(|(name, value)| {
                name.eq_ignore_ascii_case("id") && value == Some("login-api-base")
            })
        })
        .expect("index.html must have an #login-api-base input");
    assert!(
        html_attributes(field.as_str()).all(|(name, _)| !name.eq_ignore_ascii_case("required")),
        "#login-api-base must be optional"
    );
}

fn literal_text(token: &str) -> Option<&str> {
    let first = token.as_bytes().first()?;
    if matches!(first, b'\'' | b'"' | b'`') {
        Some(
            token[1..]
                .strip_suffix(char::from(*first))
                .unwrap_or(&token[1..]),
        )
    } else {
        None
    }
}

fn key_route(token: &str) -> bool {
    literal_text(token)
        .and_then(|path| path.strip_prefix("/api/keys"))
        .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with(['/', '?']))
}

fn master_property(tokens: &[&str]) -> bool {
    tokens.iter().enumerate().any(|(index, token)| {
        let next = tokens.get(index + 1).copied();
        let previous = index.checked_sub(1).and_then(|i| tokens.get(i)).copied();
        let property = *token == "is_master" || literal_text(token) == Some("is_master");
        property
            && match (previous, next) {
                (Some("{" | ","), Some(":" | "," | "}")) | (Some("."), Some("=")) => true,
                (Some("["), Some("]")) => {
                    tokens.get(index + 2) == Some(&"=") || tokens.get(index + 2) == Some(&":")
                }
                _ => false,
            }
    })
}

fn payload_includes_master(tokens: &[&str], payload: &[&str], call: usize) -> bool {
    if master_property(payload)
        || payload
            .windows(2)
            .any(|pair| pair[0] == "..." && payload_includes_master(tokens, &pair[1..], call))
        || payload.windows(5).any(|pair| {
            pair[..4] == ["JSON", ".", "stringify", "("]
                && payload_includes_master(tokens, &pair[4..], call)
        })
    {
        return true;
    }
    let [name] = payload else {
        return false;
    };
    let Some((binding, _)) = tokens[..call]
        .windows(3)
        .enumerate()
        .rev()
        .find(|(index, window)| {
            matches!(window[0], "const" | "let" | "var")
                && window[1] == *name
                && window[2] == "="
                && value_end(&tokens[*index..call], &["}"]) == call - index
        })
    else {
        return false;
    };
    let initializer = &tokens[binding + 3..call];
    let end = value_end(initializer, &[";", ","]);
    let mutations = &initializer[end..];
    payload_includes_master(tokens, &initializer[..end], binding)
        || mutations.iter().enumerate().any(|(index, token)| {
            token == name
                && match &mutations[index + 1..] {
                    [".", "is_master", "=", ..] => true,
                    ["[", key, "]", "=", ..] => literal_text(key) == Some("is_master"),
                    ["=", rhs @ ..] => {
                        let start = binding + 3 + end + index + 2;
                        payload_includes_master(tokens, &rhs[..value_end(rhs, &[";", "}"])], start)
                    }
                    _ => false,
                }
        })
}

fn key_payload_violations(js: &str) -> Vec<&str> {
    let tokens = js_tokens(js);
    tokens
        .windows(2)
        .enumerate()
        .filter_map(|(index, pair)| {
            let [operation, "("] = pair else {
                return None;
            };
            let args = &tokens[index + 2..];
            let route_index = match *operation {
                "post" | "put" | "patch" | "fetch" => 0,
                "request"
                    if args
                        .first()
                        .and_then(|method| literal_text(method))
                        .is_some_and(|m| matches!(m, "POST" | "PUT" | "PATCH")) =>
                {
                    2
                }
                _ => return None,
            };
            let route = args.get(route_index)?;
            if !key_route(route) {
                return None;
            }
            // A template route can contain one or more interpolated expressions.
            let rest = &args[route_index..];
            let comma = value_end(rest, &[",", ")"]);
            if rest.get(comma) != Some(&",") {
                return None;
            }
            let payload = rest.get(comma + 1..)?;
            let end = value_end(payload, &[",", ")"]);
            payload_includes_master(&tokens, &payload[..end], index).then_some(*route)
        })
        .collect()
}

#[test]
fn the_dashboard_never_sends_is_master_in_a_key_payload() {
    let js = read("static/app.js");
    let violations = key_payload_violations(&js);
    assert_eq!(
        violations,
        [] as [&str; 0],
        "is_master sent in key payloads: {violations:?}"
    );
}

#[test]
fn key_payload_check_rejects_writing_is_master_but_accepts_reads() {
    let js = r"
        client.post('/api/keys', {is_master: me.is_master});
        const payload = { name: 'updated' };
        payload['is_master'] = true;
        client.put(`/api/keys/${existing.id}`, payload);
        const body = { 'is_master': true };
        client.patch('/api/keys/example', body);
        client.post('/api/keys', { ...body });
        fetch('/api/keys', { method: 'POST', body: JSON.stringify(body) });
        let replacement = {};
        replacement = { ['is_master']: true };
        client.request('PUT', '/api/keys/example', replacement);
        { const payload = { is_master: true }; client.post('/api/other', payload); }
        client.post('/api/other', {is_master: true});
        client.post('/api/keys', { name: existing?.is_master ? 'master' : 'regular' });
        if (profile.is_master || me.is_master) client.get('/api/keys');
    ";
    assert_eq!(key_payload_violations(js).len(), 6);
}

#[test]
fn key_payload_check_covers_the_dashboard_create_and_update_forms() {
    let js = read("static/app.js");
    for field in [
        "name: document.getElementById(\"kf-name\").value.trim(),",
        "bound_ips: document.getElementById(\"kf-bound-ips\").value.trim() }",
    ] {
        let broken = js.replace(field, &format!("is_master: true, {field}"));
        assert_ne!(js, broken, "expected dashboard form field {field}");
        assert_ne!(key_payload_violations(&broken), [] as [&str; 0], "{field}");
    }
}

fn external_url(url: &str) -> bool {
    let url = url.trim_start().to_ascii_lowercase();
    ["https://", "http://", "//", "wss://", "ws://"]
        .iter()
        .any(|prefix| url.starts_with(prefix))
}

fn js_external_urls(source: &str) -> Vec<&str> {
    let tokens = js_tokens(source);
    tokens
        .iter()
        .enumerate()
        .filter_map(|(index, token)| {
            let url = literal_text(token)?;
            if !external_url(url) {
                return None;
            }
            let active = match &tokens[..index] {
                [.., "fetch" | "WebSocket" | "EventSource" | "import", "("]
                | [.., "new", "WebSocket" | "EventSource"]
                | [.., "import" | "from"] => true,
                [.., "[", property, "]", "="] => {
                    matches!(literal_text(property), Some("src" | "href"))
                }
                [.., property, "=" | ":"] => {
                    matches!(*property, "src" | "href")
                        || matches!(literal_text(property), Some("src" | "href"))
                }
                _ => false,
            };
            active.then_some(url)
        })
        .collect()
}

fn external_asset_violations<'a>(source: &'a str, extension: &str) -> Vec<&'a str> {
    static BANNED: LazyLock<Regex> = LazyLock::new(|| {
        regex(
            r"(?i)fonts\.(?:googleapis|gstatic)|cdn\.jsdelivr|unpkg\.com|cdnjs\.cloudflare|data:image/svg\+xml",
        )
    });
    static CSS: LazyLock<Regex> =
        LazyLock::new(|| regex(r#"(?i)@import\b|\burl\(\s*['"]?\s*(?:https?:)?//"#));
    static TAG: LazyLock<Regex> = LazyLock::new(|| {
        regex(&format!(
            r"(?i)<(?:script|link|img|iframe|source|object)\b{HTML_TAG_TAIL}"
        ))
    });
    let mut violations: Vec<_> = BANNED
        .find_iter(source)
        .chain(CSS.find_iter(source))
        .map(|m| m.as_str())
        .collect();
    if matches!(extension, "html" | "js") {
        for tag in TAG.find_iter(source) {
            for (name, value) in html_attributes(tag.as_str()) {
                let name = name.to_ascii_lowercase();
                if let Some(value) = value {
                    match name.as_str() {
                        "src" | "href" | "data" if external_url(value) => violations.push(value),
                        "srcset" => {
                            violations.extend(value.split(',').filter(|url| external_url(url)));
                        }
                        _ => (),
                    }
                }
            }
        }
    }
    if extension == "js" {
        violations.extend(js_external_urls(source));
    }
    violations
}

#[test]
fn frontend_has_no_external_assets_or_svg_data_uris() {
    for path in files_under("static", false) {
        if let Some(extension @ ("html" | "css" | "js")) =
            path.extension().and_then(|ext| ext.to_str())
        {
            let source = read(path.to_str().expect("UTF-8 path"));
            let violations = external_asset_violations(&source, extension);
            assert_eq!(
                violations,
                [] as [&str; 0],
                "{}: forbidden frontend assets {violations:?}",
                path.display()
            );
        }
    }
}

fn inline_style_violations<'a>(source: &'a str, extension: &str) -> Vec<&'a str> {
    static STYLE_ATTR: LazyLock<Regex> = LazyLock::new(|| regex(r"(?i)\bstyle\s*="));
    static STYLE_PROP: LazyLock<Regex> = LazyLock::new(|| regex(r"\.style\."));

    let mut violations: Vec<_> = STYLE_ATTR.find_iter(source).map(|m| m.as_str()).collect();
    if extension == "js" {
        violations.extend(STYLE_PROP.find_iter(source).map(|m| m.as_str()));
    }
    violations
}

#[test]
fn frontend_has_no_inline_styles() {
    for path in files_under("static", true) {
        if let Some(extension @ ("html" | "js")) = path.extension().and_then(|ext| ext.to_str()) {
            let source = read(path.to_str().expect("UTF-8 path"));
            let violations = inline_style_violations(&source, extension);
            assert_eq!(
                violations,
                [] as [&str; 0],
                "{}: forbidden inline styles (violates strict CSP style-src 'self'): {violations:?}",
                path.display()
            );
        }
    }
}

#[test]
fn inline_style_check_rejects_html_and_js_styles() {
    assert_eq!(
        inline_style_violations(r#"<div style="display:flex"></div>"#, "html"),
        vec!["style="]
    );
    assert_eq!(
        inline_style_violations(r#"el.style.display = "none";"#, "js"),
        vec![".style."]
    );
    assert_eq!(
        inline_style_violations(r#"<div class="hidden"></div>"#, "html"),
        [] as [&str; 0]
    );
}

#[test]
fn offline_asset_check_rejects_external_resources_and_svg_data() {
    for (extension, source) in [
        (
            "html",
            "fonts.googleapis fonts.gstatic cdn.jsdelivr unpkg.com cdnjs.cloudflare",
        ),
        ("css", "background: url(data:image/svg+xml;base64,abc)"),
        ("css", "@import 'local.css';"),
        ("css", "background: url( 'https://example.test/bg' );"),
        ("css", "background: url(//example.test/bg);"),
        (
            "html",
            "<script src='https://example.test/app.js'></script>",
        ),
        (
            "html",
            "<link href=//example.test/style.css rel=stylesheet>",
        ),
        ("html", "<img src='http://example.test/img'>"),
        ("html", "<iframe src=//example.test/frame></iframe>"),
        (
            "html",
            "<source srcset='/local.png 1x, //example.test/large.png 2x'>",
        ),
        (
            "html",
            "<object data='https://example.test/plugin'></object>",
        ),
        ("js", "fetch (\n 'https://example.test/data');"),
        ("js", "new WebSocket('wss://example.test/socket');"),
        ("js", "new EventSource(`http://example.test/events`);"),
        ("js", "import('https://example.test/module.js');"),
        ("js", "import x from 'https://example.test/module.js';"),
        ("js", "node.src = 'https://example.test/img';"),
        ("js", "node.href = '//example.test/page';"),
        (
            "js",
            "node.innerHTML = `<img src='http://example.test/image'>`;",
        ),
    ] {
        assert_ne!(
            external_asset_violations(source, extension),
            [] as [&str; 0],
            "{source}"
        );
    }
    let benign = r#"const help = `<input placeholder="https://..."><code>http://...:2375</code>`;
        const example = "http://127.0.0.1:8080";
        const svg = `<svg xmlns="http://www.w3.org/2000/svg"></svg>`;
        const local = `<img src="./local.png" alt="try https://example.test">`;
        fetch(this.requestBase + path);"#;
    assert_eq!(external_asset_violations(benign, "js"), [] as [&str; 0]);
}

const FORBIDDEN_CRATES: [&str; 3] = ["chrono-tz", "sea-orm-migration", "tokio-cron-scheduler"];

#[test]
fn dependency_lockfile_and_rust_paths_exclude_removed_crates() {
    let lock = read("Cargo.lock");
    for name in FORBIDDEN_CRATES {
        assert!(
            !lock
                .lines()
                .any(|line| line == format!("name = \"{name}\"")),
            "{name} in Cargo.lock"
        );
    }

    let import = regex(r"\b(?:chrono|chrono_tz|sea_orm_migration|tokio_cron_scheduler)\s*::");
    for root in ["src", "tests"] {
        for path in files_under(root, true) {
            if path.extension().is_some_and(|extension| extension == "rs") {
                let source = std::fs::read_to_string(&path).expect("read Rust source");
                assert!(
                    !import.is_match(&source),
                    "removed dependency path in {}",
                    path.display()
                );
            }
        }
    }
}

#[test]
fn cargo_audit_has_no_advisory_exclusions() {
    let other_ignored =
        regex(r"(?mi)--ignore-(?:unmaintained|unsound|yanked)\b|\bignore\s*=|^\s*ignore\s*:");
    let rustsec_ignored = regex(
        r"(?mi)--ignore(?:-(?:unmaintained|unsound|yanked))?[\s=]+(?:['\x22])?(RUSTSEC-\d{4}-\d+)",
    );
    let paths = [repo_path(".cargo/audit.toml")]
        .into_iter()
        .chain(
            files_under(".github/workflows", true)
                .into_iter()
                .chain(files_under(".forgejo/workflows", true))
                .filter(|path| {
                    matches!(
                        path.extension().and_then(|extension| extension.to_str()),
                        Some("yml" | "yaml")
                    )
                }),
        )
        .chain(
            files_under("scripts", false)
                .into_iter()
                .filter(|path| path.extension().is_some_and(|extension| extension == "sh")),
        )
        .chain(files_under(".githooks", true));
    for path in paths {
        let source = std::fs::read_to_string(&path).expect("read audit policy input");
        assert!(
            !other_ignored.is_match(&source),
            "advisory exclusion in {}",
            path.display()
        );
        for cap in rustsec_ignored.captures_iter(&source) {
            let advisory = &cap[1];
            assert!(
                advisory.eq_ignore_ascii_case("RUSTSEC-2026-0543"),
                "unexpected advisory exclusion {advisory} in {}",
                path.display()
            );
        }
    }
}

#[test]
fn cargo_tree_uncompiled_guards_are_present_in_all_gates() {
    let lock_guards = [
        "[ -f Cargo.lock ] || cargo generate-lockfile --quiet",
        "rm -f Cargo.lock && cargo generate-lockfile --quiet",
    ];
    let chrono_guard =
        "check_uncompiled chrono cargo tree --prefix none --format '{p}' --target all -i chrono";
    let arrow_guard =
        "check_uncompiled arrow cargo tree --prefix none --format '{p}' --target all -i arrow";
    let gate_paths = [
        ".forgejo/workflows/ci-audit.yml",
        ".github/workflows/ci.yml",
        "scripts/pre_push.sh",
        "scripts/test_e2e.sh",
    ];
    for rel in gate_paths {
        let raw = read(rel);
        let source: String = raw
            .lines()
            .filter(|line| !line.trim_start().starts_with('#'))
            .map(|line| {
                if std::path::Path::new(rel)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("yml"))
                {
                    strip_yaml_comment(line)
                } else {
                    line
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        let lock_pos = lock_guards
            .iter()
            .filter_map(|guard| source.find(guard))
            .min()
            .unwrap_or_else(|| panic!("missing lockfile guard in {rel}"));
        let chrono_pos = source
            .find(chrono_guard)
            .unwrap_or_else(|| panic!("missing chrono tree guard in {rel}"));
        let arrow_pos = source
            .find(arrow_guard)
            .unwrap_or_else(|| panic!("missing arrow tree guard in {rel}"));
        let audit_re = regex(r"(?m)^\s*cargo audit --deny warnings --ignore RUSTSEC-2026-0543\b");
        let audit_pos = audit_re.find(&source).map_or_else(
            || panic!("missing cargo audit command in {rel}"),
            |m| m.start(),
        );
        assert!(
            lock_pos < chrono_pos && lock_pos < arrow_pos && lock_pos < audit_pos,
            "lockfile generation must precede cargo tree and cargo audit in {rel}"
        );
        let fn_start = source
            .find("check_uncompiled()")
            .unwrap_or_else(|| panic!("missing check_uncompiled() function in {rel}"));
        let fn_body = &source[fn_start..chrono_pos];
        assert!(
            !fn_body.contains("2>&1"),
            "check_uncompiled() must keep stdout and stderr separate (no 2>&1) in {rel}"
        );
        assert!(
            fn_body.contains("CARGO_TERM_COLOR=never"),
            "missing CARGO_TERM_COLOR=never in check_uncompiled() in {rel}"
        );
        assert!(
            fn_body.contains("warning: nothing to print."),
            "missing 'warning: nothing to print.' check in check_uncompiled() in {rel}"
        );
        assert!(
            fn_body.contains("rc\" -ne 101"),
            "missing exit code 101 check in check_uncompiled() in {rel}"
        );
        assert!(
            fn_body.contains("did not match any packages"),
            "missing 'did not match any packages' check in check_uncompiled() in {rel}"
        );
        if rel == ".github/workflows/ci.yml" {
            let audit_step_re = regex(r"(?s)- name:\s*Dependency audit\s+shell:\s*bash\b");
            assert!(
                audit_step_re.is_match(&source),
                "Dependency audit step in {rel} must declare 'shell: bash'"
            );
        }
    }
}

fn strip_yaml_comment(raw: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut prev = None;
    for (idx, ch) in raw.char_indices() {
        if escaped {
            escaped = false;
            prev = Some(ch);
            continue;
        }
        if ch == '\\' && in_double {
            escaped = true;
            prev = Some(ch);
            continue;
        }
        if ch == '\'' && !in_double {
            in_single = !in_single;
        } else if ch == '"' && !in_single {
            in_double = !in_double;
        } else if ch == '#' && !in_single && !in_double && prev.is_none_or(char::is_whitespace) {
            return &raw[..idx];
        }
        prev = Some(ch);
    }
    raw
}

fn workflow_action_pin_check(source: &str) -> (Vec<String>, usize) {
    let uses_line = regex(r"^\s*(?:-\s*(?:\{\s*)?|\{\s*)?uses:\s*([^,}\s]+)");
    let flow_uses = regex(r"^\s*(?:-\s*)?\{[^}]*,\s*uses:\s*([^,}\s]+)");
    let pinned_ref = regex(r"^[^@\s]+@[0-9a-f]{40}$");
    let pinned_docker = regex(r"^docker://[^\s@]+@sha256:[0-9a-f]{64}$");
    let mut violations = Vec::new();
    let mut checked = 0;
    for (index, raw) in source.lines().enumerate() {
        let cleaned = strip_yaml_comment(raw);
        let Some(capture) = uses_line
            .captures(cleaned)
            .or_else(|| flow_uses.captures(cleaned))
        else {
            continue;
        };
        checked += 1;
        let target = capture[1].trim().trim_matches(['\'', '"']);
        if target.starts_with("./") {
            continue;
        }
        if target.starts_with("docker://") {
            if !pinned_docker.is_match(target) {
                violations.push(format!(
                    "line {}: docker:// action ref must be pinned by sha256 digest: `{target}`",
                    index + 1
                ));
            }
            continue;
        }
        if target.ends_with("@main") {
            violations.push(format!(
                "line {}: mutable @main action ref `{target}`",
                index + 1
            ));
        } else if !pinned_ref.is_match(target) {
            violations.push(format!(
                "line {}: action ref must be pinned to a 40-hex commit SHA: `{target}`",
                index + 1
            ));
        }
    }
    (violations, checked)
}

#[test]
fn forgejo_workflows_do_not_use_rust_toolchain_action() {
    for path in files_under(".forgejo/workflows", true) {
        if !matches!(
            path.extension().and_then(|extension| extension.to_str()),
            Some("yml" | "yaml")
        ) {
            continue;
        }
        let source = std::fs::read_to_string(&path).expect("read Forgejo workflow");
        for (index, raw) in source.lines().enumerate() {
            let cleaned = strip_yaml_comment(raw);
            assert!(
                !cleaned.contains("dtolnay/rust-toolchain"),
                "Forgejo workflow {}:{} must not use dtolnay/rust-toolchain",
                path.display(),
                index + 1
            );
        }
    }
}

#[test]
fn workflows_pin_actions_to_full_commit_shas() {
    let workflows: Vec<PathBuf> = files_under(".github/workflows", true)
        .into_iter()
        .chain(files_under(".forgejo/workflows", true))
        .filter(|path| {
            matches!(
                path.extension().and_then(|extension| extension.to_str()),
                Some("yml" | "yaml")
            )
        })
        .collect();
    assert!(!workflows.is_empty(), "expected CI workflow files");
    let mut total_checked = 0;
    for path in workflows {
        let source = std::fs::read_to_string(&path).expect("read workflow");
        let (violations, checked) = workflow_action_pin_check(&source);
        assert!(
            checked > 0,
            "workflow {} matched zero uses: lines; parser regression?",
            path.display()
        );
        total_checked += checked;
        assert_eq!(
            violations,
            Vec::<String>::new(),
            "workflow {} has unpinned actions: {violations:?}",
            path.display()
        );
    }
    assert!(
        total_checked >= 24,
        "expected all workflow uses: checked, got {total_checked}"
    );
}

#[test]
fn workflow_action_pin_check_rejects_unpinned_refs() {
    let sample = "\
steps:
  - name: Checkout
    uses: actions/checkout@main
  - uses: dtolnay/rust-toolchain@stable
  - uses: docker/login-action@v3
  - { uses: actions/checkout@main }
  - { name: Multi-key, uses: actions/checkout@main }
  - uses: docker://alpine:3.20
  - uses: docker://alpine@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
  - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
  - uses: ./local-action
";
    let (violations, checked) = workflow_action_pin_check(sample);
    assert_eq!(checked, 9, "expected all 9 uses: lines matched");
    assert_eq!(violations.len(), 6, "{violations:?}");
    assert!(violations[0].contains("@main"), "{violations:?}");
    assert!(violations[1].contains("40-hex"), "{violations:?}");
    assert!(violations[2].contains("40-hex"), "{violations:?}");
    assert!(violations[3].contains("@main"), "{violations:?}");
    assert!(violations[4].contains("@main"), "{violations:?}");
    assert!(violations[5].contains("sha256 digest"), "{violations:?}");
}

fn documented_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => {
            let [a, b, _, _] = ip.octets();
            ip.is_documentation()
                || ip.is_loopback()
                || ip.is_unspecified()
                || (a == 100 && (64..128).contains(&b))
        }
        std::net::IpAddr::V6(ip) => {
            let [a, b, ..] = ip.segments();
            ip.is_loopback() || ip.is_unspecified() || (a == 0x2001 && b == 0x0db8)
        }
    }
}

fn documented_host(host: &str) -> bool {
    let host = host.trim_matches(['[', ']', '.']).to_ascii_lowercase();
    if let Ok(ip) = host.parse() {
        return documented_ip(ip);
    }
    host == "localhost"
        || [
            "example.com",
            "example.org",
            "example.net",
            "example.test",
            "invalid",
        ]
        .iter()
        .any(|suffix| {
            host == *suffix
                || host
                    .strip_suffix(suffix)
                    .is_some_and(|prefix| prefix.ends_with('.'))
        })
}

fn production_endpoints(source: &str) -> Vec<&str> {
    let explicit = regex(
        r"(?i)(?:https?|postgres(?:ql)?|mysql)://(?:[^/\s@`]+@)?(\[[0-9a-f:]+\]|[a-z0-9_][a-z0-9_.-]*)",
    );
    let domain = regex(
        r"(?i)\b(?:[a-z0-9-]+\.)+(?:com|org|net|edu|gov|io|ovh|internal|local|test|invalid|dev|app|cloud|co|fr|uk|de)\b",
    );
    let ipv4 = regex(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b");
    let ipv6 = regex(r"(?i)[0-9a-f:]*:[0-9a-f:]+:[0-9a-f:]*");
    explicit
        .captures_iter(source)
        .filter_map(|capture| capture.get(1))
        .chain(domain.find_iter(source))
        .chain(
            ipv4.find_iter(source)
                .filter(|value| value.as_str().parse::<std::net::Ipv4Addr>().is_ok()),
        )
        .chain(ipv6.find_iter(source).filter(|value| {
            value.as_str().contains("::") && value.as_str().parse::<std::net::Ipv6Addr>().is_ok()
        }))
        .map(|value| value.as_str())
        .filter(|value| !documented_host(value))
        .collect()
}

#[test]
fn onboarding_and_root_documentation_use_placeholder_endpoints() {
    for document in ["README.md", "AGENT.MD"] {
        let text = read(document);
        assert!(
            text.lines()
                .take(10)
                .any(|line| line.contains("](docs/specs/GOALS.md)")),
            "{document} must link to docs/specs/GOALS.md within the first 10 lines"
        );
        assert!(
            text.lines()
                .take(10)
                .any(|line| line.contains("](docs/INDEX.md)")),
            "{document} must link to docs/INDEX.md within the first 10 lines"
        );
    }
    assert_ne!(read("docs/specs/GOALS.md").trim(), "");
    for path in files_under(".", false)
        .into_iter()
        .chain(files_under("docs", true))
    {
        if path.extension().is_some_and(|extension| {
            extension.eq_ignore_ascii_case("md") || extension.eq_ignore_ascii_case("markdown")
        }) {
            let source = std::fs::read_to_string(&path).expect("read documentation");
            let violations = production_endpoints(&source);
            assert_eq!(
                violations,
                [] as [&str; 0],
                "{} has non-placeholder endpoints: {violations:?}",
                path.display()
            );
        }
    }
}

#[test]
fn documentation_policy_detects_non_placeholder_endpoints() {
    assert_eq!(
        production_endpoints(
            "http://vault-prod:3000, vault.prod.internal, 192.168.1.3, [2001:4860::8888]"
        )
        .len(),
        4
    );
    assert_eq!(
        production_endpoints(
            "https://feeds.example.org, 203.0.113.4, 100.64.0.1, http://[::1]:3000, [2001:db8::1]"
        ),
        [] as [&str; 0]
    );
}

#[test]
fn in_repo_skill_is_valid_linked_and_uses_placeholder_endpoints() {
    let skill_rel = ".agents/skills/use-ip-sync/SKILL.md";
    assert!(repo_path(skill_rel).is_file(), "missing {skill_rel}");
    let skill = read(skill_rel);
    assert!(
        skill.starts_with("---\n"),
        "{skill_rel} must start with YAML frontmatter"
    );
    let frontmatter = skill
        .strip_prefix("---\n")
        .and_then(|rest| rest.split_once("\n---\n"))
        .expect("closing YAML frontmatter delimiter")
        .0;
    assert!(
        frontmatter
            .lines()
            .any(|line| line.trim() == "name: use-ip-sync"),
        "{skill_rel} frontmatter must declare name: use-ip-sync"
    );
    assert!(
        frontmatter
            .lines()
            .any(|line| line.starts_with("description:")
                && !line["description:".len()..].trim().is_empty()),
        "{skill_rel} frontmatter must declare a non-empty description"
    );

    for document in [
        "AGENT.MD",
        "README.md",
        "docs/specs/GOALS.md",
        "docs/INDEX.md",
    ] {
        assert!(
            read(document).contains(skill_rel),
            "{document} must link to {skill_rel}"
        );
    }

    let violations = production_endpoints(&skill);
    assert_eq!(
        violations,
        [] as [&str; 0],
        "{skill_rel} has non-placeholder endpoints: {violations:?}"
    );
}

fn is_forbidden_working_markdown(path: &Path) -> bool {
    if !path
        .extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("md") || ext.eq_ignore_ascii_case("markdown"))
    {
        return false;
    }
    let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
        return false;
    };
    let upper = stem.to_ascii_uppercase();
    matches!(
        upper.as_str(),
        "AGENT_NOTES"
            | "RESEARCH_BRIEF"
            | "NOTES"
            | "REPORT"
            | "SCRATCH"
            | "SECURITY_COMPARISON_REPORT"
            | "STRUCTURAL_CONVERGENCE_REPORT"
    ) || upper.starts_with("BENCHMARK_")
        || upper.starts_with("AUDIT_")
        || upper.ends_with("_REPORT")
        || upper.ends_with("_NOTES")
        || upper.ends_with("_PLAN")
}

fn docs_index_missing_entries(index_text: &str, doc_paths: &[PathBuf]) -> Vec<String> {
    doc_paths
        .iter()
        .filter_map(|path| {
            let s = path.to_string_lossy();
            if s == "docs/INDEX.md" {
                return None;
            }
            let rel = s.strip_prefix("docs/").unwrap_or(&s);
            (!index_text.contains(rel)).then(|| rel.to_owned())
        })
        .collect()
}

#[test]
fn root_has_only_canonical_markdown_and_no_working_reports() {
    let mut root_mds: Vec<String> = files_under(".", false)
        .into_iter()
        .filter(|path| {
            path.extension().is_some_and(|ext| {
                ext.eq_ignore_ascii_case("md") || ext.eq_ignore_ascii_case("markdown")
            })
        })
        .map(|path| path.to_string_lossy().into_owned())
        .collect();
    root_mds.sort();
    assert_eq!(
        root_mds,
        vec!["AGENT.MD", "README.md"],
        "repository root may only contain AGENT.MD and README.md; move durable docs under docs/"
    );

    for path in files_under(".", true) {
        assert!(
            !is_forbidden_working_markdown(&path),
            "working/scratch markdown must not live in git: {}",
            path.display()
        );
    }

    for required in [
        "docs/INDEX.md",
        "docs/specs/GOALS.md",
        "docs/specs/FEATURES.md",
        "docs/contracts/API_REFERENCE.md",
        "docs/contracts/RBAC_MODEL.md",
        "docs/contracts/SCHEMA.MD",
        "docs/contracts/UI_CONTRACT.md",
        "docs/architecture/FILE_MAP.MD",
    ] {
        assert!(repo_path(required).is_file(), "missing {required}");
    }

    let docs_files: Vec<PathBuf> = files_under("docs", true)
        .into_iter()
        .filter(|path| {
            path.extension().is_some_and(|ext| {
                ext.eq_ignore_ascii_case("md") || ext.eq_ignore_ascii_case("markdown")
            })
        })
        .collect();
    let missing = docs_index_missing_entries(&read("docs/INDEX.md"), &docs_files);
    assert_eq!(
        missing,
        Vec::<String>::new(),
        "every durable document under docs/ must be indexed in docs/INDEX.md"
    );
}

#[test]
fn documentation_hygiene_rejects_working_reports_and_unindexed_docs() {
    for forbidden in [
        "AGENT_NOTES.MD",
        "NOTES.Md",
        "REPORT.markdown",
        "SECURITY_COMPARISON_REPORT.md",
        "STRUCTURAL_CONVERGENCE_REPORT.md",
        "RESEARCH_BRIEF.md",
        "BENCHMARK_VERIFICATION.md",
        "docs/AUDIT_REPORT.md",
        "src/SESSION_NOTES.Md",
        ".github/ROLLOUT_PLAN.markdown",
    ] {
        assert!(
            is_forbidden_working_markdown(Path::new(forbidden)),
            "{forbidden} must be rejected as a working markdown artifact"
        );
    }
    for allowed in [
        "README.md",
        "AGENT.MD",
        "docs/INDEX.md",
        "docs/specs/GOALS.md",
        "docs/specs/FEATURES.md",
        "docs/contracts/API_REFERENCE.md",
        "docs/contracts/RBAC_MODEL.md",
        "docs/contracts/SCHEMA.MD",
        "docs/contracts/UI_CONTRACT.md",
        "docs/architecture/FILE_MAP.MD",
    ] {
        assert!(
            !is_forbidden_working_markdown(Path::new(allowed)),
            "{allowed} is a canonical STDD document and must be allowed"
        );
    }
    assert_eq!(
        docs_index_missing_entries(
            "- [GOALS](specs/GOALS.md)",
            &[
                PathBuf::from("docs/INDEX.md"),
                PathBuf::from("docs/specs/GOALS.md"),
                PathBuf::from("docs/specs/FEATURES.md"),
            ],
        ),
        vec!["specs/FEATURES.md"]
    );
}
