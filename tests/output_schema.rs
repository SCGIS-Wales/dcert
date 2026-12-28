//! `dcert check --schema` describes what `dcert check --format json` prints.
//!
//! The validator below knows the keywords the schema uses and is stricter
//! than JSON Schema in one way: a property the schema does not list is an
//! error, so no field can be added without being documented.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

mod support;

use serde_json::Value;
use support::{HTTP_200, TlsServer, dcert_bin, json_output, test_data};

struct Validator {
    root: Value,
}

impl Validator {
    fn load() -> Self {
        let output = dcert_bin().args(["check", "--schema"]).output().unwrap();
        assert!(output.status.success());
        Self {
            root: json_output(&output),
        }
    }

    fn definition(&self, name: &str) -> &Value {
        &self.root["$defs"][name]
    }

    /// Every way `value` breaks `schema`.
    fn errors(&self, schema: &Value, value: &Value, at: &str) -> Vec<String> {
        if let Some(reference) = schema["$ref"].as_str() {
            let name = reference.strip_prefix("#/$defs/").expect("a local reference");
            assert!(self.definition(name).is_object(), "undefined: {name}");
            return self.errors(self.definition(name), value, at);
        }
        if let Some(options) = schema["oneOf"].as_array() {
            let tried: Vec<Vec<String>> = options.iter().map(|o| self.errors(o, value, at)).collect();
            return match tried.iter().filter(|e| e.is_empty()).count() {
                1 => Vec::new(),
                n => vec![format!("{at}: {n} options match: {tried:?}")],
            };
        }
        let mut errors = Vec::new();
        let types: Vec<&str> = match &schema["type"] {
            Value::String(t) => vec![t],
            Value::Array(ts) => ts.iter().filter_map(Value::as_str).collect(),
            other => panic!("{at}: no type in the schema: {other}"),
        };
        if !types.iter().any(|t| has_type(value, t)) {
            return vec![format!("{at}: not {types:?}: {value}")];
        }
        if let Some(allowed) = schema["enum"].as_array()
            && !allowed.contains(value)
        {
            errors.push(format!("{at}: {value} is not one of {allowed:?}"));
        }
        for (i, item) in value.as_array().into_iter().flatten().enumerate() {
            errors.extend(self.errors(&schema["items"], item, &format!("{at}[{i}]")));
        }
        for (key, item) in value.as_object().into_iter().flatten() {
            let here = format!("{at}.{key}");
            if schema["properties"][key].is_object() {
                errors.extend(self.errors(&schema["properties"][key], item, &here));
            } else if schema["additionalProperties"].is_object() {
                errors.extend(self.errors(&schema["additionalProperties"], item, &here));
            } else if schema["properties"].is_object() && schema["additionalProperties"] != Value::Bool(true) {
                errors.push(format!("{here}: not in the schema"));
            }
        }
        for required in schema["required"].as_array().into_iter().flatten() {
            if value.get(required.as_str().unwrap()).is_none() {
                errors.push(format!("{at}: {required} is missing"));
            }
        }
        errors
    }

    fn check(&self, name: &str, value: &Value) {
        let errors = self.errors(self.definition(name), value, name);
        assert!(errors.is_empty(), "{errors:#?}\n{value:#}");
    }
}

fn has_type(value: &Value, name: &str) -> bool {
    match name {
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "integer" => value.is_u64() || value.is_i64(),
        "number" => value.is_number(),
        "array" => value.is_array(),
        "object" => value.is_object(),
        "null" => value.is_null(),
        other => panic!("unknown type {other}"),
    }
}

fn check_json(args: &[&str]) -> Value {
    json_output(
        &dcert_bin()
            .arg("check")
            .args(args)
            .args(["-f", "json"])
            .output()
            .unwrap(),
    )
}

#[test]
fn file_output_matches_the_schema() {
    let schema = Validator::load();
    for name in ["valid.pem", "test.pem"] {
        let path = test_data(name);
        let path = path.to_str().unwrap();
        for flags in [
            &[][..],
            &["--fingerprint", "--extensions", "--compliance", "--export-pem", "-"][..],
            &["--no-trust-check"][..],
        ] {
            let mut args = vec![path];
            args.extend(flags);
            schema.check("target", &check_json(&args));
        }
    }
}

#[test]
fn connection_output_matches_the_schema() {
    let schema = Validator::load();
    let server = TlsServer::builder()
        .respond(|_| HTTP_200.to_vec())
        .connections(8)
        .spawn();
    let target = format!("https://127.0.0.1:{}", server.port());
    for flags in [
        &["--no-verify"][..],
        &[
            "--no-verify",
            "--extensions",
            "--compliance",
            "--show-body",
            "--pq-probe",
        ][..],
        &["--no-verify", "--cipher-notation", "openssl"][..],
        &["--no-verify", "--cipher-notation", "iana"][..],
    ] {
        let mut args = vec![target.as_str()];
        args.extend(flags);
        let value = check_json(&args);
        assert!(value["connection"].is_object(), "{value}");
        schema.check("target", &value);
    }
}

#[test]
fn failures_and_several_targets_match_the_schema() {
    let schema = Validator::load();
    let file = test_data("valid.pem");
    let file = file.to_str().unwrap();
    // A port nothing listens on: bound, then released.
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let closed = format!("https://127.0.0.1:{port}");
    schema.check("target", &check_json(&[&closed]));

    let both = check_json(&[file, &closed]);
    assert_eq!(both.as_object().unwrap().len(), 2);
    for value in both.as_object().unwrap().values() {
        schema.check("target", value);
    }
}

#[test]
fn the_validator_finds_undocumented_and_missing_fields() {
    let schema = Validator::load();
    let file = test_data("valid.pem");
    let mut value = check_json(&[file.to_str().unwrap()]);
    value["certificates"][0]["surprise"] = Value::Bool(true);
    value["certificates"][0].as_object_mut().unwrap().remove("subject");
    let errors = schema.errors(schema.definition("result"), &value, "result").join("\n");
    assert!(
        errors.contains("surprise: not in the schema") && errors.contains("\"subject\" is missing"),
        "{errors}"
    );
}
