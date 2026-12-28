//! Parity between the MCP probe tools and `dcert check` (plan PR 3.2).
//!
//! Every property a probe tool advertises must reach the CLI as a flag that
//! the CLI accepts, and every `check` flag must be reachable from some tool
//! or be listed in [`CLI_ONLY`] with the reason it is not.

#![allow(clippy::expect_used, clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeSet;

use clap::{CommandFactory, Parser};
use dcert::cli::Cli;
use schemars::JsonSchema;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};

use crate::cliargs::ToCliArgs;
use crate::params::*;

/// `check` flags no probe tool sends, and why.
const CLI_ONLY: &[(&str, &str)] = &[
    ("watch", "a long running loop; a tool call returns one result"),
    ("debug", "set server wide by DCERT_MCP_DEBUG"),
    ("header", "headers travel in a private file as --headers-file"),
    ("data", "the body travels in a private file as --data-file"),
    (
        "diff",
        "compare_certificates runs two checks; --diff parity arrives with plan PR 7.1",
    ),
    ("expired-only", "MCP parameter arrives with plan PR 7.1"),
    ("body-limit", "MCP parameter arrives with plan PR 7.1"),
    ("no-diagnose", "MCP parameter arrives with plan PR 7.1"),
    ("kb-file", "MCP parameter arrives with plan PR 7.1"),
    ("sort-expiry", "MCP parameter arrives with plan PR 7.1"),
    ("jobs", "a probe tool takes one target"),
    ("schema", "prints a document about the CLI's output, no probe"),
    ("color", "the server reads JSON, which has no colour"),
    ("quiet", "the tools return stderr notes to the client"),
];

const TARGET: &str = "https://api.example.com";

/// Properties to set so that `property` takes effect and the result still
/// parses (a client key needs its certificate).
fn sample(property: &str) -> Map<String, Value> {
    let value = match property {
        "fingerprint" | "extensions" => json!(false),
        "check_revocation"
        | "no_trust_check"
        | "resolve_issuers"
        | "refresh_public_roots"
        | "exclude_expired"
        | "show_body"
        | "no_verify"
        | "pq_probe"
        | "allow_legacy_tls" => json!(true),
        "issuer_timeout" => json!(3),
        "max_handshakes" => json!(50),
        "repeat" => json!(3),
        "policy" => json!("ELBSecurityPolicy-2016-08"),
        "provider" => json!("aws_nlb"),
        "versions" => json!(["1.2", "1.3"]),
        "identify" | "strict" => json!(true),
        "days" => json!(10),
        "timeout" => json!(7),
        "read_timeout" => json!(4),
        "min_tls" => json!("1.2"),
        "max_tls" => json!("1.3"),
        "cipher" => json!(["0xC0,0x2F", "TLS_AES_128_GCM_SHA256"]),
        "cipher_list" => json!("ECDHE+AESGCM"),
        "cipher_suites" => json!("TLS_AES_128_GCM_SHA256"),
        "groups" => json!("X25519"),
        "tls_profile" => json!("modern"),
        "sni" => json!("api.example.com"),
        "connect_to" => json!("10.0.0.5"),
        "resolve" => json!("api.example.com:443:10.0.0.5"),
        "proxy" => json!("http://proxy.example:3128"),
        "noproxy" => json!("internal.example"),
        // Documented in upper case; the CLI takes lower case.
        "method" => json!("POST"),
        "data" => json!("{\"k\":1}"),
        "http_protocol" => json!("http2"),
        "ciphers_notation" => json!("iana"),
        "starttls" => json!("smtp"),
        "headers" => json!(["X-Test: 1"]),
        "client_cert" | "client_key" => {
            return Map::from_iter([
                ("client_cert".to_string(), json!("client.pem")),
                ("client_key".to_string(), json!("client.key")),
            ]);
        }
        "pkcs12" => json!("client.p12"),
        "cert_password" => json!("not-a-real-password"),
        "ca_cert" => json!("ca.pem"),
        "output_path" => json!("chain.pem"),
        "overwrite" => json!(true),
        other => panic!("no sample for probe tool property `{other}`; add one to keep the parity test complete"),
    };
    Map::from_iter([(property.to_string(), value)])
}

/// The top level properties of a parameter type's JSON schema.
fn properties<T: JsonSchema>() -> Vec<String> {
    let schema = serde_json::to_value(schemars::schema_for!(T)).expect("schema");
    schema["properties"]
        .as_object()
        .expect("properties")
        .keys()
        .filter(|k| *k != "target")
        .cloned()
        .collect()
}

/// The long flag `subcommand` reads from environment variable `var`.
fn flag_for_env(subcommand: &str, var: &str) -> String {
    let cmd = Cli::command();
    let sub = cmd.find_subcommand(subcommand).expect("subcommand");
    let arg = sub
        .get_arguments()
        .find(|a| a.get_env().is_some_and(|e| e == var))
        .unwrap_or_else(|| panic!("no {subcommand} flag reads {var}"));
    format!("--{}", arg.get_long().expect("long flag"))
}

/// The argv a tool call with `props` produces, environment settings turned
/// into their flags, after checking that the CLI accepts it.
fn tool_argv<T: DeserializeOwned + ProbeParams>(props: &Map<String, Value>) -> Vec<String> {
    let mut object = props.clone();
    object.insert("target".to_string(), json!(TARGET));
    let mut params: T = serde_json::from_value(Value::Object(object)).expect("params deserialise");
    let (_, http_tls) = params.groups();
    let (file_args, _files) = match http_tls {
        Some(h) => h.secret_files().expect("secret files"),
        None => (Vec::new(), Vec::new()),
    };
    let (mut args, env) = params.cli_args();
    args.extend(file_args);
    args.extend(
        env.iter()
            .map(|(var, value)| format!("{}={value}", flag_for_env(T::SUBCOMMAND, var))),
    );

    let mut argv = vec!["dcert".to_string(), T::SUBCOMMAND.to_string()];
    argv.extend(args.iter().cloned());
    argv.extend(["--".to_string(), TARGET.to_string()]);
    if let Err(e) = Cli::try_parse_from(&argv) {
        panic!("{} rejects {argv:?}: {e}", T::SUBCOMMAND);
    }
    args
}

/// The long flag names in an argv, without values.
fn flag_names(args: &[String]) -> impl Iterator<Item = String> + '_ {
    args.iter()
        .filter_map(|a| a.strip_prefix("--"))
        .map(|a| a.split_once('=').map_or(a, |(name, _)| name).to_string())
}

/// Check every property of tool `T` and collect the flags it can send.
fn check_tool<T: DeserializeOwned + ProbeParams + JsonSchema>(sent: &mut BTreeSet<String>) {
    let base = tool_argv::<T>(&Map::new());
    sent.extend(flag_names(&base));
    for property in properties::<T>() {
        let args = tool_argv::<T>(&sample(&property));
        assert_ne!(
            args,
            base,
            "{}: property `{property}` does not reach the command line",
            std::any::type_name::<T>()
        );
        sent.extend(flag_names(&args));
    }
}

#[test]
fn every_probe_tool_property_maps_to_a_flag_the_cli_accepts() {
    let mut sent = BTreeSet::new();
    check_tool::<AnalyzeCertificateParams>(&mut sent);
    check_tool::<CheckExpiryParams>(&mut sent);
    check_tool::<CheckRevocationParams>(&mut sent);
    check_tool::<TlsConnectionInfoParams>(&mut sent);
    check_tool::<ExportPemParams>(&mut sent);
    check_tool::<DiagnoseEndpointParams>(&mut sent);
    check_tool::<ValidateCertificateParams>(&mut sent);

    let mut cmd = Cli::command();
    // Give the subcommands the global options too.
    cmd.build();
    let check = cmd.find_subcommand("check").expect("check subcommand");
    let missing: Vec<String> = check
        .get_arguments()
        .filter_map(|a| a.get_long())
        .filter(|long| !matches!(*long, "help" | "version"))
        .filter(|long| !sent.contains(*long) && !CLI_ONLY.iter().any(|(name, _)| name == long))
        .map(str::to_string)
        .collect();
    assert!(
        missing.is_empty(),
        "check flags no probe tool sends and CLI_ONLY does not explain: {missing:?}"
    );
    for (name, _) in CLI_ONLY {
        assert!(
            check.get_arguments().any(|a| a.get_long() == Some(name)),
            "CLI_ONLY names `{name}`, which check no longer has"
        );
        assert!(!sent.contains(*name), "CLI_ONLY names `{name}`, which a tool now sends");
    }
}

/// The argv a tls_scan call with `props` produces, after checking that
/// `dcert tls-scan` accepts it.
fn scan_argv(props: &Map<String, Value>) -> Vec<String> {
    let mut object = props.clone();
    object.insert("target".to_string(), json!(TARGET));
    let params: TlsScanParams = serde_json::from_value(Value::Object(object)).expect("params deserialise");
    params.routing().validate().expect("valid routing");
    let (mut args, env) = params.cli_args();
    args.extend(
        env.iter()
            .map(|(var, value)| format!("{}={value}", flag_for_env("tls-scan", var))),
    );
    let mut argv = vec!["dcert".to_string(), "tls-scan".to_string()];
    argv.extend(args.iter().cloned());
    argv.extend(["--".to_string(), TARGET.to_string()]);
    if let Err(e) = Cli::try_parse_from(&argv) {
        panic!("tls-scan rejects {argv:?}: {e}");
    }
    args
}

#[test]
fn every_tls_scan_property_maps_to_a_flag_tls_scan_accepts() {
    let base = scan_argv(&Map::new());
    for property in properties::<TlsScanParams>() {
        let args = scan_argv(&sample(&property));
        assert_ne!(
            args, base,
            "tls_scan: property `{property}` does not reach the command line"
        );
    }
}

/// The argv a tls_policy_test call with `props` produces, after checking
/// that `dcert policy test` accepts it.
fn policy_test_argv(props: &Map<String, Value>) -> Vec<String> {
    let mut object = props.clone();
    object.insert("target".to_string(), json!(TARGET));
    if !object.contains_key("identify") {
        object
            .entry("policy")
            .or_insert(json!("ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"));
    }
    let mut params: TlsPolicyTestParams = serde_json::from_value(Value::Object(object)).expect("params deserialise");
    params.validate_choices().expect("valid choices");
    params.mtls.validate().expect("valid identity");
    let (mut args, env) = params.cli_args();
    args.extend(env.iter().map(|(var, value)| {
        let cmd = Cli::command();
        let test = cmd
            .find_subcommand("policy")
            .and_then(|p| p.find_subcommand("test"))
            .expect("policy test");
        let arg = test
            .get_arguments()
            .find(|a| a.get_env().is_some_and(|e| e == *var))
            .unwrap_or_else(|| panic!("no policy test flag reads {var}"));
        format!("--{}={value}", arg.get_long().expect("long flag"))
    }));
    let mut argv = vec!["dcert".to_string(), "policy".to_string(), "test".to_string()];
    argv.extend(args.iter().cloned());
    argv.extend(["--".to_string(), TARGET.to_string()]);
    if let Err(e) = Cli::try_parse_from(&argv) {
        panic!("policy test rejects {argv:?}: {e}");
    }
    args
}

#[test]
fn every_tls_policy_test_property_maps_to_a_flag_policy_test_accepts() {
    let base = policy_test_argv(&Map::new());
    for property in properties::<TlsPolicyTestParams>() {
        let args = policy_test_argv(&sample(&property));
        assert_ne!(
            args, base,
            "tls_policy_test: property `{property}` does not reach the command line"
        );
    }
}
