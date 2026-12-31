//! `EQProxy` CLI.
//!
//! Implemented: `run`, `config validate/explain/diff/plan/apply/rollback`,
//! `doctor` and `healthcheck`. The rest **fail explicitly** with exit code 2
//! (never fake success).

#![forbid(unsafe_code)]

// One allocator for the whole binary. Profiling S-H3-01 put ~20 % of the CPU
// in musl's malloc lock plus the futex wakeups it causes across the tokio
// workers (`docs/evidence/v07-h3-profile.md`); the same path is 39 % faster
// with per-thread free lists. The decision and its trade-offs are ADR-0014.
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod acme;
mod acme_cloudflare;
mod acme_dns;
mod acme_multi;
#[cfg(feature = "profile")]
mod profile;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use clap::{Parser, Subcommand};

use eqproxy_config::error::{ConfigError, Location, codes};
use eqproxy_config::schema::{AdminConfig, Config};
use eqproxy_config::source::SourceMap;
use eqproxy_config::validate::{self, CheckResult};
use eqproxy_core::metrics::ApplyResult;
use eqproxy_core::{Metrics, RequestFacts, shutdown};
use eqproxy_net::admin::{
    AdminTopology, ApplyMessage, ApplyReply, CertificateInfo, ConfigChange, UnixSocketPolicy,
};
use eqproxy_net::health::HealthCheck;
use eqproxy_net::proxy::SwapRequest;
use eqproxy_net::tls::{self, KxPolicy, TlsVersion};
use eqproxy_net::{
    AdminEndpoint, AdminState, ApplyOrigin, ListenerInfo, ProxyMode, ProxyProtocolMode,
    ResolvedAdmin, ResolvedBackend, ResolvedListener, ResolvedServer, ServerMode,
    UnixSocketOptions, bind,
};
use serde::Serialize;
use serde_json::{Value as Json, json};

/// Writes a generated report to stdout, treating a reader that closed the
/// pipe as success and reporting every other I/O failure to the caller.
///
/// `println!` panics on `EPIPE`, so `eqproxy config explain | head` used to
/// abort with "failed printing to stdout: Broken pipe" once the reader had
/// seen enough. A reader stopping early is not an error; a real write error
/// must reach the command's exit status instead of being swallowed.
fn emit_report(text: &str) -> std::io::Result<()> {
    use std::io::{ErrorKind, Write as _};
    let mut out = std::io::stdout().lock();
    let result = out
        .write_all(text.as_bytes())
        .and_then(|()| out.write_all(b"\n"))
        .and_then(|()| out.flush());
    match result {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == ErrorKind::BrokenPipe => Ok(()),
        Err(err) => Err(err),
    }
}

/// Emits a report and turns a real stdout failure into the command's
/// failure path. The helper keeps every caller from silently ignoring it.
fn emit_report_or_exit(text: &str) -> Option<u8> {
    match emit_report(text) {
        Ok(()) => None,
        Err(err) => {
            eprintln!("error: could not write the report to stdout: {err}");
            Some(1)
        }
    }
}

#[derive(Parser)]
#[command(
    name = "eqproxy",
    version,
    about = "ExyonQ Proxy (EQProxy): reverse proxy and load balancer"
)]
struct Cli {
    /// Explicit bounded scale mode (ADR-0002, O-01 v0.10.5): allow up to
    /// 4096 combined `[listener.*]` + `[backend.*]` sections instead of the
    /// default 1024. Applies to every configuration this process validates
    /// and to every apply it accepts; the 1 MiB file budget and all other
    /// checks stay in force.
    #[arg(long, global = true)]
    scale: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Runs the dataplane with the given configuration
    Run {
        /// TOML configuration file
        #[arg(short, long)]
        config: PathBuf,
        /// Metrics report interval (suffixes: ms, s, m, h)
        #[arg(long, default_value = "30s")]
        metrics_interval: String,
    },
    /// Configuration commands
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Environment diagnostics (Phase 3): config gate, listener bind
    /// probes and the FD budget. With no `--config`, environment only.
    Doctor {
        /// TOML configuration file to check readiness for
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// Opt-in: request a random path from every reachable fallback/rule
        /// backend and warn when it answers 200 (a public catch-all can be
        /// misclassified by abuse scanners)
        #[arg(long)]
        probe_backends: bool,
    },
    /// Probes a running dataplane for container health checks.
    ///
    /// Uses the admin status endpoint when `[admin]` is configured; otherwise
    /// it checks that every TCP listener is accepting connections. The
    /// fallback is liveness, not a routing or backend-readiness probe.
    Healthcheck {
        /// TOML configuration file used by the running process
        #[arg(short, long, default_value = "/etc/eqproxy.toml")]
        config: PathBuf,
        /// Whole-probe timeout in milliseconds
        #[arg(long, default_value_t = 2000)]
        timeout_ms: u64,
    },
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Validates the configuration: errors with file, line, field, cause and example
    Validate {
        /// TOML configuration file
        #[arg(short, long)]
        config: PathBuf,
        /// Emit the machine-readable report on stdout (unstable before 1.0;
        /// see docs/config-json.md)
        #[arg(long)]
        json: bool,
    },
    /// Simulates one routing decision without side effects (Phase 3, SPEC §8)
    Explain {
        #[arg(short, long)]
        config: PathBuf,
        /// Listener to explain (required when the config defines several)
        #[arg(long)]
        listener: Option<String>,
        /// Simulated request method
        #[arg(long, default_value = "GET")]
        method: String,
        /// Simulated request host
        #[arg(long, default_value = "-")]
        host: String,
        /// Simulated request path
        #[arg(long, default_value = "/")]
        path: String,
        /// Simulated client IP for `ip` rule conditions
        #[arg(long, default_value = "127.0.0.1")]
        client_ip: String,
        /// Simulated request header for `headers` rule conditions
        /// (repeatable, "name=value")
        #[arg(long = "header", value_name = "NAME=VALUE")]
        headers: Vec<String>,
        /// Emit the machine-readable report on stdout (unstable before 1.0;
        /// see docs/config-json.md)
        #[arg(long)]
        json: bool,
    },
    /// Compares two configurations (Phase 3): exit 0 with the report on
    /// stdout (verdict line first); exit 1 when either side fails to load
    /// or validate, with the errors on stderr
    Diff {
        /// Baseline configuration file
        left: PathBuf,
        /// Candidate configuration file
        right: PathBuf,
        /// Journey to classify against both configurations: "<name>: <METHOD>
        /// <PATH> <HOST> [| Header: value; Header2: value2]" (repeatable)
        #[arg(long = "journey", value_name = "SPEC")]
        journeys: Vec<String>,
        /// Emit the machine-readable report on stdout (unstable before 1.0;
        /// see docs/config-json.md)
        #[arg(long)]
        json: bool,
    },
    /// Shows the change plan without applying it (Phase 3)
    Plan {
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Applies a candidate configuration to the local versioned state (Phase 3,
    /// offline: validate + resolve gate, backup, atomic swap; no running
    /// process is touched)
    Apply {
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Prints the JSON Schema of the configuration (Q1/CE1) for editor
    /// completion and inline validation: generated from the same types the
    /// parser accepts, so it never drifts from the format
    Schema {
        /// Write the schema to this file instead of stdout
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Restores the most recent backup into current (Phase 3, offline)
    Rollback,
    /// Converts a reference-proxy configuration (Phase 8, CE6/Q9/CE8):
    /// nginx, `HAProxy`, ingress-nginx, Caddy, Traefik (dynamic file or Docker
    /// labels) or Envoy → eqproxy.toml plus a report that classifies every
    /// source directive. Envoy is converted partially: the report names the
    /// constructs it rejects. Traefik needs `--static` with the entryPoints
    /// that supply listener addresses. Exit 0 = no rejected or degraded
    /// directive (review notes may still require reading the report),
    /// 2 = report written with rejected/degraded directives (the TOML may be
    /// omitted when no usable object remains), 1 = input/execution error
    Import {
        /// Source dialect; omit to detect it from the file
        #[arg(
            long,
            value_name = "nginx|haproxy|ingress|envoy|caddy|traefik|traefik-labels"
        )]
        from: Option<String>,
        /// Source file (reference-proxy configuration)
        #[arg(long)]
        input: PathBuf,
        /// Destination file (eqproxy.toml)
        #[arg(long)]
        output: PathBuf,
        /// Write the Markdown conversion report to this file
        #[arg(long)]
        report: Option<PathBuf>,
        /// Expand nginx `include` directives relative to this directory
        /// (nginx's prefix). Absolute include paths are read as written.
        /// Without this flag, `include` is reported for manual review.
        #[arg(long, value_name = "DIR")]
        include_root: Option<PathBuf>,
        /// Traefik static configuration (YAML/TOML/JSON with `entryPoints`).
        /// Required to derive listener addresses for `--from traefik` and
        /// `--from traefik-labels`; providers are not started.
        #[arg(long = "static", value_name = "FILE")]
        static_config: Option<PathBuf>,
        /// Docker inspect dump for `@docker` references (with `--from traefik`)
        #[arg(long, value_name = "FILE")]
        labels: Option<PathBuf>,
        /// Dynamic file for `@file` references (with `--from traefik-labels`)
        #[arg(long, value_name = "FILE")]
        file: Option<PathBuf>,
        /// Optional ingress-nginx controller log/events supplied by the
        /// operator. Used only to attach contextual evidence to a snippet
        /// diagnostic; it is never required and no cluster is contacted.
        #[arg(long, value_name = "FILE")]
        controller_log: Option<PathBuf>,
        /// Print the importer's decision trail, directive by directive,
        /// after the report and verdict (D-04)
        #[arg(long)]
        explain: bool,
        /// Emit the machine-readable report on stdout, trace included
        /// (unstable before 1.0; see docs/config-json.md)
        #[arg(long)]
        json: bool,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    // Sampling covers the whole invocation and is dumped after `run` returns,
    // which is the graceful shutdown path. Without the feature or without
    // `EQPROXY_PPROF_DIR` this is a no-op and costs nothing.
    #[cfg(feature = "profile")]
    let profiler = profile::start();
    let max_sections = if cli.scale {
        eqproxy_config::MAX_SECTIONS_SCALED
    } else {
        eqproxy_config::MAX_SECTIONS
    };
    let code = match cli.command {
        Command::Run {
            config,
            metrics_interval,
        } => run(config, metrics_interval, max_sections).await,
        Command::Config { command } => config_command(command, max_sections).await,
        Command::Doctor {
            config,
            probe_backends,
        } => doctor(config.as_deref(), probe_backends, max_sections),
        Command::Healthcheck { config, timeout_ms } => {
            healthcheck(&config, timeout_ms, max_sections).await
        }
    };
    #[cfg(feature = "profile")]
    profile::finish(profiler);
    ExitCode::from(code)
}

async fn config_command(command: ConfigCommand, max_sections: usize) -> u8 {
    match command {
        ConfigCommand::Validate { config, json } => validate(&config, json, max_sections).await,
        ConfigCommand::Explain {
            config,
            listener,
            method,
            host,
            path,
            client_ip,
            headers,
            json,
        } => explain(
            &config,
            listener.as_deref(),
            &method,
            &host,
            &path,
            &client_ip,
            &headers,
            json,
            max_sections,
        ),
        ConfigCommand::Diff {
            left,
            right,
            journeys,
            json,
        } => diff(&left, &right, &journeys, json, max_sections),
        ConfigCommand::Plan { config } => plan(&config, max_sections),
        ConfigCommand::Apply { config } => apply(&config, max_sections).await,
        ConfigCommand::Schema { output } => schema(output.as_deref()),
        ConfigCommand::Rollback => rollback(max_sections),
        ConfigCommand::Import {
            from,
            input,
            output,
            report,
            include_root,
            static_config,
            labels,
            file,
            controller_log,
            explain,
            json,
        } => import(
            from.as_deref(),
            &input,
            &output,
            report.as_deref(),
            include_root.as_deref(),
            static_config.as_deref(),
            labels.as_deref(),
            file.as_deref(),
            controller_log.as_deref(),
            explain,
            json,
        ),
    }
}

/// `config schema` (Q1/CE1): the public JSON Schema of the configuration,
/// generated from the same Rust types the parser deserializes. Writes to
/// `--output` when given (so the repo copy is reproducible with one
/// command), otherwise to stdout.
fn schema(output: Option<&std::path::Path>) -> u8 {
    let schema = match eqproxy_config::json_schema() {
        Ok(schema) => schema,
        Err(err) => {
            eprintln!("error: could not render the configuration schema: {err}");
            return 1;
        }
    };
    match output {
        Some(path) => {
            let mut text = schema;
            text.push('\n');
            if let Err(err) = std::fs::write(path, text) {
                eprintln!("error: could not write {}: {err}", path.display());
                return 1;
            }
            0
        }
        None => emit_report_or_exit(&schema).unwrap_or_default(),
    }
}

/// Reads, parses and validates, keeping the source text so `config explain`
/// and the resolution errors can build a [`SourceMap`] from the exact bytes
/// that were parsed (one read, so `/dev/stdin` pipes keep working). The parse
/// error already carries line, field and example.
#[allow(clippy::result_large_err)]
fn load_and_check_with_source(
    path: &Path,
    max_sections: usize,
) -> Result<(String, Config, CheckResult), ConfigError> {
    let source = read_config_source(path)?;
    let config = eqproxy_config::parse_str(&source, path)?;
    let result = validate::check_with_max_sections(&config, &source, path, max_sections);
    Ok((source, config, result))
}

/// Reads the raw config text (single read: `/dev/stdin` pipes cannot be
/// read twice, which `apply` learned when it read-then-reloaded).
#[allow(clippy::result_large_err)]
fn read_config_source(path: &Path) -> Result<String, ConfigError> {
    std::fs::read_to_string(path).map_err(|e| ConfigError {
        file: path.to_path_buf(),
        location: None,
        field: None,
        cause: format!("could not read the file: {e}"),
        example: "create an eqproxy.toml (see eqproxy.toml.example) and pass --config <path>"
            .to_owned(),
        code: codes::E_IO,
    })
}

/// Parses and semantically checks already-read config text.
#[allow(clippy::result_large_err)]
fn parse_and_check(
    source: &str,
    path: &Path,
    max_sections: usize,
) -> Result<(Config, CheckResult), ConfigError> {
    let config = eqproxy_config::parse_str(source, path)?;
    let result = validate::check_with_max_sections(&config, source, path, max_sections);
    Ok((config, result))
}

/// How much preparation a [`gate`] call performs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GateMode {
    /// Semantic checks plus resolution; never opens the access log
    /// (ADR-0020). Used by `config validate` and `config apply`.
    Check,
    /// Full serving preparation: metrics, access log, shared registries and
    /// live backends. Used by `run`.
    Serve,
}

/// What the gate proved before a command may write state or bind.
struct Prepared {
    config: Config,
    listeners: Vec<ResolvedListener>,
    admin: Option<ResolvedAdmin>,
    serve: Option<ServePrepared>,
}

/// Process resources created only for a serving generation.
struct ServePrepared {
    metrics: Arc<Metrics>,
    acme: Option<Arc<crate::acme::AcmeRuntime>>,
    modes: Arc<eqproxy_net::ServerModes>,
    live_backends: Vec<Arc<ResolvedBackend>>,
    access: Option<Arc<eqproxy_net::AccessLog>>,
    access_handle: Option<eqproxy_net::AccessHandle>,
}

/// The single fail-closed gate shared by `validate`, `apply` and `run`.
///
/// Callers keep ownership of reading and parsing because `apply` must gate
/// the exact bytes it stores (one read, including `/dev/stdin`). The gate
/// owns the decisions that follow: semantic errors, resolution, the
/// zero-listener rule and the admin plane. `Check` never opens the access
/// log (ADR-0020); warnings are printed only after every check passes.
#[allow(clippy::too_many_lines)]
async fn gate(
    config: Config,
    result: CheckResult,
    source: &str,
    path: &Path,
    mode: GateMode,
) -> Result<Prepared, u8> {
    if !result.is_valid() {
        for err in &result.errors {
            eprintln!("{err}");
        }
        eprintln!(
            "invalid config: {} error(s) in {}",
            result.errors.len(),
            path.display()
        );
        return Err(1);
    }

    let base = base_dir(path);
    let (listeners, serve) = match mode {
        GateMode::Check => {
            let (listeners, admin) = match check_mode_ready(&config, path, source) {
                Ok(ready) => ready,
                Err(err) => {
                    err.print();
                    return Err(1);
                }
            };
            for warning in &result.warnings {
                eprintln!("warning: {warning}");
            }
            return Ok(Prepared {
                config,
                listeners,
                admin,
                serve: None,
            });
        }
        GateMode::Serve => {
            let metrics = Arc::new(Metrics::with_detail(
                config.metrics.detailed,
                config.metrics.max_series,
            ));
            let access_handle = match access_settings(&config, base) {
                Some(access_cfg) => {
                    match eqproxy_net::AccessLog::start(&access_cfg, Arc::clone(&metrics)).await {
                        Ok(handle) => Some(handle),
                        Err(err) => {
                            let located =
                                format!("access_log.path: access log cannot be opened: {err}");
                            if let Some(err) = resolution_config_error(path, source, &located) {
                                eprintln!("{err}");
                            } else {
                                eprintln!("error: access log cannot be opened: {err}");
                            }
                            return Err(1);
                        }
                    }
                }
                None => None,
            };
            let access = access_handle.as_ref().map(|handle| Arc::clone(&handle.log));
            let modes = Arc::new(eqproxy_net::ServerModes::new());
            let acme = match crate::acme::AcmeRuntime::build(&config, base).await {
                Ok(runtime) => runtime.map(Arc::new),
                Err(msg) => {
                    if let Some(err) = resolution_config_error(path, source, &msg) {
                        eprintln!("{err}");
                    } else {
                        eprintln!("error: ACME: {msg}");
                    }
                    return Err(1);
                }
            };
            let (listeners, live_backends) = match resolve_with(
                &config,
                base,
                &modes,
                access.as_ref(),
                &metrics,
                acme.as_deref(),
            ) {
                Ok(resolved) => resolved,
                Err(msg) => {
                    if let Some(err) = resolution_config_error(path, source, &msg) {
                        eprintln!("{err}");
                    } else {
                        eprintln!("error: inconsistent configuration after validation: {msg}");
                    }
                    return Err(1);
                }
            };
            (
                listeners,
                Some(ServePrepared {
                    metrics,
                    acme,
                    modes,
                    live_backends,
                    access,
                    access_handle,
                }),
            )
        }
    };

    if listeners.is_empty() {
        eprintln!("error: the configuration defines no listeners; nothing to serve");
        return Err(1);
    }

    let admin = match resolve_admin(&config, base) {
        Ok(admin) => admin,
        Err(msg) => {
            if let Some(err) = resolution_config_error(path, source, &msg) {
                eprintln!("{err}");
            } else {
                eprintln!("error: {msg}");
            }
            return Err(1);
        }
    };

    for warning in &result.warnings {
        eprintln!("warning: {warning}");
    }

    Ok(Prepared {
        config,
        listeners,
        admin,
        serve,
    })
}

/// Gate checks of `Check` mode after semantic validation: access-log probe,
/// resolution, zero-listener rule and admin plane. Returns the decisions or
/// the operator-facing error line; `gate` prints it and `validate --json`
/// serialises it, so both run the exact same checks.
#[allow(clippy::result_large_err)]
fn check_mode_ready(
    config: &Config,
    path: &Path,
    source: &str,
) -> Result<(Vec<ResolvedListener>, Option<ResolvedAdmin>), ModeError> {
    let base = base_dir(path);
    if let Some(access_cfg) = access_settings(config, base)
        && let Err(err) = eqproxy_net::AccessLog::probe(&access_cfg)
    {
        // Probe failures name the access-log destination; cite its directive.
        let located = format!("access_log.path: access log cannot be opened: {err}");
        return Err(resolution_config_error(path, source, &located).map_or_else(
            || ModeError::Message(format!("error: access log cannot be opened: {err}")),
            ModeError::Config,
        ));
    }
    let listeners = resolve(config, base).map_err(|msg| {
        resolution_config_error(path, source, &msg).map_or_else(
            || {
                ModeError::Message(format!(
                    "error: inconsistent configuration after validation: {msg}"
                ))
            },
            ModeError::Config,
        )
    })?;
    if listeners.is_empty() {
        return Err(ModeError::Message(
            "error: the configuration defines no listeners; nothing to serve".to_owned(),
        ));
    }
    let admin = resolve_admin(config, base).map_err(|msg| {
        resolution_config_error(path, source, &msg).map_or_else(
            || ModeError::Message(format!("error: {msg}")),
            ModeError::Config,
        )
    })?;
    Ok((listeners, admin))
}

async fn validate(path: &Path, json_output: bool, max_sections: usize) -> u8 {
    let (source, config, result) = match load_and_check_with_source(path, max_sections) {
        Ok(loaded) => loaded,
        Err(err) => {
            if json_output {
                let report = json!({
                    "schema_version": JSON_SCHEMA_VERSION,
                    "command": "config.validate",
                    "ok": false,
                    "file": path.display().to_string(),
                    "errors": [err.to_json()],
                    "warnings": [],
                });
                return emit_json_value(&report, 1);
            }
            eprintln!("{err}");
            return 1;
        }
    };
    if json_output {
        let warnings = result.warnings.clone();
        if !result.is_valid() {
            let report = json!({
                "schema_version": JSON_SCHEMA_VERSION,
                "command": "config.validate",
                "ok": false,
                "file": path.display().to_string(),
                "errors": result.errors.iter().map(ConfigError::to_json).collect::<Vec<_>>(),
                "warnings": warnings,
            });
            return emit_json_value(&report, 1);
        }
        return match check_mode_ready(&config, path, &source) {
            Ok(_) => {
                let report = json!({
                    "schema_version": JSON_SCHEMA_VERSION,
                    "command": "config.validate",
                    "ok": true,
                    "file": path.display().to_string(),
                    "errors": [],
                    "warnings": warnings,
                });
                emit_json_value(&report, 0)
            }
            Err(err) => {
                let report = json!({
                    "schema_version": JSON_SCHEMA_VERSION,
                    "command": "config.validate",
                    "ok": false,
                    "file": path.display().to_string(),
                    "errors": [err.json()],
                    "warnings": warnings,
                });
                emit_json_value(&report, 1)
            }
        };
    }
    let prepared = match gate(config, result, &source, path, GateMode::Check).await {
        Ok(prepared) => prepared,
        Err(code) => return code,
    };
    println!(
        "config OK: {} listener(s), {} backend(s) in {}",
        prepared.config.listener.len(),
        prepared.config.backend.len(),
        path.display()
    );
    0
}

/// Version of every `--json` report (docs/config-json.md). The JSON contract
/// is unstable before 1.0; a breaking change bumps this number.
const JSON_SCHEMA_VERSION: u32 = 1;

/// Emits a JSON report on stdout. A reader that closed the pipe is success;
/// any other write failure becomes the command's exit status, like every
/// other report.
fn emit_json_value(value: &Json, exit_code: u8) -> u8 {
    match serde_json::to_string_pretty(value) {
        Ok(text) => emit_report_or_exit(&text).unwrap_or(exit_code),
        Err(err) => {
            eprintln!("error: could not serialise the JSON report: {err}");
            1
        }
    }
}

/// A non-configuration error (bad argument, failed resolution) in the same
/// flat shape `ConfigError::to_json` uses, with only `cause` populated.
fn cli_error_json(message: &str) -> Json {
    json!({
        "code": null,
        "file": null,
        "line": null,
        "column": null,
        "field": null,
        "cause": message,
        "example": "",
    })
}

// --- Resolution errors with the source location of the directive (D-02) ---

/// Leading field path of a resolver error message (`maps.m.file ...`,
/// `listener.web.tls.cert ...`). `None` when the message does not start with a
/// field path, so no location is invented for it.
fn resolution_field(message: &str) -> Option<&str> {
    let token = message.split_whitespace().next()?.trim_end_matches(':');
    if token.is_empty()
        || !token
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-' | '[' | ']'))
    {
        return None;
    }
    Some(token)
}

/// Stable code of a resolver error, from the field family it names.
fn resolution_code(field: &str) -> &'static str {
    let lower = field.to_ascii_lowercase();
    if lower == "maps" || lower.starts_with("maps.") {
        codes::E_MAP
    } else if lower.contains("acme") {
        codes::E_ACME
    } else if lower.contains("error_pages") {
        codes::E_ERROR_PAGES
    } else if lower.contains("tls") {
        codes::E_TLS
    } else if lower.starts_with("admin") {
        codes::E_ADMIN
    } else if lower.starts_with("access_log") {
        codes::E_ACCESS_LOG
    } else if lower.starts_with("backend.") || lower == "backend" {
        codes::E_BACKEND
    } else if lower.starts_with("listener.") || lower == "listener" {
        codes::E_LISTENER
    } else {
        codes::E_GLOBAL
    }
}

/// Copy-ready example for the resource field a resolver error names.
// Field names are lowercased configuration paths, not filesystem paths: the
// extension-like suffixes below are matched exactly on purpose.
#[allow(clippy::case_sensitive_file_extension_comparisons)]
fn resolution_example(field: &str) -> String {
    let lower = field.to_ascii_lowercase();
    let example = if lower.ends_with(".cert") || lower.ends_with("_cert") {
        "cert = \"/path/to/cert.pem\" (readable PEM, relative to the config file)"
    } else if lower.ends_with(".key") || lower.ends_with("_key") {
        "key = \"/path/to/key.pem\" (readable PEM, relative to the config file)"
    } else if lower.ends_with("ca_file") || lower.ends_with("_ca") {
        "ca_file = \"/path/to/ca.pem\" (readable PEM, relative to the config file)"
    } else if lower.starts_with("maps.") && lower.ends_with(".file") {
        "file = \"tenants.map\" (readable, relative to the config file)"
    } else if lower.starts_with("maps.") && lower.ends_with(".entries") {
        "entries = { acme = \"vip\" } (inline map data)"
    } else if lower.starts_with("maps.") {
        "file = \"tenants.map\" or entries = { acme = \"vip\" } (exactly one)"
    } else if lower.contains("error_pages") {
        "file = \"/path/to/page.txt\" (readable file within the page size bound)"
    } else if lower.ends_with("token_file") {
        "token_file = \"/path/to/admin-token.txt\" (one secret, at least 16 bytes)"
    } else if lower.starts_with("access_log") {
        "path = \"/var/log/eqproxy/access.log\" (writable destination)"
    } else {
        "correct the referenced resource path or permissions named in the cause (see eqproxy.toml.example)"
    };
    example.to_owned()
}

/// Turns a resolver error that starts with a field path into a located
/// [`ConfigError`] (`archivo:línea:columna`, field, stable code, cause and
/// example) using the same `SourceMap` as the semantic checks. `None` when the
/// field or its position is unknown: the caller then keeps the plain message.
fn resolution_config_error(file: &Path, source: &str, message: &str) -> Option<ConfigError> {
    let field = resolution_field(message)?;
    let location = SourceMap::new(source).locate(field)?;
    let rest = message.strip_prefix(field).unwrap_or(message).trim_start();
    let rest = rest.strip_prefix(':').unwrap_or(rest).trim_start();
    let cause = if rest.is_empty() {
        message.to_owned()
    } else {
        rest.to_owned()
    };
    Some(ConfigError {
        file: file.to_path_buf(),
        location: Some(location),
        field: Some(field.to_owned()),
        cause,
        example: resolution_example(field),
        code: resolution_code(field),
    })
}

/// Result of the check-mode gate: a located configuration error, or a plain
/// operator message for an error that has no directive to point at.
enum ModeError {
    Config(ConfigError),
    Message(String),
}

impl ModeError {
    fn print(&self) {
        match self {
            Self::Config(err) => eprintln!("{err}"),
            Self::Message(message) => eprintln!("{message}"),
        }
    }

    fn json(&self) -> Json {
        match self {
            Self::Config(err) => err.to_json(),
            Self::Message(message) => cli_error_json(message),
        }
    }
}

/// Compares two configurations for the pre-apply safety workflow (Phase 3).
///
/// Both sides must load and validate like `validate` does. The report lists
/// the configuration differences and, oriented to traffic (D-06), the rules,
/// backends/pools, TLS and limits/timeouts each side would serve; `--journey`
/// classifies named requests against both sides with the same rule trace
/// `config explain` uses. Exit 0 always carries the report on stdout; exit 1
/// means a side could not be loaded or validated, with the errors on stderr
/// (or in the JSON report when `--json`).
#[allow(clippy::too_many_lines)]
fn diff(
    left: &Path,
    right: &Path,
    raw_journeys: &[String],
    json_output: bool,
    max_sections: usize,
) -> u8 {
    let mut journeys = Vec::with_capacity(raw_journeys.len());
    for raw in raw_journeys {
        match parse_journey(raw) {
            Ok(journey) => journeys.push(journey),
            Err(msg) => {
                if json_output {
                    let report = json!({
                        "schema_version": JSON_SCHEMA_VERSION,
                        "command": "config.diff",
                        "ok": false,
                        "left": left.display().to_string(),
                        "right": right.display().to_string(),
                        "warnings": [],
                        "errors": [cli_error_json(&msg)],
                        "changes": [],
                        "traffic": TrafficDiff::default(),
                        "journeys": [],
                    });
                    return emit_json_value(&report, 1);
                }
                eprintln!("error: {msg}");
                return 1;
            }
        }
    }
    let left_loaded = load_and_check_with_source(left, max_sections);
    let right_loaded = load_and_check_with_source(right, max_sections);
    let mut warnings: Vec<String> = Vec::new();
    let mut errors: Vec<ConfigError> = Vec::new();
    // True when both sides parsed and at least one failed validation (as
    // opposed to a read/parse error, which prints its own error only).
    let mut refused_invalid = false;
    let mut left_config = None;
    let mut right_config = None;
    let mut left_source = None;
    let mut right_source = None;
    match left_loaded {
        Ok((source, config, result)) => {
            warnings.extend(result.warnings.iter().cloned());
            errors.extend(result.errors.iter().cloned());
            if result.is_valid() {
                left_source = Some(source);
                left_config = Some(config);
            } else {
                refused_invalid = true;
            }
        }
        Err(err) => errors.push(err),
    }
    match right_loaded {
        Ok((source, config, result)) => {
            warnings.extend(result.warnings.iter().cloned());
            errors.extend(result.errors.iter().cloned());
            if result.is_valid() {
                right_source = Some(source);
                right_config = Some(config);
            } else {
                refused_invalid = true;
            }
        }
        Err(err) => errors.push(err),
    }
    let (Some(left_config), Some(right_config)) = (left_config, right_config) else {
        if json_output {
            let report = json!({
                "schema_version": JSON_SCHEMA_VERSION,
                "command": "config.diff",
                "ok": false,
                "left": left.display().to_string(),
                "right": right.display().to_string(),
                "warnings": warnings,
                "errors": errors.iter().map(ConfigError::to_json).collect::<Vec<_>>(),
                "changes": [],
                "traffic": TrafficDiff::default(),
                "journeys": [],
            });
            return emit_json_value(&report, 1);
        }
        for warning in &warnings {
            eprintln!("warning: {warning}");
        }
        for err in &errors {
            eprintln!("{err}");
        }
        if refused_invalid {
            eprintln!("invalid config: refusing to diff until both sides validate");
        }
        return 1;
    };

    // Journeys need the compiled, resolved model the proxy and `explain`
    // use; without `--journey` the comparison stays a pure function of the
    // parsed configs (no certs or map files are read).
    let (left_listeners, right_listeners) = if journeys.is_empty() {
        (Vec::new(), Vec::new())
    } else {
        let left_resolved = resolve(&left_config, base_dir(left));
        let right_resolved = resolve(&right_config, base_dir(right));
        match (left_resolved, right_resolved) {
            (Ok(l), Ok(r)) => (l, r),
            (l, r) => {
                let mut lines = Vec::new();
                let mut error_values = Vec::new();
                if let Err(msg) = l {
                    let located = left_source
                        .as_deref()
                        .and_then(|source| resolution_config_error(left, source, &msg));
                    if let Some(err) = located {
                        lines.push(err.to_string());
                        error_values.push(err.to_json());
                    } else {
                        let line = format!(
                            "error: inconsistent configuration after validation ({}): {msg}",
                            left.display()
                        );
                        error_values.push(cli_error_json(&line));
                        lines.push(line);
                    }
                }
                if let Err(msg) = r {
                    let located = right_source
                        .as_deref()
                        .and_then(|source| resolution_config_error(right, source, &msg));
                    if let Some(err) = located {
                        lines.push(err.to_string());
                        error_values.push(err.to_json());
                    } else {
                        let line = format!(
                            "error: inconsistent configuration after validation ({}): {msg}",
                            right.display()
                        );
                        error_values.push(cli_error_json(&line));
                        lines.push(line);
                    }
                }
                if json_output {
                    let report = json!({
                        "schema_version": JSON_SCHEMA_VERSION,
                        "command": "config.diff",
                        "ok": false,
                        "left": left.display().to_string(),
                        "right": right.display().to_string(),
                        "warnings": warnings,
                        "errors": error_values,
                        "changes": [],
                        "traffic": TrafficDiff::default(),
                        "journeys": [],
                    });
                    return emit_json_value(&report, 1);
                }
                for warning in &warnings {
                    eprintln!("warning: {warning}");
                }
                for line in &lines {
                    eprintln!("{line}");
                }
                return 1;
            }
        }
    };

    let traffic = traffic_diff(&left_config, &right_config);
    let journey_results = classify_journeys(&journeys, &left_listeners, &right_listeners);
    if json_output {
        let report = json!({
            "schema_version": JSON_SCHEMA_VERSION,
            "command": "config.diff",
            "ok": true,
            "left": left.display().to_string(),
            "right": right.display().to_string(),
            "warnings": warnings,
            "errors": [],
            "changes": diff_changes(&left_config, &right_config),
            "traffic": traffic,
            "journeys": journey_results,
        });
        return emit_json_value(&report, 0);
    }
    for warning in &warnings {
        eprintln!("warning: {warning}");
    }
    emit_report_or_exit(&diff_report_full(
        &left_config,
        &right_config,
        &traffic,
        &journey_results,
    ))
    .unwrap_or_default()
}

/// Renders the comparison. Pure function of the two parsed configs
/// (verified by unit test); the only I/O of `diff` is printing it.
///
/// Line vocabulary, mirroring `diff(1)`: `+` only in right, `-` only in
/// left, `~` changed. Section maps are `BTreeMap`s, so the order is
/// deterministic. Server lists compare through `server_entries`, hence the
/// legacy single `server` and the `servers` list use one vocabulary.
fn diff_report(left: &Config, right: &Config) -> String {
    let changes = diff_changes(left, right);
    let mut out = String::new();
    if changes.is_empty() {
        out.push_str("no differences");
    } else {
        let _ = writeln!(out, "{} difference(s):", changes.len());
        for change in &changes {
            let _ = writeln!(out, "{change}");
        }
    }
    out
}

/// The full human report of `config diff`: the configuration differences,
/// the traffic-oriented diff (rules, pools, TLS, limits) and the journey
/// classification. A rule-only change has no legacy configuration line, so
/// "no differences" is only printed when every section is empty.
fn diff_report_full(
    left: &Config,
    right: &Config,
    traffic: &TrafficDiff,
    journeys: &[JourneyResult],
) -> String {
    let changes = diff_changes(left, right);
    let mut out = String::new();
    if changes.is_empty() && traffic.is_empty() {
        out.push_str("no differences");
    } else {
        if !changes.is_empty() {
            let _ = writeln!(out, "{} difference(s):", changes.len());
            for change in &changes {
                let _ = writeln!(out, "{change}");
            }
        }
        if !traffic.is_empty() {
            out.push_str("traffic diff:\n");
            out.push_str(&traffic.render());
        }
    }
    if !journeys.is_empty() {
        if !out.is_empty() {
            out.push('\n');
        }
        out.push_str("journeys:\n");
        for journey in journeys {
            let _ = writeln!(out, "  {}", journey.line());
        }
    }
    while out.ends_with('\n') {
        out.pop();
    }
    out
}

// ---------------------------------------------------------------------------
// Traffic-oriented diff and journey classification (D-06)
// ---------------------------------------------------------------------------

/// One row of the journey table passed to `config diff --journey`.
#[derive(Debug, Clone)]
struct Journey {
    name: String,
    method: String,
    path: String,
    host: String,
    headers: Vec<(String, String)>,
}

/// Parses `<name>: <METHOD> <PATH> <HOST> [| Header: value; Header2: value2]`.
/// Every failure names the offending text and the accepted shape.
fn parse_journey(raw: &str) -> Result<Journey, String> {
    let example = "<name>: <METHOD> <PATH> <HOST> [| Header: value; Header2: value2]";
    let Some((name, rest)) = raw.split_once(':') else {
        return Err(format!(
            "--journey {raw:?} has no \"<name>:\" prefix; expected \"{example}\""
        ));
    };
    let name = name.trim();
    if name.is_empty() {
        return Err(format!(
            "--journey {raw:?} has an empty name; expected \"{example}\""
        ));
    }
    let (request_part, headers_part) = match rest.split_once('|') {
        Some((request, headers)) => (request, Some(headers)),
        None => (rest, None),
    };
    let parts: Vec<&str> = request_part.split_whitespace().collect();
    if parts.len() != 3 {
        return Err(format!(
            "--journey \"{name}\" needs <METHOD> <PATH> <HOST>; expected \"{example}\""
        ));
    }
    let mut headers = Vec::new();
    if let Some(raw_headers) = headers_part {
        for raw_header in raw_headers.split(';') {
            let raw_header = raw_header.trim();
            if raw_header.is_empty() {
                continue;
            }
            let Some((header_name, value)) = raw_header.split_once(':') else {
                return Err(format!(
                    "--journey \"{name}\" header {raw_header:?} is not \"Name: value\""
                ));
            };
            let header_name = header_name.trim();
            if header_name.is_empty() {
                return Err(format!(
                    "--journey \"{name}\" header {raw_header:?} has an empty name"
                ));
            }
            headers.push((header_name.to_owned(), value.trim().to_owned()));
        }
    }
    Ok(Journey {
        name: name.to_owned(),
        method: parts[0].to_owned(),
        path: parts[1].to_owned(),
        host: parts[2].to_owned(),
        headers,
    })
}

/// One classified request header, for the JSON journey report.
#[derive(Debug, Clone, Serialize)]
struct JourneyHeader {
    name: String,
    value: String,
}

/// Routing outcome of one journey on one side: the same fields `explain`
/// reports (winning rule, resulting action, backend contacted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct JourneyRoute {
    rule: String,
    rule_index: Option<usize>,
    action: String,
    backend: String,
}

/// Classification of one journey against one listener name on both sides.
#[derive(Debug, Clone, Serialize)]
struct JourneyResult {
    name: String,
    listener: String,
    method: String,
    path: String,
    host: String,
    headers: Vec<JourneyHeader>,
    classification: &'static str,
    old: Option<JourneyRoute>,
    new: Option<JourneyRoute>,
}

/// The backend a matched action contacts, as the journey report names it:
/// the backend name, the split targets with their weights, or `-` for local
/// responses.
fn action_target(action: &eqproxy_net::RouteAction) -> String {
    match action {
        eqproxy_net::RouteAction::Backend { backend, .. } => backend.name.clone(),
        eqproxy_net::RouteAction::Split { targets, .. } => {
            let parts: Vec<String> = targets
                .targets()
                .iter()
                .map(|target| format!("{} w={}", target.backend.name, target.weight))
                .collect();
            format!("split[{}]", parts.join(", "))
        }
        eqproxy_net::RouteAction::Redirect { .. } | eqproxy_net::RouteAction::Direct { .. } => {
            "-".to_owned()
        }
    }
}

/// Evaluates one journey on one resolved listener using the shared trace
/// engine (`trace_routes`), so the diff can never disagree with `explain`.
fn journey_route(listener: &ResolvedListener, journey: &Journey) -> JourneyRoute {
    let facts = RequestFacts {
        method: &journey.method,
        host: &journey.host,
        path: &journey.path,
        headers: &journey.headers,
        peer: IpAddr::V4(Ipv4Addr::LOCALHOST),
        maps: listener.maps.as_ref(),
    };
    let trace = trace_routes(listener, &facts);
    if let Some(index) = trace.winner
        && let Some(evaluated) = trace.rules.get(index)
        && let RuleOutcome::Matched { action, headers } = &evaluated.outcome
    {
        return JourneyRoute {
            rule: evaluated.name.to_owned(),
            rule_index: Some(index),
            action: format!(
                "{}{}",
                action_summary(action, &journey.host, &journey.path),
                headers_summary(*headers)
            ),
            backend: action_target(action),
        };
    }
    let (action, backend) = if let Some(default) = &listener.default_response {
        (
            format!("default_response {}", default.status),
            "-".to_owned(),
        )
    } else if let Some(redirect) = &listener.redirect {
        let rendered =
            eqproxy_core::rules::render_location(&redirect.location, &journey.host, &journey.path)
                .unwrap_or_else(|why| format!("(invalid template: {why})"));
        (
            format!("redirect {} -> {rendered:?}", redirect.status),
            "-".to_owned(),
        )
    } else if let Some(backend) = &listener.backend {
        (
            format!("default backend \"{}\"", backend.name),
            backend.name.clone(),
        )
    } else {
        ("no fallback".to_owned(), "-".to_owned())
    };
    JourneyRoute {
        rule: "default".to_owned(),
        rule_index: None,
        action,
        backend,
    }
}

/// Classifies every journey on every listener name present on either side.
/// A listener present on both sides with the same outcome is `unchanged`;
/// any difference in rule, action or backend is `changed`.
fn classify_journeys(
    journeys: &[Journey],
    left: &[ResolvedListener],
    right: &[ResolvedListener],
) -> Vec<JourneyResult> {
    let left_map: BTreeMap<&str, &ResolvedListener> =
        left.iter().map(|l| (l.name.as_str(), l)).collect();
    let right_map: BTreeMap<&str, &ResolvedListener> =
        right.iter().map(|l| (l.name.as_str(), l)).collect();
    let mut names: BTreeSet<&str> = BTreeSet::new();
    names.extend(left_map.keys().copied());
    names.extend(right_map.keys().copied());
    let mut results = Vec::with_capacity(journeys.len() * names.len());
    for journey in journeys {
        for name in &names {
            let old = left_map.get(name).map(|l| journey_route(l, journey));
            let new = right_map.get(name).map(|l| journey_route(l, journey));
            // Position in the rule list is not traffic behaviour: a rule added
            // before another shifts indices without changing what any request
            // does. Compare the rule name, action and backend only.
            let same = match (&old, &new) {
                (Some(old), Some(new)) => {
                    old.rule == new.rule && old.action == new.action && old.backend == new.backend
                }
                _ => false,
            };
            let classification = if same { "unchanged" } else { "changed" };
            results.push(JourneyResult {
                name: journey.name.clone(),
                listener: (*name).to_owned(),
                method: journey.method.clone(),
                path: journey.path.clone(),
                host: journey.host.clone(),
                headers: journey
                    .headers
                    .iter()
                    .map(|(name, value)| JourneyHeader {
                        name: name.clone(),
                        value: value.clone(),
                    })
                    .collect(),
                classification,
                old,
                new,
            });
        }
    }
    results
}

impl JourneyResult {
    /// The request as one human token: method, path, host and headers.
    fn request_text(&self) -> String {
        if self.headers.is_empty() {
            format!("{} {} host={}", self.method, self.path, self.host)
        } else {
            let headers: Vec<String> = self
                .headers
                .iter()
                .map(|header| format!("{}: {}", header.name, header.value))
                .collect();
            format!(
                "{} {} host={} headers=[{}]",
                self.method,
                self.path,
                self.host,
                headers.join("; ")
            )
        }
    }

    /// The human classification line of one journey.
    fn line(&self) -> String {
        let side = |route: Option<&JourneyRoute>| {
            route.map_or("(no listener)".to_owned(), |route| {
                format!(
                    "rule \"{}\", action {}, backend {}",
                    route.rule, route.action, route.backend
                )
            })
        };
        if self.classification == "unchanged" {
            format!(
                "{} {} @ listener \"{}\": unchanged ({})",
                self.name,
                self.request_text(),
                self.listener,
                side(self.new.as_ref())
            )
        } else {
            let rule = |route: Option<&JourneyRoute>| {
                route.map_or("(no listener)".to_owned(), |route| {
                    format!("\"{}\"", route.rule)
                })
            };
            let action = |route: Option<&JourneyRoute>| {
                route.map_or("(no listener)".to_owned(), |route| route.action.clone())
            };
            let backend = |route: Option<&JourneyRoute>| {
                route.map_or("(no listener)".to_owned(), |route| route.backend.clone())
            };
            format!(
                "{} {} @ listener \"{}\": changed (rule {} -> {}; action {} -> {}; backend {} -> {})",
                self.name,
                self.request_text(),
                self.listener,
                rule(self.old.as_ref()),
                rule(self.new.as_ref()),
                action(self.old.as_ref()),
                action(self.new.as_ref()),
                backend(self.old.as_ref()),
                backend(self.new.as_ref())
            )
        }
    }
}

/// `+ rule[i] "name": summary` row of the traffic diff.
#[derive(Debug, Clone, Serialize)]
struct RuleChange {
    index: usize,
    name: String,
    summary: String,
}

/// One split target and its weight.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct WeightEntry {
    backend: String,
    weight: u32,
}

/// The split weights of a rule on both sides (present when the change is
/// weight-only).
#[derive(Debug, Clone, Serialize)]
struct SplitWeights {
    from: Vec<WeightEntry>,
    to: Vec<WeightEntry>,
}

/// A rule present on both sides with a different condition/action/rewrite/
/// header summary. `weight_only` marks a change that touches nothing but the
/// split targets' shares.
#[derive(Debug, Clone, Serialize)]
struct RuleModified {
    name: String,
    from: String,
    to: String,
    weight_only: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    split_weights: Option<SplitWeights>,
}

/// One named field that changed, old value -> new value.
#[derive(Debug, Clone, Serialize)]
struct FieldChange {
    field: String,
    from: Json,
    to: Json,
}

/// Default/fallback summary of a listener, old -> new.
#[derive(Debug, Clone, Serialize)]
struct DefaultChange {
    from: String,
    to: String,
}

/// Traffic-relevant changes of one listener.
#[derive(Debug, Clone, Serialize, Default)]
struct ListenerDiff {
    name: String,
    /// `added`, `removed` or `changed`.
    status: String,
    rules_added: Vec<RuleChange>,
    rules_removed: Vec<RuleChange>,
    rules_changed: Vec<RuleModified>,
    #[serde(skip_serializing_if = "Option::is_none")]
    default_change: Option<DefaultChange>,
    tls_changes: Vec<FieldChange>,
    limit_changes: Vec<FieldChange>,
    timeout_changes: Vec<FieldChange>,
}

/// One server present on only one side.
#[derive(Debug, Clone, Serialize)]
struct ServerChange {
    addr: String,
    weight: u32,
    backup: bool,
    priority: u32,
}

/// One field of an existing server that changed.
#[derive(Debug, Clone, Serialize)]
struct ServerModified {
    addr: String,
    field: &'static str,
    from: Json,
    to: Json,
    weight_only: bool,
}

/// Traffic-relevant changes of one backend/pool.
#[derive(Debug, Clone, Serialize, Default)]
struct BackendDiff {
    name: String,
    /// `added`, `removed` or `changed`.
    status: String,
    referenced_by: Vec<String>,
    servers_added: Vec<ServerChange>,
    servers_removed: Vec<ServerChange>,
    servers_changed: Vec<ServerModified>,
    pool_changes: Vec<FieldChange>,
    tls_changes: Vec<FieldChange>,
}

/// The traffic-oriented diff of two configurations: what changes for the
/// traffic, per listener and per backend/pool, never a text diff.
#[derive(Debug, Clone, Serialize, Default)]
struct TrafficDiff {
    listeners: Vec<ListenerDiff>,
    backends: Vec<BackendDiff>,
}

impl TrafficDiff {
    fn is_empty(&self) -> bool {
        self.listeners.is_empty() && self.backends.is_empty()
    }

    /// Human rendering, appended under `traffic diff:`.
    #[allow(clippy::too_many_lines)]
    fn render(&self) -> String {
        let mut out = String::new();
        for listener in &self.listeners {
            match listener.status.as_str() {
                "added" => {
                    let _ = writeln!(out, "+ listener \"{}\" (added):", listener.name);
                }
                "removed" => {
                    let _ = writeln!(out, "- listener \"{}\" (removed):", listener.name);
                }
                _ => {
                    let _ = writeln!(out, "listener \"{}\":", listener.name);
                }
            }
            for change in &listener.rules_added {
                let _ = writeln!(
                    out,
                    "  + rule[{}] \"{}\": {}",
                    change.index, change.name, change.summary
                );
            }
            for change in &listener.rules_removed {
                let _ = writeln!(
                    out,
                    "  - rule[{}] \"{}\": {}",
                    change.index, change.name, change.summary
                );
            }
            for change in &listener.rules_changed {
                if change.weight_only
                    && let Some(weights) = &change.split_weights
                {
                    let render = |entries: &[WeightEntry]| {
                        entries
                            .iter()
                            .map(|entry| format!("{}={}", entry.backend, entry.weight))
                            .collect::<Vec<_>>()
                            .join(", ")
                    };
                    let _ = writeln!(
                        out,
                        "  ~ rule \"{}\" split weights: [{}] -> [{}] (weight-only)",
                        change.name,
                        render(&weights.from),
                        render(&weights.to)
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "  ~ rule \"{}\": {} -> {}",
                        change.name, change.from, change.to
                    );
                }
            }
            if let Some(default) = &listener.default_change {
                let _ = writeln!(out, "  ~ default: {} -> {}", default.from, default.to);
            }
            for change in &listener.tls_changes {
                let _ = writeln!(
                    out,
                    "  ~ tls {}: {} -> {}",
                    change.field,
                    value_text(&change.from),
                    value_text(&change.to)
                );
            }
            for change in &listener.limit_changes {
                let _ = writeln!(
                    out,
                    "  ~ limit {}: {} -> {}",
                    change.field,
                    limit_value_text(&change.field, &change.from),
                    limit_value_text(&change.field, &change.to)
                );
            }
            for change in &listener.timeout_changes {
                let _ = writeln!(
                    out,
                    "  ~ timeout {}: {} -> {}",
                    change.field,
                    value_text(&change.from),
                    value_text(&change.to)
                );
            }
        }
        for backend in &self.backends {
            match backend.status.as_str() {
                "added" => {
                    let _ = writeln!(out, "+ backend \"{}\" (added):", backend.name);
                }
                "removed" => {
                    let _ = writeln!(out, "- backend \"{}\" (removed):", backend.name);
                }
                _ => {
                    let _ = writeln!(out, "backend \"{}\":", backend.name);
                }
            }
            if !backend.referenced_by.is_empty() {
                let _ = writeln!(out, "  referenced by: {}", backend.referenced_by.join("; "));
            }
            for server in &backend.servers_added {
                let _ = writeln!(out, "  + server {}", server_change_text(server));
            }
            for server in &backend.servers_removed {
                let _ = writeln!(out, "  - server {}", server_change_text(server));
            }
            for change in &backend.servers_changed {
                let _ = writeln!(
                    out,
                    "  ~ server {} {}: {} -> {}{}",
                    change.addr,
                    change.field,
                    value_text(&change.from),
                    value_text(&change.to),
                    if change.weight_only {
                        " (weight-only)"
                    } else {
                        ""
                    }
                );
            }
            for change in &backend.pool_changes {
                let _ = writeln!(
                    out,
                    "  ~ pool {}: {} -> {}",
                    change.field,
                    value_text(&change.from),
                    value_text(&change.to)
                );
            }
            for change in &backend.tls_changes {
                let _ = writeln!(
                    out,
                    "  ~ tls {}: {} -> {}",
                    change.field,
                    value_text(&change.from),
                    value_text(&change.to)
                );
            }
        }
        out
    }
}

/// `addr weight=N[, backup][, priority=P]` for an added/removed server.
fn server_change_text(server: &ServerChange) -> String {
    let mut out = format!("{} weight={}", server.addr, server.weight);
    if server.backup {
        out.push_str(", backup");
    }
    if server.priority > 0 {
        let _ = write!(out, ", priority={}", server.priority);
    }
    out
}

/// How a JSON scalar is shown inside a human diff line.
fn value_text(value: &Json) -> String {
    match value {
        Json::Null => "none".to_owned(),
        Json::String(text) => format!("{text:?}"),
        Json::Bool(flag) => flag.to_string(),
        Json::Number(number) => number.to_string(),
        other => other.to_string(),
    }
}

/// `max_body_bytes` has no `null` in the TOML: absence means unlimited.
fn limit_value_text(field: &str, value: &Json) -> String {
    if field == "max_body_bytes" && value.is_null() {
        "unlimited".to_owned()
    } else {
        value_text(value)
    }
}

/// Effective default summary of a listener (`explain`'s `route_decision`
/// fallback, in one token).
fn listener_fallback_summary(listener: &eqproxy_config::schema::ListenerConfig) -> String {
    if let Some(default) = &listener.default_response {
        format!("default_response {}", default.status)
    } else if let Some(redirect) = &listener.redirect {
        format!(
            "redirect {} -> {:?}",
            redirect.status.unwrap_or(301),
            redirect.location
        )
    } else if let Some(backend) = &listener.backend {
        format!("backend {backend:?}")
    } else {
        "none".to_owned()
    }
}

/// Effective name of a rule in its listener (`rule-N` when unnamed).
fn rule_effective_name(rule: &eqproxy_config::schema::RuleConfig, index: usize) -> String {
    rule.name
        .clone()
        .unwrap_or_else(|| format!("rule-{}", index + 1))
}

fn condition_value(item: &eqproxy_config::schema::HeaderConditionConfig) -> String {
    if item.present {
        "present".to_owned()
    } else if let Some(exact) = &item.exact {
        format!("{exact:?}")
    } else if let Some(regex) = &item.regex {
        format!("~{regex:?}")
    } else {
        String::new()
    }
}

fn cookie_value(item: &eqproxy_config::schema::CookieConditionConfig) -> String {
    if item.present {
        "present".to_owned()
    } else if let Some(exact) = &item.exact {
        format!("{exact:?}")
    } else if let Some(regex) = &item.regex {
        format!("~{regex:?}")
    } else {
        String::new()
    }
}

/// Conditions of a rule in a deterministic, human-readable form.
fn rule_conditions_summary(rule: &eqproxy_config::schema::RuleConfig) -> String {
    let mut parts = Vec::new();
    if let Some(host) = &rule.host {
        parts.push(format!("host={host:?}"));
    }
    if let Some(host) = &rule.host_prefix {
        parts.push(format!("host_prefix={host:?}"));
    }
    if let Some(host) = &rule.host_regex {
        parts.push(format!("host_regex={host:?}"));
    }
    if let Some(path) = &rule.path {
        parts.push(format!("path={path:?}"));
    }
    if let Some(path) = &rule.path_prefix {
        parts.push(format!("path_prefix={path:?}"));
    }
    if let Some(path) = &rule.path_regex {
        parts.push(format!("path_regex={path:?}"));
    }
    if !rule.not_path_prefix.is_empty() {
        parts.push(format!("not_path_prefix={:?}", rule.not_path_prefix));
    }
    if !rule.methods.is_empty() {
        parts.push(format!("methods={:?}", rule.methods));
    }
    if !rule.headers.is_empty() {
        let items: Vec<String> = rule
            .headers
            .iter()
            .map(|header| format!("{}={}", header.name, condition_value(header)))
            .collect();
        parts.push(format!("headers=[{}]", items.join(", ")));
    }
    if !rule.cookies.is_empty() {
        let items: Vec<String> = rule
            .cookies
            .iter()
            .map(|cookie| format!("{}={}", cookie.name, cookie_value(cookie)))
            .collect();
        parts.push(format!("cookies=[{}]", items.join(", ")));
    }
    if !rule.ip.is_empty() {
        parts.push(format!("ip={:?}", rule.ip));
    }
    if let Some(map) = &rule.map {
        let mut bits = vec![format!("name={:?}", map.name)];
        if let Some(key) = &map.key {
            bits.push(format!("key={key:?}"));
        }
        if let Some(header) = &map.header {
            bits.push(format!("header={header:?}"));
        }
        if let Some(equals) = &map.equals {
            bits.push(format!("equals={equals:?}"));
        }
        parts.push(format!("map({})", bits.join(", ")));
    }
    parts.join(", ")
}

/// Action of a rule in a deterministic, human-readable form.
fn rule_action_summary(rule: &eqproxy_config::schema::RuleConfig) -> String {
    let mut parts = Vec::new();
    if let Some(backend) = &rule.use_backend {
        parts.push(format!("use_backend {backend:?}"));
    }
    if let Some(split) = &rule.split {
        let items: Vec<String> = split
            .iter()
            .map(|target| format!("{}={}", target.backend, target.weight))
            .collect();
        parts.push(format!("split [{}]", items.join(", ")));
    }
    if let Some(hash) = &rule.hash_policy {
        parts.push(format!("hash_policy key={:?}", hash.key));
    }
    if let Some(mirror) = &rule.request_mirror {
        parts.push(format!(
            "mirror {}% -> {:?}",
            mirror.percentage, mirror.backend
        ));
    }
    if let Some(redirect) = &rule.redirect {
        parts.push(format!(
            "redirect {} -> {:?}",
            redirect.status.unwrap_or(301),
            redirect.location
        ));
    }
    if let Some(direct) = &rule.direct_response {
        parts.push(format!("direct_response {}", direct.status));
    }
    parts.join("; ")
}

/// Rewrite of a rule (`rewrite[...]` when present).
fn rule_rewrite_summary(rule: &eqproxy_config::schema::RuleConfig) -> String {
    let Some(rewrite) = &rule.rewrite else {
        return String::new();
    };
    let mut parts = Vec::new();
    if let Some(value) = &rewrite.path_prefix_rewrite {
        parts.push(format!("path_prefix_rewrite={value:?}"));
    }
    if let Some(value) = &rewrite.path_replace {
        parts.push(format!("path_replace={value:?}"));
    }
    if let Some(value) = &rewrite.path_regex_replace {
        parts.push(format!("path_regex_replace={value:?}"));
    }
    if let Some(value) = &rewrite.host_rewrite {
        parts.push(format!("host_rewrite={value:?}"));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" rewrite[{}]", parts.join(", "))
    }
}

/// Header actions and policies of a rule (`headers[...]` when present).
fn rule_headers_summary(rule: &eqproxy_config::schema::RuleConfig) -> String {
    let mut parts = Vec::new();
    for header in &rule.set_headers {
        parts.push(format!("set {}={:?}", header.name, header.value));
    }
    for header in &rule.add_headers {
        parts.push(format!("add {}={:?}", header.name, header.value));
    }
    for header in &rule.del_headers {
        parts.push(format!("del {header}"));
    }
    for header in &rule.response_headers {
        parts.push(format!("response {}={:?}", header.name, header.value));
    }
    if let Some(cors) = &rule.cors {
        parts.push(format!("cors origin {:?}", cors.allow_origin));
    }
    if let Some(limit) = &rule.rate_limit {
        parts.push(format!(
            "rate_limit {}/{:?} burst={:?}",
            limit.rate, limit.per, limit.burst
        ));
    }
    if let Some(auth) = &rule.auth {
        parts.push(format!(
            "auth(url={:?}, type={:?}, realm={:?})",
            auth.url, auth.kind, auth.realm
        ));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" headers[{}]", parts.join(", "))
    }
}

/// Full traffic summary of one rule: conditions, action, rewrite, headers.
fn rule_summary(rule: &eqproxy_config::schema::RuleConfig, index: usize) -> String {
    let conditions = rule_conditions_summary(rule);
    let action = rule_action_summary(rule);
    let mut out = if conditions.is_empty() {
        format!("do {action}")
    } else if action.is_empty() {
        format!("when {conditions}")
    } else {
        format!("when {conditions} -> {action}")
    };
    out.push_str(&rule_rewrite_summary(rule));
    out.push_str(&rule_headers_summary(rule));
    let _ = index;
    out
}

fn split_weights(rule: &eqproxy_config::schema::RuleConfig) -> Vec<WeightEntry> {
    let Some(targets) = rule.split.as_ref() else {
        return Vec::new();
    };
    targets
        .iter()
        .map(|target| WeightEntry {
            backend: target.backend.clone(),
            weight: target.weight,
        })
        .collect()
}

/// True when two different rules differ only in the weights of their split
/// targets (same targets in the same order, same everything else).
fn rules_differ_only_by_split_weights(
    left: &eqproxy_config::schema::RuleConfig,
    right: &eqproxy_config::schema::RuleConfig,
) -> bool {
    if left == right {
        return false;
    }
    let (Some(left_split), Some(right_split)) = (&left.split, &right.split) else {
        return false;
    };
    if left_split.len() != right_split.len() {
        return false;
    }
    let zeroed = |rule: &eqproxy_config::schema::RuleConfig,
                  targets: &[eqproxy_config::schema::SplitTargetConfig]| {
        let mut copy = rule.clone();
        copy.split = Some(
            targets
                .iter()
                .map(|target| eqproxy_config::schema::SplitTargetConfig {
                    backend: target.backend.clone(),
                    weight: 0,
                })
                .collect(),
        );
        copy
    };
    zeroed(left, left_split) == zeroed(right, right_split)
}

/// Added / removed / changed rules of one listener. Rules are matched by
/// their effective name when names are unique on both sides (so inserting a
/// rule in the middle does not turn every later rule into a change); with
/// duplicate names they are paired positionally.
fn diff_rules(
    left: &[eqproxy_config::schema::RuleConfig],
    right: &[eqproxy_config::schema::RuleConfig],
) -> (Vec<RuleChange>, Vec<RuleChange>, Vec<RuleModified>) {
    let left_names: Vec<String> = left
        .iter()
        .enumerate()
        .map(|(index, rule)| rule_effective_name(rule, index))
        .collect();
    let right_names: Vec<String> = right
        .iter()
        .enumerate()
        .map(|(index, rule)| rule_effective_name(rule, index))
        .collect();
    let unique = |names: &[String]| {
        let mut seen = BTreeSet::new();
        names.iter().all(|name| seen.insert(name))
    };
    let modified = |left_rule: &eqproxy_config::schema::RuleConfig,
                    left_index: usize,
                    right_rule: &eqproxy_config::schema::RuleConfig,
                    right_index: usize,
                    name: &str| {
        let weight_only = rules_differ_only_by_split_weights(left_rule, right_rule);
        RuleModified {
            name: name.to_owned(),
            from: rule_summary(left_rule, left_index),
            to: rule_summary(right_rule, right_index),
            weight_only,
            split_weights: weight_only.then(|| SplitWeights {
                from: split_weights(left_rule),
                to: split_weights(right_rule),
            }),
        }
    };
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    if unique(&left_names) && unique(&right_names) {
        for (index, name) in left_names.iter().enumerate() {
            if !right_names.contains(name) {
                removed.push(RuleChange {
                    index,
                    name: name.clone(),
                    summary: rule_summary(&left[index], index),
                });
            }
        }
        for (index, name) in right_names.iter().enumerate() {
            match left_names.iter().position(|candidate| candidate == name) {
                None => added.push(RuleChange {
                    index,
                    name: name.clone(),
                    summary: rule_summary(&right[index], index),
                }),
                Some(left_index) => {
                    if left[left_index] != right[index] {
                        changed.push(modified(
                            &left[left_index],
                            left_index,
                            &right[index],
                            index,
                            name,
                        ));
                    }
                }
            }
        }
    } else {
        let common = left.len().min(right.len());
        for index in 0..common {
            if left[index] != right[index] {
                changed.push(modified(
                    &left[index],
                    index,
                    &right[index],
                    index,
                    &right_names[index],
                ));
            }
        }
        for (index, rule) in left.iter().enumerate().skip(common) {
            removed.push(RuleChange {
                index,
                name: left_names[index].clone(),
                summary: rule_summary(rule, index),
            });
        }
        for (index, rule) in right.iter().enumerate().skip(common) {
            added.push(RuleChange {
                index,
                name: right_names[index].clone(),
                summary: rule_summary(rule, index),
            });
        }
    }
    (added, removed, changed)
}

/// TLS version in the human/JSON form the config uses (`"1.2"`/`"1.3"`).
fn tls_version_text(version: eqproxy_config::schema::TlsVersion) -> &'static str {
    match version {
        eqproxy_config::schema::TlsVersion::V1_2 => "1.2",
        eqproxy_config::schema::TlsVersion::V1_3 => "1.3",
    }
}

/// Listener TLS changes: cert, key, versions, ALPN, client CA and SNI/ACME
/// material. An absent `[listener.<name>.tls]` is compared as its defaults.
fn listener_tls_changes(
    left: Option<&eqproxy_config::schema::TlsServerConfig>,
    right: Option<&eqproxy_config::schema::TlsServerConfig>,
) -> Vec<FieldChange> {
    let cert = |tls: Option<&eqproxy_config::schema::TlsServerConfig>| {
        json!(tls.map_or("", |tls| tls.cert.as_str()))
    };
    let key = |tls: Option<&eqproxy_config::schema::TlsServerConfig>| {
        json!(tls.map_or("", |tls| tls.key.as_str()))
    };
    let acme = |tls: Option<&eqproxy_config::schema::TlsServerConfig>| {
        json!(
            tls.and_then(|tls| tls.acme.as_ref())
                .map(|sets| sets.sets().join(","))
        )
    };
    let sni = |tls: Option<&eqproxy_config::schema::TlsServerConfig>| {
        json!(format!(
            "{:?}",
            tls.map_or(Vec::new(), |tls| tls.certs.clone())
        ))
    };
    let alpn = |tls: Option<&eqproxy_config::schema::TlsServerConfig>| {
        json!(tls.map_or(Vec::new(), |tls| tls.alpn.clone()))
    };
    let min_version = |tls: Option<&eqproxy_config::schema::TlsServerConfig>| {
        json!(tls_version_text(
            tls.map_or(eqproxy_config::schema::TlsVersion::V1_2, |tls| tls
                .min_version)
        ))
    };
    let max_version = |tls: Option<&eqproxy_config::schema::TlsServerConfig>| {
        json!(tls.and_then(|tls| tls.max_version).map(tls_version_text))
    };
    let client_ca = |tls: Option<&eqproxy_config::schema::TlsServerConfig>| {
        json!(tls.and_then(|tls| tls.client_ca.clone()))
    };
    fields_changed(vec![
        ("cert", cert(left), cert(right)),
        ("key", key(left), key(right)),
        ("acme", acme(left), acme(right)),
        ("sni_certs", sni(left), sni(right)),
        ("alpn", alpn(left), alpn(right)),
        ("min_version", min_version(left), min_version(right)),
        ("max_version", max_version(left), max_version(right)),
        ("client_ca", client_ca(left), client_ca(right)),
    ])
}

/// Backend TLS changes: verify, CA, server name, client certificate, ALPN
/// and minimum version. An absent `[backend.<name>.tls]` verifies by
/// default (`verify = true`, no custom CA, host-derived server name).
fn backend_tls_changes(
    left: Option<&eqproxy_config::schema::TlsClientConfig>,
    right: Option<&eqproxy_config::schema::TlsClientConfig>,
) -> Vec<FieldChange> {
    let verify = |tls: Option<&eqproxy_config::schema::TlsClientConfig>| {
        json!(tls.is_none_or(|tls| tls.verify))
    };
    let ca_file = |tls: Option<&eqproxy_config::schema::TlsClientConfig>| {
        json!(tls.and_then(|tls| tls.ca_file.clone()))
    };
    let server_name = |tls: Option<&eqproxy_config::schema::TlsClientConfig>| {
        json!(tls.and_then(|tls| tls.server_name.clone()))
    };
    let client_cert = |tls: Option<&eqproxy_config::schema::TlsClientConfig>| {
        json!(tls.and_then(|tls| tls.client_cert.clone()))
    };
    let client_key = |tls: Option<&eqproxy_config::schema::TlsClientConfig>| {
        json!(tls.and_then(|tls| tls.client_key.clone()))
    };
    let alpn = |tls: Option<&eqproxy_config::schema::TlsClientConfig>| {
        json!(tls.map_or(Vec::new(), |tls| tls.alpn.clone()))
    };
    let min_version = |tls: Option<&eqproxy_config::schema::TlsClientConfig>| {
        json!(tls_version_text(
            tls.map_or(eqproxy_config::schema::TlsVersion::V1_2, |tls| tls
                .min_version)
        ))
    };
    fields_changed(vec![
        ("verify", verify(left), verify(right)),
        ("ca_file", ca_file(left), ca_file(right)),
        ("server_name", server_name(left), server_name(right)),
        ("client_cert", client_cert(left), client_cert(right)),
        ("client_key", client_key(left), client_key(right)),
        ("alpn", alpn(left), alpn(right)),
        ("min_version", min_version(left), min_version(right)),
    ])
}

/// Keeps only the fields whose value differs.
fn fields_changed(pairs: Vec<(&str, Json, Json)>) -> Vec<FieldChange> {
    pairs
        .into_iter()
        .filter(|(_, from, to)| from != to)
        .map(|(field, from, to)| FieldChange {
            field: field.to_owned(),
            from,
            to,
        })
        .collect()
}

/// Listener limits changes: `maxconn` and `[listener.<name>.limits]`.
fn listener_limit_changes(
    left: &eqproxy_config::schema::ListenerConfig,
    right: &eqproxy_config::schema::ListenerConfig,
) -> Vec<FieldChange> {
    let number = |value: Option<std::num::NonZeroU64>| value.map_or(Json::Null, |v| json!(v.get()));
    fields_changed(vec![
        ("maxconn", json!(left.maxconn), json!(right.maxconn)),
        (
            "max_head_bytes",
            json!(left.limits.max_head_bytes),
            json!(right.limits.max_head_bytes),
        ),
        (
            "max_headers",
            json!(left.limits.max_headers),
            json!(right.limits.max_headers),
        ),
        (
            "max_body_bytes",
            number(left.limits.max_body_bytes),
            number(right.limits.max_body_bytes),
        ),
        (
            "stream_buffer_bytes",
            json!(left.limits.stream_buffer_bytes),
            json!(right.limits.stream_buffer_bytes),
        ),
        (
            "response_head_bytes",
            json!(left.limits.response_head_bytes),
            json!(right.limits.response_head_bytes),
        ),
    ])
}

/// Listener timeout changes (all phase and upstream timeouts).
fn listener_timeout_changes(
    left: &eqproxy_config::schema::ListenerConfig,
    right: &eqproxy_config::schema::ListenerConfig,
) -> Vec<FieldChange> {
    let duration = |value: Duration| json!(format!("{value:?}"));
    fields_changed(vec![
        (
            "connect_timeout",
            duration(left.connect_timeout),
            duration(right.connect_timeout),
        ),
        (
            "idle_timeout",
            duration(left.idle_timeout),
            duration(right.idle_timeout),
        ),
        (
            "client_header_timeout",
            duration(left.client_header_timeout),
            duration(right.client_header_timeout),
        ),
        (
            "server_header_timeout",
            duration(left.server_header_timeout),
            duration(right.server_header_timeout),
        ),
        (
            "backend_read_timeout",
            duration(left.backend_read_timeout),
            duration(right.backend_read_timeout),
        ),
        (
            "backend_send_timeout",
            duration(left.backend_send_timeout),
            duration(right.backend_send_timeout),
        ),
        (
            "max_stream_duration",
            duration(left.max_stream_duration),
            duration(right.max_stream_duration),
        ),
    ])
}

fn server_map(
    backend: &eqproxy_config::schema::BackendConfig,
) -> BTreeMap<String, (u32, bool, u32)> {
    backend
        .server_entries()
        .into_iter()
        .map(|server| {
            (
                server.addr.to_owned(),
                (server.weight, server.backup, server.priority),
            )
        })
        .collect()
}

fn server_change(addr: &str, entry: (u32, bool, u32)) -> ServerChange {
    ServerChange {
        addr: addr.to_owned(),
        weight: entry.0,
        backup: entry.1,
        priority: entry.2,
    }
}

/// Names of the listeners/rules that route to a backend on one config, for
/// the "affected backends" view: which traffic loses or gains this pool.
fn backend_references(config: &Config, backend: &str) -> Vec<String> {
    let mut references = Vec::new();
    for (listener_name, listener) in &config.listener {
        if listener.backend.as_deref() == Some(backend) {
            references.push(format!("listener \"{listener_name}\" (default)"));
        }
        for (index, rule) in listener.rules.iter().enumerate() {
            let uses = rule.use_backend.as_deref() == Some(backend)
                || rule
                    .split
                    .as_ref()
                    .is_some_and(|targets| targets.iter().any(|target| target.backend == backend))
                || rule
                    .request_mirror
                    .as_ref()
                    .is_some_and(|mirror| mirror.backend == backend);
            if uses {
                let name = rule_effective_name(rule, index);
                references.push(format!("listener \"{listener_name}\" rule \"{name}\""));
            }
        }
    }
    references
}

/// The traffic-oriented diff: per listener (rules, default, TLS, limits,
/// timeouts) and per backend (servers, weights, pool, TLS); only changed
/// listeners and backends are listed.
#[allow(clippy::too_many_lines)]
fn traffic_diff(left: &Config, right: &Config) -> TrafficDiff {
    let mut listeners = Vec::new();
    let listener_names: BTreeSet<&String> =
        left.listener.keys().chain(right.listener.keys()).collect();
    for name in listener_names {
        match (left.listener.get(name), right.listener.get(name)) {
            (None, Some(added)) => {
                let (rules_added, _, _) = diff_rules(&[], &added.rules);
                listeners.push(ListenerDiff {
                    name: name.clone(),
                    status: "added".to_owned(),
                    rules_added,
                    default_change: Some(DefaultChange {
                        from: "none".to_owned(),
                        to: listener_fallback_summary(added),
                    }),
                    tls_changes: listener_tls_changes(None, added.tls.as_ref()),
                    ..ListenerDiff::default()
                });
            }
            (Some(removed), None) => {
                let (_, rules_removed, _) = diff_rules(&removed.rules, &[]);
                listeners.push(ListenerDiff {
                    name: name.clone(),
                    status: "removed".to_owned(),
                    rules_removed,
                    default_change: Some(DefaultChange {
                        from: listener_fallback_summary(removed),
                        to: "none".to_owned(),
                    }),
                    tls_changes: listener_tls_changes(removed.tls.as_ref(), None),
                    ..ListenerDiff::default()
                });
            }
            (Some(old), Some(new)) => {
                let (rules_added, rules_removed, rules_changed) =
                    diff_rules(&old.rules, &new.rules);
                let old_default = listener_fallback_summary(old);
                let new_default = listener_fallback_summary(new);
                let default_change = (old_default != new_default).then_some(DefaultChange {
                    from: old_default,
                    to: new_default,
                });
                let tls_changes = listener_tls_changes(old.tls.as_ref(), new.tls.as_ref());
                let limit_changes = listener_limit_changes(old, new);
                let timeout_changes = listener_timeout_changes(old, new);
                let changed = !rules_added.is_empty()
                    || !rules_removed.is_empty()
                    || !rules_changed.is_empty()
                    || default_change.is_some()
                    || !tls_changes.is_empty()
                    || !limit_changes.is_empty()
                    || !timeout_changes.is_empty();
                if changed {
                    listeners.push(ListenerDiff {
                        name: name.clone(),
                        status: "changed".to_owned(),
                        rules_added,
                        rules_removed,
                        rules_changed,
                        default_change,
                        tls_changes,
                        limit_changes,
                        timeout_changes,
                    });
                }
            }
            (None, None) => {}
        }
    }

    let mut backends = Vec::new();
    let backend_names: BTreeSet<&String> =
        left.backend.keys().chain(right.backend.keys()).collect();
    for name in backend_names {
        let mut diff = BackendDiff {
            name: name.clone(),
            status: "changed".to_owned(),
            ..BackendDiff::default()
        };
        match (left.backend.get(name), right.backend.get(name)) {
            (None, Some(added)) => {
                "added".clone_into(&mut diff.status);
                diff.servers_added = server_map(added)
                    .into_iter()
                    .map(|(addr, entry)| server_change(&addr, entry))
                    .collect();
                diff.tls_changes = backend_tls_changes(None, added.tls.as_ref());
            }
            (Some(removed), None) => {
                "removed".clone_into(&mut diff.status);
                diff.servers_removed = server_map(removed)
                    .into_iter()
                    .map(|(addr, entry)| server_change(&addr, entry))
                    .collect();
                diff.tls_changes = backend_tls_changes(removed.tls.as_ref(), None);
            }
            (Some(old), Some(new)) => {
                let old_servers = server_map(old);
                let new_servers = server_map(new);
                for (addr, entry) in &new_servers {
                    if !old_servers.contains_key(addr) {
                        diff.servers_added.push(server_change(addr, *entry));
                    }
                }
                for (addr, entry) in &old_servers {
                    if !new_servers.contains_key(addr) {
                        diff.servers_removed.push(server_change(addr, *entry));
                    }
                }
                for (addr, old_entry) in &old_servers {
                    let Some(new_entry) = new_servers.get(addr) else {
                        continue;
                    };
                    let mut fields: Vec<(&'static str, Json, Json)> = Vec::new();
                    if old_entry.0 != new_entry.0 {
                        fields.push(("weight", json!(old_entry.0), json!(new_entry.0)));
                    }
                    if old_entry.1 != new_entry.1 {
                        fields.push(("backup", json!(old_entry.1), json!(new_entry.1)));
                    }
                    if old_entry.2 != new_entry.2 {
                        fields.push(("priority", json!(old_entry.2), json!(new_entry.2)));
                    }
                    let weight_only = fields.len() == 1 && fields[0].0 == "weight";
                    for (field, from, to) in fields {
                        diff.servers_changed.push(ServerModified {
                            addr: addr.clone(),
                            field,
                            from,
                            to,
                            weight_only: weight_only && field == "weight",
                        });
                    }
                }
                let balance = |algorithm: eqproxy_config::schema::BalanceAlgorithm| match algorithm
                {
                    eqproxy_config::schema::BalanceAlgorithm::RoundRobin => "roundrobin",
                    eqproxy_config::schema::BalanceAlgorithm::LeastConn => "leastconn",
                };
                diff.pool_changes = fields_changed(vec![
                    (
                        "balance",
                        json!(balance(old.balance)),
                        json!(balance(new.balance)),
                    ),
                    (
                        "all_backups",
                        json!(old.all_backups),
                        json!(new.all_backups),
                    ),
                    (
                        "slow_start",
                        json!(format!("{:?}", old.slow_start)),
                        json!(format!("{:?}", new.slow_start)),
                    ),
                ]);
                diff.tls_changes = backend_tls_changes(old.tls.as_ref(), new.tls.as_ref());
            }
            (None, None) => {}
        }
        if diff.status == "changed"
            && diff.servers_added.is_empty()
            && diff.servers_removed.is_empty()
            && diff.servers_changed.is_empty()
            && diff.pool_changes.is_empty()
            && diff.tls_changes.is_empty()
        {
            continue;
        }
        let mut references: Vec<String> = Vec::new();
        if right.backend.contains_key(name) {
            references.extend(backend_references(right, name));
        }
        if left.backend.contains_key(name) {
            references.extend(backend_references(left, name));
        }
        references.sort();
        references.dedup();
        diff.referenced_by = references;
        backends.push(diff);
    }

    TrafficDiff {
        listeners,
        backends,
    }
}

/// The individual change lines of [`diff_report`], exposed so `apply` and
/// `rollback` can count them for their verdict line.
#[allow(clippy::too_many_lines)]
fn diff_changes(left: &Config, right: &Config) -> Vec<String> {
    let mut changes = Vec::new();
    if left.schema_version != right.schema_version {
        changes.push(format!(
            "~ schema_version: {} -> {}",
            left.schema_version, right.schema_version
        ));
    }
    if left.shutdown_grace != right.shutdown_grace {
        changes.push(format!(
            "~ shutdown_grace: {:?} -> {:?}",
            left.shutdown_grace, right.shutdown_grace
        ));
    }
    for name in left
        .listener
        .keys()
        .filter(|n| !right.listener.contains_key(*n))
    {
        changes.push(format!("- listener \"{name}\" (only in left)"));
    }
    for name in right
        .listener
        .keys()
        .filter(|n| !left.listener.contains_key(*n))
    {
        changes.push(format!("+ listener \"{name}\" (only in right)"));
    }
    for name in left
        .listener
        .keys()
        .filter(|n| right.listener.contains_key(*n))
    {
        let l = &left.listener[name];
        let r = &right.listener[name];
        if l.listen != r.listen {
            changes.push(format!(
                "~ listener \"{name}\" listen: {} -> {}",
                l.listen, r.listen
            ));
        }
        if l.mode != r.mode {
            changes.push(format!(
                "~ listener \"{name}\" mode: {:?} -> {:?}",
                l.mode, r.mode
            ));
        }
        if l.backend != r.backend {
            changes.push(format!(
                "~ listener \"{name}\" backend: {} -> {}",
                l.backend.as_deref().unwrap_or("<redirect>"),
                r.backend.as_deref().unwrap_or("<redirect>")
            ));
        }
        if l.redirect != r.redirect {
            let summary = |listener: &eqproxy_config::schema::ListenerConfig| {
                listener.redirect.as_ref().map_or_else(
                    || "none".to_owned(),
                    |redirect| {
                        format!(
                            "{} -> {}",
                            redirect.status.unwrap_or(301),
                            redirect.location
                        )
                    },
                )
            };
            changes.push(format!(
                "~ listener \"{name}\" redirect: {} -> {}",
                summary(l),
                summary(r)
            ));
        }
        if l.maxconn != r.maxconn {
            changes.push(format!(
                "~ listener \"{name}\" maxconn: {} -> {}",
                l.maxconn, r.maxconn
            ));
        }
        for (field, a, b) in [
            ("connect_timeout", l.connect_timeout, r.connect_timeout),
            ("idle_timeout", l.idle_timeout, r.idle_timeout),
            (
                "client_header_timeout",
                l.client_header_timeout,
                r.client_header_timeout,
            ),
            (
                "server_header_timeout",
                l.server_header_timeout,
                r.server_header_timeout,
            ),
            (
                "max_stream_duration",
                l.max_stream_duration,
                r.max_stream_duration,
            ),
        ] {
            if a != b {
                changes.push(format!("~ listener \"{name}\" {field}: {a:?} -> {b:?}"));
            }
        }
        if l.tls != r.tls {
            changes.push(format!(
                "~ listener \"{name}\" tls: {} -> {}",
                tls_server_summary(l.tls.as_ref()),
                tls_server_summary(r.tls.as_ref())
            ));
        }
    }
    for name in left
        .backend
        .keys()
        .filter(|n| !right.backend.contains_key(*n))
    {
        changes.push(format!("- backend \"{name}\" (only in left)"));
    }
    for name in right
        .backend
        .keys()
        .filter(|n| !left.backend.contains_key(*n))
    {
        changes.push(format!("+ backend \"{name}\" (only in right)"));
    }
    for name in left
        .backend
        .keys()
        .filter(|n| right.backend.contains_key(*n))
    {
        let l = &left.backend[name];
        let r = &right.backend[name];
        let l_servers: Vec<(String, u32, bool, u32)> = l
            .server_entries()
            .into_iter()
            .map(|s| (s.addr.to_owned(), s.weight, s.backup, s.priority))
            .collect();
        let r_servers: Vec<(String, u32, bool, u32)> = r
            .server_entries()
            .into_iter()
            .map(|s| (s.addr.to_owned(), s.weight, s.backup, s.priority))
            .collect();
        if l_servers != r_servers {
            changes.push(format!(
                "~ backend \"{name}\" servers: {} -> {}",
                entries_summary(&l_servers),
                entries_summary(&r_servers)
            ));
        }
        if l.balance != r.balance {
            changes.push(format!(
                "~ backend \"{name}\" balance: {:?} -> {:?}",
                l.balance, r.balance
            ));
        }
        if l.all_backups != r.all_backups {
            changes.push(format!(
                "~ backend \"{name}\" all_backups: {} -> {}",
                l.all_backups, r.all_backups
            ));
        }
        if l.proxy_protocol != r.proxy_protocol {
            changes.push(format!(
                "~ backend \"{name}\" proxy_protocol: {:?} -> {:?}",
                l.proxy_protocol, r.proxy_protocol
            ));
        }
        if l.health_check != r.health_check {
            changes.push(format!(
                "~ backend \"{name}\" health_check: {} -> {}",
                health_summary(l.health_check.as_ref()),
                health_summary(r.health_check.as_ref())
            ));
        }
        if l.tls != r.tls {
            changes.push(format!(
                "~ backend \"{name}\" tls: {} -> {}",
                tls_client_summary(l.tls.as_ref()),
                tls_client_summary(r.tls.as_ref())
            ));
        }
    }
    changes
}

/// `addr(weight)` for a primary and `addr(weight,backup)` for a backup
/// (B8), for a normalized server list; `[]` when empty.
fn entries_summary(entries: &[(String, u32, bool, u32)]) -> String {
    let items: Vec<String> = entries
        .iter()
        .map(|(addr, w, backup, priority)| match (*backup, *priority) {
            (true, 0) => format!("{addr}({w},backup)"),
            (true, p) => format!("{addr}({w},backup,{p})"),
            (false, _) => format!("{addr}({w})"),
        })
        .collect();
    format!("[{}]", items.join(", "))
}

fn tls_server_summary(tls: Option<&eqproxy_config::schema::TlsServerConfig>) -> String {
    match tls {
        None => "none".to_owned(),
        Some(t) => format!(
            "cert={} key={} alpn=[{}] min={:?}",
            t.cert,
            t.key,
            t.alpn.join(","),
            t.min_version
        ),
    }
}

fn tls_client_summary(tls: Option<&eqproxy_config::schema::TlsClientConfig>) -> String {
    match tls {
        None => "none".to_owned(),
        Some(t) => format!(
            "verify={} ca={} server_name={} alpn=[{}] min={:?}",
            t.verify,
            t.ca_file.as_deref().unwrap_or("-"),
            t.server_name.as_deref().unwrap_or("-"),
            t.alpn.join(","),
            t.min_version
        ),
    }
}

fn health_summary(hc: Option<&eqproxy_config::schema::HealthCheckConfig>) -> String {
    match hc {
        None => "none".to_owned(),
        Some(h) => format!(
            "interval={:?} timeout={:?} fall={} rise={}",
            h.interval, h.timeout, h.fall, h.rise
        ),
    }
}

/// Simulates one routing decision with no external effects (SPEC §8).
///
/// Loads, validates and resolves the config, picks the listener (explicit
/// `--listener` when several exist), then reports the listener, the backend
/// with its servers, and the first weighted round-robin pick computed on a
/// throwaway balancer. No sockets are opened and no shared state is touched.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
fn explain(
    path: &Path,
    want: Option<&str>,
    method: &str,
    host: &str,
    req_path: &str,
    client_ip: &str,
    raw_headers: &[String],
    json_output: bool,
    max_sections: usize,
) -> u8 {
    let explain_error = |message: &str, error: Json, warnings: &[String]| -> u8 {
        if json_output {
            let report = json!({
                "schema_version": JSON_SCHEMA_VERSION,
                "command": "config.explain",
                "ok": false,
                "file": path.display().to_string(),
                "errors": [error],
                "warnings": warnings,
            });
            return emit_json_value(&report, 1);
        }
        eprintln!("{message}");
        1
    };
    let Ok(client_ip) = client_ip.parse::<std::net::IpAddr>() else {
        let message = format!(
            "error: --client-ip \"{client_ip}\" is not a valid IP address; example: --client-ip 10.1.2.3"
        );
        return explain_error(&message, cli_error_json(&message), &[]);
    };
    let mut headers = Vec::with_capacity(raw_headers.len());
    for raw in raw_headers {
        let Some((name, value)) = raw.split_once('=') else {
            let message = format!(
                "error: --header \"{raw}\" is not name=value; example: --header x-tenant=acme"
            );
            return explain_error(&message, cli_error_json(&message), &[]);
        };
        headers.push((name.to_owned(), value.to_owned()));
    }
    let (source, config, result) = match load_and_check_with_source(path, max_sections) {
        Ok(loaded) => loaded,
        Err(err) => {
            if json_output {
                let report = json!({
                    "schema_version": JSON_SCHEMA_VERSION,
                    "command": "config.explain",
                    "ok": false,
                    "file": path.display().to_string(),
                    "errors": [err.to_json()],
                    "warnings": [],
                });
                return emit_json_value(&report, 1);
            }
            eprintln!("{err}");
            return 1;
        }
    };
    let warnings = result.warnings.clone();
    if !result.is_valid() {
        if json_output {
            let report = json!({
                "schema_version": JSON_SCHEMA_VERSION,
                "command": "config.explain",
                "ok": false,
                "file": path.display().to_string(),
                "errors": result.errors.iter().map(ConfigError::to_json).collect::<Vec<_>>(),
                "warnings": warnings,
            });
            return emit_json_value(&report, 1);
        }
        for warning in &warnings {
            eprintln!("warning: {warning}");
        }
        for err in &result.errors {
            eprintln!("{err}");
        }
        return 1;
    }
    if !json_output {
        for warning in &warnings {
            eprintln!("warning: {warning}");
        }
    }
    let listeners = match resolve(&config, base_dir(path)) {
        Ok(listeners) => listeners,
        Err(msg) => {
            if let Some(err) = resolution_config_error(path, &source, &msg) {
                return explain_error(&err.to_string(), err.to_json(), &warnings);
            }
            let message = format!("error: inconsistent configuration after validation: {msg}");
            return explain_error(&message, cli_error_json(&message), &warnings);
        }
    };
    let listener = match select_listener(&listeners, want) {
        Ok(listener) => listener,
        Err(msg) => {
            let message = format!("error: {msg}");
            return explain_error(&message, cli_error_json(&message), &warnings);
        }
    };
    let source_map = SourceMap::new(&source);
    let model = explain_model(
        &config,
        listener,
        &source_map,
        path,
        method,
        host,
        req_path,
        &headers,
        client_ip,
    );
    if json_output {
        let report = explain_json(&model, &warnings);
        return emit_json_value(&report, 0);
    }
    emit_report_or_exit(&explain_report(&model)).unwrap_or_default()
}

/// Shows what `run` would activate from this config, without starting
/// anything (Phase 3 dry run; the future hot-apply will diff against the
/// live snapshot here).
///
/// Loads, validates and resolves like `run` does — certificates are read,
/// addresses parsed, backends assembled — then reports the full activation
/// inventory instead of binding or dialing. Exit 0 carries the report;
/// exit 1 carries the same actionable errors `run` would fail with.
fn plan(path: &Path, max_sections: usize) -> u8 {
    let (source, config, result) = match load_and_check_with_source(path, max_sections) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("{err}");
            return 1;
        }
    };
    for warning in &result.warnings {
        eprintln!("warning: {warning}");
    }
    if !result.is_valid() {
        for err in &result.errors {
            eprintln!("{err}");
        }
        return 1;
    }
    let listeners = match resolve(&config, base_dir(path)) {
        Ok(listeners) => listeners,
        Err(msg) => {
            if let Some(err) = resolution_config_error(path, &source, &msg) {
                eprintln!("{err}");
            } else {
                eprintln!("error: inconsistent configuration after validation: {msg}");
            }
            return 1;
        }
    };
    if listeners.is_empty() {
        eprintln!("error: the configuration defines no listeners; nothing to serve");
        return 1;
    }
    emit_report_or_exit(&plan_report(&config, &listeners)).unwrap_or_default()
}

/// Renders the activation inventory. Pure function of the validated config
/// and the resolved model (verified by unit test); the only I/O of `plan`
/// is printing it. One defensive line per listener/backend/server so the
/// operator can eyeball exactly what `run` would bring up.
fn plan_report(config: &Config, listeners: &[ResolvedListener]) -> String {
    use std::fmt::Write as _;
    // One entry per distinct default backend, taken from the resolved
    // listeners themselves: the inventory cannot disagree with the model it
    // prints (no name lookup to miss).
    let mut backends: Vec<&ResolvedBackend> = listeners
        .iter()
        .filter_map(|listener| listener.backend.as_deref())
        .collect();
    backends.sort_unstable_by(|a, b| a.name.cmp(&b.name));
    backends.dedup_by(|a, b| a.name == b.name);
    let mut out = String::new();
    let _ = writeln!(
        out,
        "plan: {} listener(s), {} backend(s) — nothing started (dry run)",
        listeners.len(),
        backends.len()
    );
    for listener in listeners {
        let mode = match listener.mode {
            ProxyMode::Tcp => "tcp",
            ProxyMode::Http => "http",
        };
        let tls = match listener.server_tls.as_ref() {
            None => "no".to_owned(),
            Some(t) => {
                let protos: Vec<String> = t
                    .alpn()
                    .iter()
                    .map(|p| String::from_utf8_lossy(p).into_owned())
                    .collect();
                if t.sni_names().is_empty() {
                    format!("yes(alpn=[{}])", protos.join(","))
                } else {
                    let names: Vec<String> =
                        t.sni_names().iter().map(|entry| entry.join(",")).collect();
                    format!(
                        "yes(alpn=[{}] sni=[{}])",
                        protos.join(","),
                        names.join("; ")
                    )
                }
            }
        };
        let quic = if listener.quic { " quic=h3/udp" } else { "" };
        let fallback = if let Some(default) = &listener.default_response {
            format!("default_response={}", default.status)
        } else {
            listener.redirect.as_ref().map_or_else(
                || format!("backend=\"{}\"", listener.backend_name),
                |redirect| {
                    format!(
                        "redirect={} location=\"{}\"",
                        redirect.status, redirect.location
                    )
                },
            )
        };
        let _ = writeln!(
            out,
            "listener \"{}\": bind {} mode={} maxconn={} tls={} {}{}",
            listener.name, listener.listen, mode, listener.maxconn, tls, fallback, quic
        );
        let _ = writeln!(
            out,
            "  timeouts: connect={:?} idle={:?} client_header={:?} server_header={:?} max_stream={:?} shutdown_grace={:?}",
            listener.connect_timeout,
            listener.idle_timeout,
            listener.client_header_timeout,
            listener.server_header_timeout,
            listener.max_stream_duration,
            config.shutdown_grace
        );
    }
    for backend in backends {
        let proxy_protocol = match backend.proxy_protocol {
            ProxyProtocolMode::None => "none",
            ProxyProtocolMode::V1 => "v1",
            ProxyProtocolMode::V2 => "v2",
        };
        let health = backend.health_check.as_ref().map_or_else(
            || "none".to_owned(),
            |hc| format!("interval={:?} timeout={:?}", hc.interval, hc.timeout),
        );
        let _ = writeln!(
            out,
            "backend \"{}\": servers={} tls={} proxy_protocol={} health_check={}",
            backend.name,
            backend.servers.len(),
            if backend.tls.is_some() { "yes" } else { "no" },
            proxy_protocol,
            health
        );
        for server in &backend.servers {
            let _ = writeln!(out, "  server {} weight={}", server.addr, server.weight);
        }
    }
    out
}

/// Local versioned state for `apply`/`rollback` (Phase 3, offline).
///
/// Layout: `<dir>/current.toml` plus `<dir>/history/NNNN-<nanos>.toml`.
/// `<dir>` is `./.eqproxy` unless `EQPROXY_STATE_DIR` overrides it (that
/// override is also how the E2E tests isolate parallel runs without
/// touching the process working directory).
fn state_dir() -> PathBuf {
    std::env::var_os("EQPROXY_STATE_DIR").map_or_else(|| PathBuf::from(".eqproxy"), PathBuf::from)
}

/// Maximum retained backups; older ones are pruned on `apply`.
const HISTORY_CAP: usize = 32;

/// History entry names, ascending (the zero-padded sequence sorts first,
/// so lexical order is chronological).
fn list_history(history: &Path) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(history) {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str()
                && name.to_ascii_lowercase().ends_with(".toml")
                && entry.file_type().is_ok_and(|t| t.is_file())
            {
                names.push(name.to_owned());
            }
        }
    }
    names.sort();
    names
}

/// Next history name after `entries` (pure, unit-tested). `unique` only
/// disambiguates two applies within the same sequence slot.
fn next_history_name(entries: &[String], unique: u128) -> String {
    let seq = entries
        .iter()
        .filter_map(|n| n.split_at_checked(4))
        .filter_map(|(prefix, _)| prefix.parse::<u32>().ok())
        .max()
        .unwrap_or(0)
        + 1;
    format!("{seq:04}-{unique}.toml")
}

/// Drops the oldest entries beyond `cap`; returns how many were removed.
/// A pruning failure never fails the apply itself: the operator is warned
/// and the new backup is already safely stored.
fn prune_history(history: &Path, cap: usize) -> usize {
    let entries = list_history(history);
    if entries.len() <= cap {
        return 0;
    }
    let mut pruned = 0;
    for stale in entries.iter().take(entries.len() - cap) {
        match std::fs::remove_file(history.join(stale)) {
            Ok(()) => pruned += 1,
            Err(e) => eprintln!(
                "warning: cannot prune old backup {}: {e}",
                history.join(stale).display()
            ),
        }
    }
    pruned
}

/// Header stamped on every history entry: the directory the candidate was
/// applied from, so `rollback` resolves relative cert/CA paths against the
/// same base (TOML `#` comments, ignored by the parser).
fn history_header(origin: &Path, unique: u128) -> String {
    format!(
        "# eqproxy-history: applied-from={} unix_nanos={unique}\n",
        origin.display()
    )
}

/// The directory a history entry was applied from, if it carries the header.
fn history_origin(raw: &[u8]) -> Option<PathBuf> {
    let text = std::str::from_utf8(raw).ok()?;
    for line in text.lines() {
        let line = line.trim();
        if !line.starts_with("# eqproxy-history:") {
            continue;
        }
        for field in line.split_whitespace() {
            if let Some(dir) = field.strip_prefix("applied-from=") {
                return Some(PathBuf::from(dir));
            }
        }
    }
    None
}

/// The candidate bytes of a history entry, without the header lines.
fn history_body(raw: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(raw.len());
    for line in raw.split_inclusive(|b| *b == b'\n') {
        let trimmed = line.strip_suffix(b"\n").unwrap_or(line);
        let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
        if trimmed.starts_with(b"# eqproxy-history:") {
            continue;
        }
        body.extend_from_slice(line);
    }
    body
}

/// Same-directory write + rename: the target is either the complete new
/// content or the untouched previous one, never a half-written file.
fn atomic_write(target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let tmp = target.with_extension(format!("tmp.{}", std::process::id()));
    std::fs::write(&tmp, bytes)?;
    match std::fs::rename(&tmp, target) {
        Ok(()) => Ok(()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            Err(e)
        }
    }
}

/// Applies a candidate configuration to the local state (Phase 3, offline).
///
/// Fail-closed gate first: the candidate must load, validate and resolve
/// exactly like `run` needs it (certificates are read, addresses parsed);
/// exit 1 leaves the state untouched. Then the previous current, if any
/// and different, is pushed to `history/` and the candidate bytes become
/// the new `current.toml` via atomic rename. Re-applying identical bytes
/// is a no-op report (exit 0, no new backup).
///
/// This touches no running process: hot-apply under traffic stays pending
/// (S-CFG-01); the operator keeps pointing `run --config` at their file.
async fn apply(path: &Path, max_sections: usize) -> u8 {
    // Single read: the bytes gate the config AND become the stored
    // current (pipes like /dev/stdin cannot be read twice).
    let candidate = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) => {
            eprintln!(
                "error: cannot apply {}: could not read the file: {e}",
                path.display()
            );
            eprintln!(
                "  example: create an eqproxy.toml (see eqproxy.toml.example) and pass --config <path>"
            );
            return 1;
        }
    };
    let source = String::from_utf8_lossy(&candidate);
    let (config, result) = match parse_and_check(&source, path, max_sections) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("{err}");
            return 1;
        }
    };
    let prepared = match gate(config, result, source.as_ref(), path, GateMode::Check).await {
        Ok(prepared) => prepared,
        Err(code) => return code,
    };
    let Prepared {
        config, listeners, ..
    } = prepared;

    let dir = state_dir();
    let history = dir.join("history");
    if let Err(e) = std::fs::create_dir_all(&history) {
        eprintln!(
            "error: cannot use state in {}: {e} (check permissions or set EQPROXY_STATE_DIR=<path>)",
            dir.display()
        );
        return 1;
    }
    let current = dir.join("current.toml");
    let previous = std::fs::read(&current).ok();
    if previous.as_deref() == Some(candidate.as_slice()) {
        println!(
            "already applied: {} matches current (no changes)",
            path.display()
        );
        return 0;
    }
    // The previous current was valid when applied; parse-only is enough
    // for the change report (a hand-edited current still diffs or skips).
    let previous_config = previous.as_deref().and_then(|bytes| {
        eqproxy_config::parse_str(&String::from_utf8_lossy(bytes), &current).ok()
    });
    let mut backup_note = String::new();
    if let Some(prev) = previous.as_deref() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let name = next_history_name(&list_history(&history), unique);
        let entry = history.join(&name);
        let mut stored = history_header(&absolute_base(path), unique).into_bytes();
        stored.extend_from_slice(prev);
        if let Err(e) = std::fs::write(&entry, &stored) {
            eprintln!("error: cannot back up current to {}: {e}", entry.display());
            return 1;
        }
        backup_note = format!(", backup {name}");
        if prune_history(&history, HISTORY_CAP) > 0 {
            backup_note.push_str(" (oldest backup pruned)");
        }
    }
    if let Err(e) = atomic_write(&current, &candidate) {
        eprintln!(
            "error: cannot install {} as current: {e}",
            current.display()
        );
        return 1;
    }
    if let Some(prev) = previous_config {
        let changes = diff_changes(&prev, &config);
        println!(
            "applied: {} -> {} ({} difference(s) vs previous{backup_note})",
            path.display(),
            current.display(),
            changes.len()
        );
        if let Some(code) = emit_report_or_exit(&diff_report(&prev, &config)) {
            return code;
        }
    } else {
        println!(
            "applied: {} -> {} (no previous configuration)",
            path.display(),
            current.display()
        );
        if let Some(code) = emit_report_or_exit(&plan_report(&config, &listeners)) {
            return code;
        }
    }
    0
}

/// Absolute base directory of a config path, for the history header.
fn absolute_base(path: &Path) -> PathBuf {
    let base = base_dir(path);
    std::path::absolute(base).unwrap_or_else(|_| base.to_path_buf())
}

/// Converts a reference-proxy configuration (Phase 8, CE6/Q9/CE8).
///
/// Exit codes: 0 = the generated `eqproxy.toml` passed this crate's parser
/// and validator, no source directive was rejected and none was degraded;
/// 2 = the file is valid but at least one directive has no equivalent or was
/// converted with less security than the source declared (the report names
/// it); 1 = unreadable source, failed conversion or unwritable destination,
/// and then nothing is written.
///
/// `--json` emits one report on stdout (docs/config-json.md) and nothing
/// else; `--explain` prints the importer's decision trail after the report
/// and verdict (the JSON report always carries the trace).
#[allow(clippy::too_many_lines)]
#[allow(clippy::too_many_arguments)]
fn import(
    from: Option<&str>,
    input: &Path,
    output: &Path,
    report_path: Option<&Path>,
    include_root: Option<&Path>,
    static_path: Option<&Path>,
    labels_path: Option<&Path>,
    file_path: Option<&Path>,
    controller_log: Option<&Path>,
    explain: bool,
    json_output: bool,
) -> u8 {
    let import_failure = |message: &str, source: Option<&str>, exit_code: u8| -> u8 {
        if json_output {
            let report = json!({
                "schema_version": JSON_SCHEMA_VERSION,
                "command": "config.import",
                "ok": false,
                "exit_code": exit_code,
                "source": source,
                "input": input.display().to_string(),
                "output": output.display().to_string(),
                "counts": null,
                "degraded": [],
                "trace": null,
                "errors": [cli_error_json(message)],
            });
            return emit_json_value(&report, exit_code);
        }
        eprintln!("{message}");
        exit_code
    };
    let text = match std::fs::read_to_string(input) {
        Ok(text) => text,
        Err(e) => {
            return import_failure(
                &format!(
                    "error: --input: cannot read {}: {e}; example: pass a readable configuration file to --input",
                    input.display()
                ),
                None,
                1,
            );
        }
    };
    let labels_text = match labels_path {
        None => None,
        Some(path) => match std::fs::read_to_string(path) {
            Ok(text) => Some(text),
            Err(e) => {
                return import_failure(
                    &format!(
                        "error: --labels: cannot read Traefik labels dump {}: {e}; example: pass a readable JSON dump to --labels or omit it",
                        path.display()
                    ),
                    None,
                    1,
                );
            }
        },
    };
    let file_text = match file_path {
        None => None,
        Some(path) => match std::fs::read_to_string(path) {
            Ok(text) => Some(text),
            Err(e) => {
                return import_failure(
                    &format!(
                        "error: --file: cannot read Traefik dynamic file {}: {e}; example: pass a readable dynamic file to --file or omit it",
                        path.display()
                    ),
                    None,
                    1,
                );
            }
        },
    };
    let controller_evidence = match controller_log {
        None => None,
        Some(path) => match std::fs::read_to_string(path) {
            Ok(text) => Some(text),
            Err(e) => {
                return import_failure(
                    &format!(
                        "error: --controller-log: cannot read controller log {}: {e}; example: pass a readable ingress-nginx controller log or omit it",
                        path.display()
                    ),
                    None,
                    1,
                );
            }
        },
    };
    let static_text = match static_path {
        None => None,
        Some(path) => match std::fs::read_to_string(path) {
            Ok(text) => Some(text),
            Err(e) => {
                return import_failure(
                    &format!(
                        "error: --static: cannot read Traefik static config {}: {e}; example: pass a readable static config to --static or omit it",
                        path.display()
                    ),
                    None,
                    1,
                );
            }
        },
    };
    let source = match from {
        Some(name) => match eqproxy_config::import::Source::parse(name) {
            Some(source) => source,
            None => {
                return import_failure(
                    &format!(
                        "error: unknown source dialect \"{name}\" (expected nginx, haproxy, ingress, envoy, caddy, traefik or traefik-labels); example: --from nginx"
                    ),
                    None,
                    1,
                );
            }
        },
        None => eqproxy_config::import::Source::detect(&text),
    };
    if (labels_path.is_some() || file_path.is_some())
        && !matches!(
            source,
            eqproxy_config::import::Source::Traefik | eqproxy_config::import::Source::TraefikLabels
        )
    {
        let option = if labels_path.is_some() {
            "--labels"
        } else {
            "--file"
        };
        return import_failure(
            &format!(
                "error: {option} only applies to Traefik configurations; example: omit {option} or import a Traefik source with --from traefik or --from traefik-labels"
            ),
            Some(source.as_str()),
            1,
        );
    }
    if static_path.is_some()
        && !matches!(
            source,
            eqproxy_config::import::Source::Traefik | eqproxy_config::import::Source::TraefikLabels
        )
    {
        return import_failure(
            "error: --static only applies to Traefik configurations; example: omit --static or import a Traefik source with --from traefik or --from traefik-labels",
            Some(source.as_str()),
            1,
        );
    }
    if include_root.is_some() && source != eqproxy_config::import::Source::Nginx {
        return import_failure(
            "error: --include-root only applies to nginx configurations; example: omit --include-root or import the file with --from nginx",
            Some(source.as_str()),
            1,
        );
    }
    if controller_evidence.is_some() && source != eqproxy_config::import::Source::Ingress {
        return import_failure(
            "error: --controller-log only applies to ingress-nginx configurations; example: omit --controller-log or import the manifest with --from ingress",
            Some(source.as_str()),
            1,
        );
    }
    let options = eqproxy_config::import::ImportOptions {
        include_root,
        traefik_static: static_text.as_deref(),
        traefik_docker: labels_text.as_deref(),
        traefik_file: file_text.as_deref(),
        controller_evidence: controller_evidence.as_deref(),
    };
    let (outcome, degraded) =
        match eqproxy_config::import::convert_with_options_and_degraded(source, &text, options) {
            Ok(converted) => converted,
            Err(err) => {
                let exit_code = if err.rejected_only { 2 } else { 1 };
                if let Some(report) = &err.report {
                    // The rejected-only report is rendered by the library
                    // before the CLI knows the paths: substitute them like the
                    // success path so the written report names the actual
                    // input and output instead of the raw placeholders.
                    let report = eqproxy_config::import::report_with_paths(
                        report,
                        &input.display().to_string(),
                        &output.display().to_string(),
                    );
                    match report_path {
                        Some(path) => {
                            if let Err(e) = atomic_write(path, report.as_bytes()) {
                                return import_failure(
                                    &format!("error: cannot write {}: {e}", path.display()),
                                    Some(source.as_str()),
                                    1,
                                );
                            }
                        }
                        None if !json_output => print!("{report}"),
                        None => {}
                    }
                }
                // D-02: when the importer knows where the failure is, the
                // error names `input:line[:column]`; otherwise the file alone.
                let located = match err.location {
                    Some(loc) => match loc.column {
                        Some(column) => {
                            format!("{}:{}:{column}", input.display(), loc.line)
                        }
                        None => format!("{}:{}", input.display(), loc.line),
                    },
                    None => input.display().to_string(),
                };
                let message = format!(
                    "error: {located} is not a convertible {} configuration: {err}",
                    source.as_str()
                );
                if json_output {
                    let error_entry = match err.location {
                        Some(loc) => json!({
                            "code": null,
                            "file": input.display().to_string(),
                            "line": loc.line,
                            "column": loc.column,
                            "field": null,
                            "cause": err.message,
                            "example": "",
                        }),
                        None => cli_error_json(&message),
                    };
                    let report = json!({
                        "schema_version": JSON_SCHEMA_VERSION,
                        "command": "config.import",
                        "ok": false,
                        "exit_code": exit_code,
                        "source": source.as_str(),
                        "input": input.display().to_string(),
                        "output": output.display().to_string(),
                        "counts": null,
                        "degraded": [],
                        "trace": null,
                        "errors": [error_entry],
                    });
                    return emit_json_value(&report, exit_code);
                }
                eprintln!("{message}");
                return exit_code;
            }
        };
    let report = eqproxy_config::import::report_with_paths(
        &outcome.report,
        &input.display().to_string(),
        &output.display().to_string(),
    );
    // A degradation is a security loss, not a note: name it and let the exit
    // code say so, so a CI log cannot read the conversion as clean.
    let counts = outcome.counts;
    // Both files are written through the same rename-based helper `config
    // apply` uses: a failed import can leave no half-written `eqproxy.toml`
    // behind, because the destination only ever sees a complete file.
    if let Err(e) = atomic_write(output, outcome.toml.as_bytes()) {
        return import_failure(
            &format!("error: cannot write {}: {e}", output.display()),
            Some(source.as_str()),
            1,
        );
    }
    match report_path {
        Some(path) => {
            if let Err(e) = atomic_write(path, report.as_bytes()) {
                return import_failure(
                    &format!("error: cannot write {}: {e}", path.display()),
                    Some(source.as_str()),
                    1,
                );
            }
        }
        None if !json_output => print!("{report}"),
        None => {}
    }
    let exit_code: u8 = if counts.rejected > 0 || !degraded.is_empty() {
        2
    } else {
        0
    };
    if json_output {
        let report = json!({
            "schema_version": JSON_SCHEMA_VERSION,
            "command": "config.import",
            "ok": exit_code == 0,
            "exit_code": exit_code,
            "source": source.as_str(),
            "input": input.display().to_string(),
            "output": output.display().to_string(),
            "counts": {
                "seen": counts.seen,
                "converted": counts.converted,
                "review": counts.review,
                "rejected": counts.rejected,
                "ignored": counts.ignored,
            },
            "degraded": &degraded,
            "trace": &outcome.trace,
            "errors": [],
        });
        return emit_json_value(&report, exit_code);
    }
    let named = if degraded.is_empty() {
        String::new()
    } else {
        let shown = degraded
            .iter()
            .take(3)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ");
        match degraded.len().saturating_sub(3) {
            0 => format!(" ({shown})"),
            extra => format!(" ({shown}, +{extra} more)"),
        }
    };
    println!(
        "import: {} ({}) → {}: {} converted, {} degraded{}, {} with notes, {} rejected",
        input.display(),
        source.as_str(),
        output.display(),
        counts.converted,
        degraded.len(),
        named,
        counts.review.saturating_sub(degraded.len()),
        counts.rejected
    );
    if counts.rejected > 0 {
        println!(
            "  the generated file is valid; {} directive(s) have no EQProxy equivalent yet (see the report)",
            counts.rejected
        );
    }
    if !degraded.is_empty() {
        println!(
            "  {} directive(s) were converted with less security than the source declared (see the report)",
            degraded.len()
        );
    }
    if explain {
        for entry in &outcome.trace.entries {
            println!(
                "[{}] {}: {} -> {}",
                entry.severity, entry.context, entry.directive, entry.message
            );
        }
    }
    exit_code
}
/// Restores the most recent backup into current (Phase 3, offline).
///
/// Fail-closed like `apply`: the backup must parse, validate and resolve
/// (relative cert paths against the apply-time directory recorded in its
/// header) before anything is replaced; exit 1 leaves the state
/// untouched. On success the entry is popped: walking back takes one
/// `rollback` per `apply`, and going forward again is a fresh `apply`.
fn rollback(max_sections: usize) -> u8 {
    let dir = state_dir();
    let history = dir.join("history");
    let mut entries = list_history(&history);
    let Some(name) = entries.pop() else {
        eprintln!(
            "error: no previous configuration to restore (history in {} is empty)",
            history.display()
        );
        eprintln!(
            "  example: eqproxy config apply --config <candidate> records the previous current first"
        );
        return 1;
    };
    let entry = history.join(&name);
    let raw = match std::fs::read(&entry) {
        Ok(raw) => raw,
        Err(e) => {
            eprintln!("error: cannot read backup {}: {e}", entry.display());
            return 1;
        }
    };
    let body = history_body(&raw);
    let text = String::from_utf8_lossy(&body);
    let config = match eqproxy_config::parse_str(&text, &entry) {
        Ok(config) => config,
        Err(err) => {
            eprintln!("error: backup {name} is not usable: {err}");
            return 1;
        }
    };
    let result = validate::check_with_max_sections(&config, &text, &entry, max_sections);
    for warning in &result.warnings {
        eprintln!("warning: {warning}");
    }
    if !result.is_valid() {
        for err in &result.errors {
            eprintln!("error: backup {name} is not usable: {err}");
        }
        return 1;
    }
    let base = history_origin(&raw).unwrap_or_else(|| history.clone());
    let listeners = match resolve(&config, &base) {
        Ok(listeners) => listeners,
        Err(msg) => {
            if let Some(err) = resolution_config_error(&entry, &text, &msg) {
                eprintln!("error: backup {name} is not usable: {err}");
            } else {
                eprintln!("error: backup {name} is not usable: {msg}");
            }
            return 1;
        }
    };
    if listeners.is_empty() {
        eprintln!("error: backup {name} defines no listeners; refusing to restore");
        return 1;
    }
    let current = dir.join("current.toml");
    let displaced = std::fs::read(&current).ok().and_then(|bytes| {
        eqproxy_config::parse_str(&String::from_utf8_lossy(&bytes), &current).ok()
    });
    if let Err(e) = atomic_write(&current, &body) {
        eprintln!(
            "error: cannot restore {} as current: {e}",
            current.display()
        );
        return 1;
    }
    if let Err(e) = std::fs::remove_file(&entry) {
        eprintln!("warning: restored {name} but cannot remove the spent backup: {e}");
    }
    if let Some(prev) = displaced {
        let changes = diff_changes(&prev, &config);
        println!(
            "rolled back: current restored from {name} ({} difference(s) vs applied)",
            changes.len()
        );
        if let Some(code) = emit_report_or_exit(&diff_report(&prev, &config)) {
            return code;
        }
    } else {
        println!("rolled back: current restored from {name} (no previous current to compare)");
        if let Some(code) = emit_report_or_exit(&plan_report(&config, &listeners)) {
            return code;
        }
    }
    0
}

/// Probes a running dataplane for Docker/container health checks.
///
/// The admin endpoint is the strong probe (it authenticates and reads live
/// status). Without `[admin]`, the command only checks that each TCP listener
/// accepts a connection: that is liveness, not routing or backend readiness,
/// and the distinction is deliberate. It never reads the access log, binds a
/// port, or starts the dataplane.
async fn healthcheck(path: &Path, timeout_ms: u64, max_sections: usize) -> u8 {
    if timeout_ms == 0 {
        eprintln!(
            "healthcheck: --timeout-ms must be greater than zero; example: --timeout-ms 2000"
        );
        return 1;
    }
    let (source, config, result) = match load_and_check_with_source(path, max_sections) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("healthcheck: {err}");
            return 1;
        }
    };
    if !result.is_valid() {
        for err in &result.errors {
            eprintln!("healthcheck: {err}");
        }
        return 1;
    }
    let base = base_dir(path);
    let probe = async {
        let admin = resolve_admin(&config, base).map_err(|msg| {
            resolution_config_error(path, &source, &msg).map_or(msg, |err| err.to_string())
        })?;
        match admin {
            Some(admin) => probe_admin(&admin).await,
            None => probe_listeners(&config).await,
        }
    };
    match tokio::time::timeout(Duration::from_millis(timeout_ms), probe).await {
        Ok(Ok(())) => 0,
        Ok(Err(err)) => {
            eprintln!("healthcheck: {err}");
            1
        }
        Err(_) => {
            eprintln!("healthcheck: timed out after {timeout_ms} ms");
            1
        }
    }
}

/// One authenticated `GET /api/v1/status` against the live admin plane.
///
/// The token is read from the config and never printed. Only the status line
/// is interpreted: a 200 proves the process is serving its admin endpoint,
/// which is the strongest generic liveness signal the image has.
async fn probe_admin(admin: &ResolvedAdmin) -> Result<(), String> {
    match &admin.endpoint {
        AdminEndpoint::Tcp(addr) => {
            let stream = tokio::net::TcpStream::connect(addr)
                .await
                .map_err(|err| format!("admin {addr}: {err}"))?;
            exchange_admin(stream, &admin.token).await
        }
        AdminEndpoint::Unix(path) => {
            #[cfg(unix)]
            {
                let stream = tokio::net::UnixStream::connect(path)
                    .await
                    .map_err(|err| format!("admin unix:{}: {err}", path.display()))?;
                exchange_admin(stream, &admin.token).await
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                Err("admin Unix socket is not supported on this platform".to_owned())
            }
        }
    }
}

async fn exchange_admin<S>(mut stream: S, token: &str) -> Result<(), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let request = format!(
        "GET /api/v1/status HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|err| format!("admin request: {err}"))?;
    let mut response = Vec::new();
    stream
        .take(64 * 1024)
        .read_to_end(&mut response)
        .await
        .map_err(|err| format!("admin response: {err}"))?;
    let response = String::from_utf8_lossy(&response);
    let status = response.lines().next().unwrap_or("");
    if status.split_whitespace().nth(1) == Some("200") {
        Ok(())
    } else {
        Err(format!("admin returned {status:?}"))
    }
}

/// Liveness fallback for configurations without an admin plane.
///
/// Port 0 cannot be probed from outside the process; a config with port 0 is
/// rejected by the validator for a long-running deployment anyway. Wildcard
/// binds are probed through loopback so a container does not need its own
/// externally reachable address.
async fn probe_listeners(config: &Config) -> Result<(), String> {
    if config.listener.is_empty() {
        return Err("no listeners and no [admin] endpoint to probe".to_owned());
    }
    let mut failures = Vec::new();
    for (name, listener) in &config.listener {
        let addr: SocketAddr = listener
            .listen
            .parse()
            .map_err(|_| format!("listener {name}: invalid address {:?}", listener.listen))?;
        let probe = loopback_for(addr);
        if let Err(err) = tokio::net::TcpStream::connect(probe).await {
            failures.push(format!("{name} ({probe}): {err}"));
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "no listener accepted a connection: {}",
            failures.join("; ")
        ))
    }
}

fn loopback_for(mut addr: SocketAddr) -> SocketAddr {
    if addr.ip().is_unspecified() {
        addr.set_ip(match addr.ip() {
            IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
        });
    }
    addr
}

/// Environment diagnostics for a config that is about to run (Phase 3).
///
/// Side-effect discipline: nothing is dialed and no state is touched. The
/// only interaction with the outside world is a momentary TCP bind per
/// listener (proving the port is free and permitted) plus reading the
/// process FD limit. Backend reachability is deliberately NOT probed: a
/// down backend at check time is not a config error, and dialing would
/// pollute backend logs and health state.
///
/// Exit 0 unless the config gate fails or any check errors; warnings
/// (e.g. a tight FD budget) never fail the run.
fn doctor(path: Option<&Path>, probe_backends: bool, max_sections: usize) -> u8 {
    let Some(path) = path else {
        let mut report = DoctorReport::new("environment only (no --config)".to_owned());
        report.push_fd(None);
        print!("{report}");
        return 0;
    };
    let (source, config, result) = match load_and_check_with_source(path, max_sections) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("{err}");
            return 1;
        }
    };
    for warning in &result.warnings {
        eprintln!("warning: {warning}");
    }
    if !result.is_valid() {
        for err in &result.errors {
            eprintln!("{err}");
        }
        return 1;
    }
    let listeners = match resolve(&config, base_dir(path)) {
        Ok(listeners) => listeners,
        Err(msg) => {
            if let Some(err) = resolution_config_error(path, &source, &msg) {
                eprintln!("{err}");
            } else {
                eprintln!("error: inconsistent configuration after validation: {msg}");
            }
            return 1;
        }
    };
    if listeners.is_empty() {
        eprintln!("error: the configuration defines no listeners; nothing to serve");
        return 1;
    }
    let mut report = DoctorReport::new(path.display().to_string());
    for listener in &listeners {
        report.push_bind(listener);
        report.push_tls(listener);
        report.push_public_fallback(listener);
    }
    if probe_backends {
        let mut seen = std::collections::BTreeSet::new();
        for listener in &listeners {
            let mut backends: Vec<&eqproxy_net::ResolvedBackend> = Vec::new();
            if let Some(backend) = &listener.backend {
                backends.push(backend);
            }
            for route in &listener.routes {
                if let eqproxy_net::RouteAction::Backend { backend, .. } = &route.action {
                    backends.push(backend);
                }
            }
            for backend in backends {
                for server in &backend.servers {
                    if !seen.insert(format!("{}|{}", backend.name, server.addr)) {
                        continue;
                    }
                    match &server.addr {
                        eqproxy_net::ServerAddr::Ip(addr) => {
                            if backend.tls.is_some() {
                                report.info(format!(
                                    "probe {addr} backend \"{}\": TLS to the origin, skipped by the plain-HTTP probe",
                                    backend.name
                                ));
                            } else {
                                let result = probe_backend_http(
                                    *addr,
                                    std::time::Duration::from_secs(2),
                                );
                                report.push_backend_probe(
                                    &listener.name,
                                    &backend.name,
                                    *addr,
                                    result,
                                );
                            }
                        }
                        eqproxy_net::ServerAddr::Name { host, port } => report.info(format!(
                            "probe {host}:{port} backend \"{}\": hostname backend, skipped (resolve and probe by hand)",
                            backend.name
                        )),
                        eqproxy_net::ServerAddr::Unix(path) => report.info(format!(
                            "probe unix:{} backend \"{}\": Unix backend, skipped",
                            path.display(),
                            backend.name
                        )),
                    }
                }
            }
        }
    }
    report.push_fd(Some(&listeners));
    let code = report.exit_code();
    print!("{report}");
    code
}

/// Requests an unlikely path from one backend server (plain HTTP/1.1) and
/// returns its status. Used only by `doctor --probe-backends`, which is
/// opt-in and best-effort: TLS, hostname and Unix backends are skipped by the
/// caller.
fn probe_backend_http(
    addr: std::net::SocketAddr,
    timeout: std::time::Duration,
) -> Result<u16, String> {
    let mut stream = std::net::TcpStream::connect_timeout(&addr, timeout)
        .map_err(|err| format!("connect: {err}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|err| format!("read timeout: {err}"))?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|err| format!("write timeout: {err}"))?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    let path = format!("/eqproxy-doctor-{:x}-{:x}", std::process::id(), nanos);
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: eqproxy-doctor\r\nConnection: close\r\n\r\n");
    std::io::Write::write_all(&mut stream, request.as_bytes())
        .map_err(|err| format!("write: {err}"))?;
    let mut buffer = [0_u8; 2048];
    let read =
        std::io::Read::read(&mut stream, &mut buffer).map_err(|err| format!("read: {err}"))?;
    http_status(&buffer[..read]).ok_or_else(|| format!("no HTTP status in {read} bytes"))
}

/// Parses the status code of an HTTP/1.x response head.
fn http_status(response: &[u8]) -> Option<u16> {
    let text = String::from_utf8_lossy(response);
    let line = text.lines().next()?;
    let mut parts = line.split_whitespace();
    let version = parts.next()?;
    if !version.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse().ok()
}

/// One `ok:`/`warn:`/`err:`/`info:` line.
struct DoctorLine {
    level: &'static str,
    detail: String,
}

/// The rendered doctor report: check lines plus a verdict (pure data,
/// unit-tested; the only I/O of `doctor` is printing it).
struct DoctorReport {
    subject: String,
    lines: Vec<DoctorLine>,
}

impl DoctorReport {
    fn new(subject: String) -> Self {
        Self {
            subject,
            lines: Vec::new(),
        }
    }

    fn ok(&mut self, detail: String) {
        self.lines.push(DoctorLine {
            level: "ok",
            detail,
        });
    }

    fn warn(&mut self, detail: String) {
        self.lines.push(DoctorLine {
            level: "warn",
            detail,
        });
    }

    fn err(&mut self, detail: String) {
        self.lines.push(DoctorLine {
            level: "err",
            detail,
        });
    }

    fn info(&mut self, detail: String) {
        self.lines.push(DoctorLine {
            level: "info",
            detail,
        });
    }

    /// Warn when a public listener forwards every path to a fallback without
    /// a `default_response`: if that backend answers 200 to arbitrary paths,
    /// a path-probing abuse scanner can misclassify the deployment.
    fn push_public_fallback(&mut self, listener: &ResolvedListener) {
        if !listener.listen.ip().is_unspecified() || !listener.routes.is_empty() {
            return;
        }
        let status = listener
            .default_response
            .as_ref()
            .map(|default| default.status);
        if status.is_some_and(|status| status >= 400) {
            return;
        }
        let answer = status.map_or_else(
            || {
                listener.backend.as_ref().map_or_else(
                    || "no fallback".to_owned(),
                    |backend| format!("backend \"{}\"", backend.name),
                )
            },
            |status| format!("default_response {status}"),
        );
        self.warn(format!(
            "listener \"{}\" listens on {} without rules: every unmatched path answers {answer}; if that is 200 (or the backend returns 200 for arbitrary paths), path-probing scanners can misclassify the deployment — set [listener.{}] default_response = {{ status = 404, body = \"not found\" }} or add a catch-all 404 rule",
            listener.name, listener.listen, listener.name
        ));
    }

    fn push_backend_probe(
        &mut self,
        listener: &str,
        backend: &str,
        addr: std::net::SocketAddr,
        result: Result<u16, String>,
    ) {
        match result {
            Ok(200) => self.warn(format!(
                "probe {addr} backend \"{backend}\" (listener \"{listener}\"): answers 200 to a random path — a public catch-all that does this can be misclassified as abuse; return 404 for unknown paths"
            )),
            Ok(status) => self.ok(format!(
                "probe {addr} backend \"{backend}\" (listener \"{listener}\"): answers {status} to a random path"
            )),
            Err(err) => self.warn(format!(
                "probe {addr} backend \"{backend}\" (listener \"{listener}\"): {err} (backend down, TLS-only, or not HTTP)"
            )),
        }
    }

    /// Momentary TCP bind: proves the port is free and permitted.
    fn push_bind(&mut self, listener: &ResolvedListener) {
        match std::net::TcpListener::bind(listener.listen) {
            Ok(bound) => {
                drop(bound);
                self.ok(format!(
                    "bind {} (listener \"{}\")",
                    listener.listen, listener.name
                ));
            }
            Err(e) => self.err(format!(
                "bind {} (listener \"{}\"): {e} — run would fail to start this listener",
                listener.listen, listener.name
            )),
        }
    }

    /// TLS material already loaded by `resolve`: surfacing per listener.
    fn push_tls(&mut self, listener: &ResolvedListener) {
        self.ok(format!(
            "tls {} (listener \"{}\")",
            if listener.server_tls.is_some() {
                "enabled, cert/key parsed"
            } else {
                "disabled (plain TCP)"
            },
            listener.name
        ));
    }

    /// FD budget (SPEC §7.3, T07): 2 FDs per proxied connection plus one
    /// per listener, with a 10 % margin, against the soft `NOFILE` limit.
    fn push_fd(&mut self, listeners: Option<&[ResolvedListener]>) {
        let limit = fd_soft_limit();
        let Some(listeners) = listeners else {
            match limit {
                Some(n) => self.lines.push(DoctorLine {
                    level: "info",
                    detail: format!("fd limit={n} (pass --config to assess it against maxconn)"),
                }),
                None => self.warn("fd limit unreadable; cannot assess the FD budget".to_owned()),
            }
            return;
        };
        let needed = fd_needed(listeners);
        let maxconn: u32 = listeners.iter().map(|l| l.maxconn).sum();
        match limit {
            Some(n) if n >= needed => self.ok(format!(
                "fds: limit={n} need~{needed} (2x maxconn {maxconn} + {} listeners + 10% margin)",
                listeners.len()
            )),
            Some(n) => self.warn(format!(
                "fds: limit={n} below need~{needed} (2x maxconn {maxconn} + {} listeners + 10% margin); raise `ulimit -n` or lower maxconn",
                listeners.len()
            )),
            None => self.warn("fd limit unreadable; cannot assess the FD budget".to_owned()),
        }
    }

    fn counts(&self) -> (usize, usize, usize) {
        let mut ok = 0;
        let mut warn = 0;
        let mut err = 0;
        for line in &self.lines {
            match line.level {
                // `info` is a satisfied observation, never a problem.
                "ok" | "info" => ok += 1,
                "warn" => warn += 1,
                _ => err += 1,
            }
        }
        (ok, warn, err)
    }

    fn exit_code(&self) -> u8 {
        u8::from(self.counts().2 > 0)
    }
}

impl std::fmt::Display for DoctorReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (ok, warn, err) = self.counts();
        let _ = writeln!(f, "doctor checks for {}", self.subject);
        for line in &self.lines {
            let _ = writeln!(f, "{}: {}", line.level, line.detail);
        }
        let _ = writeln!(
            f,
            "doctor: {} ({ok} ok, {warn} warn, {err} err)",
            if err > 0 { "FAIL" } else { "PASS" }
        );
        Ok(())
    }
}

/// FDs `run` may hold: 2 per connection across all listeners plus one per
/// listener, with a 10 % margin (SPEC §7.3). Pure, unit-tested.
fn fd_needed(listeners: &[ResolvedListener]) -> u64 {
    let conns: u64 = listeners.iter().map(|l| u64::from(l.maxconn)).sum();
    (2 * conns + listeners.len() as u64) * 11 / 10
}

/// Soft `NOFILE` limit of this process; `None` when unreadable.
fn fd_soft_limit() -> Option<u64> {
    rlimit::getrlimit(rlimit::Resource::NOFILE)
        .ok()
        .map(|(soft, _)| soft)
}

/// Picks the listener to explain: by name when requested, the only one when
/// unambiguous, otherwise an error that lists the candidates (never guesses).
fn select_listener<'a>(
    listeners: &'a [ResolvedListener],
    want: Option<&str>,
) -> Result<&'a ResolvedListener, String> {
    if let Some(name) = want {
        return listeners.iter().find(|l| l.name == name).ok_or_else(|| {
            let names = listener_names(listeners);
            format!("unknown listener \"{name}\"; available: {names}")
        });
    }
    if listeners.len() == 1 {
        return Ok(&listeners[0]);
    }
    let names = listener_names(listeners);
    Err(format!(
        "{} listeners; select one with --listener <name>: {names}",
        listeners.len()
    ))
}

fn listener_names(listeners: &[ResolvedListener]) -> String {
    listeners
        .iter()
        .map(|l| l.name.clone())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Renders the simulation report. Pure function of the resolved config
/// (verified by unit test); the only I/O of `explain` is printing it.
/// One-line summary of a rule action for `config explain` (v0.6 slice
/// 2): the redirect shows its Location rendered against the simulated
/// request, so the operator sees the exact URL the client would get.
/// One-line summary of a rule's header actions (B-N4/B-I4/B-E17) for
/// `config explain`; empty when the rule has none.
fn headers_summary(headers: Option<&eqproxy_net::ResolvedHeaders>) -> String {
    let Some(headers) = headers else {
        return String::new();
    };
    let mut parts = Vec::new();
    for (name, value) in &headers.set {
        parts.push(format!("set {name} -> {value:?}"));
    }
    for (name, value) in &headers.add {
        parts.push(format!("add {name} -> {value:?}"));
    }
    for name in &headers.del {
        parts.push(format!("del {name}"));
    }
    for (name, value) in &headers.response {
        parts.push(format!("response set {name} -> {value:?}"));
    }
    if let Some(cors) = &headers.cors {
        parts.push(format!("cors origin {}", cors.allow_origin));
    }
    if let Some(limit) = &headers.rate_limit {
        parts.push(limit.describe());
    }
    if let Some(auth) = &headers.auth {
        let mut kinds = Vec::new();
        if auth.basic.is_some() {
            kinds.push(format!("basic realm {:?}", auth.realm));
        }
        if let Some(url) = &auth.url {
            kinds.push(format!(
                "subrequest http://{}:{}{}",
                url.host, url.port, url.path
            ));
        }
        parts.push(format!("auth {}", kinds.join(" + ")));
    }
    if let Some(mirror) = &headers.mirror {
        parts.push(mirror.describe());
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(" [headers: {}]", parts.join(", "))
    }
}

fn action_summary(action: &eqproxy_net::RouteAction, host: &str, req_path: &str) -> String {
    match action {
        eqproxy_net::RouteAction::Backend { backend, rewrite } => {
            let mut out = format!("use_backend \"{}\"", backend.name);
            if let Some(rewrite) = rewrite {
                let mut parts = Vec::new();
                if let Some(prefix) = &rewrite.path_prefix_rewrite {
                    parts.push(format!(
                        "path_prefix {:?} -> {prefix:?}",
                        rewrite.matched_prefix
                    ));
                }
                if let Some(new_host) = &rewrite.host_rewrite {
                    parts.push(format!("host -> {new_host:?}"));
                }
                write!(out, " (rewrite: {})", parts.join(", "))
                    .expect("writing into a String cannot fail");
            }
            out
        }
        eqproxy_net::RouteAction::Split { targets, hash, .. } => {
            let parts: Vec<String> = targets
                .targets()
                .iter()
                .map(|target| format!("{} w={}", target.backend.name, target.weight))
                .collect();
            // Without a hash policy, selection rotates; with one, the same
            // key sticks to the same target (B-H3).
            let selection = match hash {
                Some(hash) => format!(
                    "{} (weighted rendezvous: the key keeps its target)",
                    hash.describe()
                ),
                None => "smooth weighted round-robin per request".to_owned(),
            };
            format!("split [{}] ({selection})", parts.join(", "))
        }
        eqproxy_net::RouteAction::Redirect {
            status, location, ..
        } => {
            let rendered = eqproxy_core::rules::render_location(location, host, req_path)
                .unwrap_or_else(|why| format!("(invalid template: {why})"));
            format!("redirect {status} -> {rendered:?}")
        }
        eqproxy_net::RouteAction::Direct {
            status,
            content_type,
            body,
        } => format!(
            "direct_response {status} {content_type:?} ({} bytes)",
            body.len()
        ),
    }
}

/// One rule's evaluation in the shared routing trace.
enum RuleOutcome<'a> {
    /// The rule matched: its action and header actions apply.
    Matched {
        action: &'a eqproxy_net::RouteAction,
        headers: Option<&'a eqproxy_net::ResolvedHeaders>,
    },
    /// Evaluated and did not match, with the predicate that failed.
    NoMatch { reason: String },
    /// Never evaluated: an earlier rule already matched (first match wins).
    NotEvaluated,
}

struct EvaluatedRule<'a> {
    index: usize,
    name: &'a str,
    outcome: RuleOutcome<'a>,
}

/// Result of evaluating a listener's rules in order, stopping at the first
/// match. The dataplane applies the same first-match-wins rule; `config
/// explain` and `config diff --journey` both read this trace, so the
/// diagnostic cannot drift from the routing it explains.
struct RouteTrace<'a> {
    rules: Vec<EvaluatedRule<'a>>,
    winner: Option<usize>,
}

/// Evaluates the route list once, in order, until the first match. Rules
/// after the winner are reported as `NotEvaluated` and never evaluated, which
/// is what the dataplane does.
fn trace_routes<'a>(listener: &'a ResolvedListener, facts: &RequestFacts<'_>) -> RouteTrace<'a> {
    // The winner is the dataplane's own first-match decision
    // (`ResolvedListener::first_matching_route`): explain and diff --journey
    // cannot name a different rule than the traffic path would choose. The
    // per-rule `explain` below only supplies the failed predicate for rules
    // evaluated before that decision (the same Rule evaluator as `matches`).
    let winner = listener.first_matching_route(facts);
    let mut rules = Vec::with_capacity(listener.routes.len());
    for (index, route) in listener.routes.iter().enumerate() {
        let outcome = if winner.is_some_and(|winner| index > winner) {
            RuleOutcome::NotEvaluated
        } else if let Err(reason) = route.rule.explain(facts) {
            RuleOutcome::NoMatch { reason }
        } else {
            RuleOutcome::Matched {
                action: &route.action,
                headers: route.headers.as_ref(),
            }
        };
        rules.push(EvaluatedRule {
            index,
            name: &route.rule.name,
            outcome,
        });
    }
    RouteTrace { rules, winner }
}

/// `file:line[:column]` for a source location.
fn location_text(file: &Path, location: &Location) -> String {
    match location.column {
        Some(column) => format!("{}:{}:{column}", file.display(), location.line),
        None => format!("{}:{}", file.display(), location.line),
    }
}

/// JSON shape of a source location.
fn location_json(file: &Path, location: &Location) -> Json {
    json!({
        "file": file.display().to_string(),
        "line": location.line,
        "column": location.column,
    })
}

/// ` [source: file:line[:col]]` for a rule line; empty when unlocated.
fn source_suffix(file: &Path, location: Option<&Location>) -> String {
    match location {
        Some(location) => format!(" [source: {}]", location_text(file, location)),
        None => String::new(),
    }
}

/// ` at file:line[:col]` for the decision line; empty when unlocated.
fn at_text(file: &Path, location: Option<&Location>) -> String {
    match location {
        Some(location) => format!(" at {}", location_text(file, location)),
        None => String::new(),
    }
}

/// Throwaway balancer state of the simulated backend: what `explain` reports
/// as the pool, the server states and the first pick, without touching shared
/// state. Built once and rendered by both the text and the JSON report.
struct SimulatedBackend {
    algorithm: eqproxy_config::schema::BalanceAlgorithm,
    slow_start: Duration,
    all_backups: bool,
    fall: u32,
    rise: u32,
    balance: eqproxy_net::Balancer,
    pick: Option<eqproxy_net::Endpoint>,
}

fn balance_name(algorithm: eqproxy_config::schema::BalanceAlgorithm) -> &'static str {
    match algorithm {
        eqproxy_config::schema::BalanceAlgorithm::RoundRobin => "roundrobin",
        eqproxy_config::schema::BalanceAlgorithm::LeastConn => "leastconn",
    }
}

fn simulate_backend(config: &Config, backend: &ResolvedBackend) -> SimulatedBackend {
    let backend_cfg = config.backend.get(&backend.name);
    let (fall, rise) = backend_cfg
        .and_then(|b| b.health_check.as_ref())
        .map_or((3, 2), |hc| (hc.fall, hc.rise));
    let (algorithm, slow_start, all_backups) = backend_cfg.map_or(
        (
            eqproxy_config::schema::BalanceAlgorithm::RoundRobin,
            Duration::ZERO,
            false,
        ),
        |b| (b.balance, b.slow_start, b.all_backups),
    );
    // Throwaway balancer: the simulated pick advances no shared state.
    let balance = eqproxy_net::Balancer::with_options(
        backend.servers.clone(),
        fall,
        rise,
        balance_algorithm(algorithm),
        slow_start,
    )
    .with_all_backups(all_backups);
    let pick = balance.pick();
    SimulatedBackend {
        algorithm,
        slow_start,
        all_backups,
        fall,
        rise,
        balance,
        pick,
    }
}

/// Everything `explain` derives for one simulated request, shared by the text
/// and JSON renderers so the two reports cannot disagree.
struct ExplainModel<'a> {
    config: &'a Config,
    listener: &'a ResolvedListener,
    file: &'a Path,
    source_map: &'a SourceMap,
    method: &'a str,
    host: &'a str,
    req_path: &'a str,
    headers: &'a [(String, String)],
    client_ip: IpAddr,
    trace: RouteTrace<'a>,
    rule_locations: Vec<Option<Location>>,
    listener_location: Option<Location>,
    sim_backend: Option<Arc<ResolvedBackend>>,
    simulation: Option<SimulatedBackend>,
}

#[allow(clippy::too_many_arguments)]
fn explain_model<'a>(
    config: &'a Config,
    listener: &'a ResolvedListener,
    source_map: &'a SourceMap,
    file: &'a Path,
    method: &'a str,
    host: &'a str,
    req_path: &'a str,
    headers: &'a [(String, String)],
    client_ip: IpAddr,
) -> ExplainModel<'a> {
    let facts = RequestFacts {
        method,
        host,
        path: req_path,
        headers,
        peer: client_ip,
        maps: listener.maps.as_ref(),
    };
    let trace = trace_routes(listener, &facts);
    let chosen_action = trace.winner.and_then(|index| {
        trace.rules.get(index).and_then(|rule| match &rule.outcome {
            RuleOutcome::Matched { action, .. } => Some(*action),
            _ => None,
        })
    });
    let sim_backend: Option<Arc<ResolvedBackend>> = match chosen_action {
        Some(
            eqproxy_net::RouteAction::Redirect { .. } | eqproxy_net::RouteAction::Direct { .. },
        ) => None,
        Some(eqproxy_net::RouteAction::Backend { backend, .. }) => Some(Arc::clone(backend)),
        Some(eqproxy_net::RouteAction::Split { targets, .. }) => {
            let throwaway = eqproxy_net::SplitTargets::new(
                targets
                    .targets()
                    .iter()
                    .map(|target| eqproxy_net::SplitTarget {
                        backend: Arc::clone(&target.backend),
                        weight: target.weight,
                    })
                    .collect(),
            );
            Some(Arc::clone(throwaway.pick()))
        }
        None => listener.backend.as_ref().map(Arc::clone),
    };
    let simulation = sim_backend
        .as_ref()
        .map(|backend| simulate_backend(config, backend));
    ExplainModel {
        config,
        listener,
        file,
        source_map,
        method,
        host,
        req_path,
        headers,
        client_ip,
        trace,
        rule_locations: source_map.rules(&listener.name),
        listener_location: source_map.listener(&listener.name),
        sim_backend,
        simulation,
    }
}

/// What each timeout does when it fires, as a human line (and the JSON
/// `timeout_on_fire` string).
fn timeout_on_fire_text(listener: &ResolvedListener) -> String {
    match listener.mode {
        ProxyMode::Tcp => format!(
            "connect=close after {:?}; idle=close after {:?} (tcp: no response channel)",
            listener.connect_timeout, listener.idle_timeout
        ),
        ProxyMode::Http => {
            let mut fire = format!(
                "connect=502 after {:?}; client_header=408(first exchange)/close after {:?}; server_header=504 after {:?}; idle=close after {:?}",
                listener.connect_timeout,
                listener.client_header_timeout,
                listener.server_header_timeout,
                listener.idle_timeout
            );
            if !listener.max_stream_duration.is_zero() {
                write!(
                    fire,
                    "; max_stream=504(before head)/close after {:?}",
                    listener.max_stream_duration
                )
                .expect("writing into a String cannot fail");
            }
            fire
        }
    }
}

fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[allow(clippy::too_many_lines)]
fn explain_report(model: &ExplainModel<'_>) -> String {
    use std::fmt::Write as _;
    let config = model.config;
    let listener = model.listener;
    let host = model.host;
    let req_path = model.req_path;
    let mode = match listener.mode {
        ProxyMode::Tcp => "tcp",
        ProxyMode::Http => "http",
    };
    let mut out = String::new();
    let _ = writeln!(
        out,
        "simulation: true (no requests issued, no state changed)"
    );
    let _ = writeln!(out, "request: {} {} host={host}", model.method, req_path);
    // TLS with its SNI names (B-I2/B-H10/B-E9) when the listener has more
    // than the default certificate.
    let tls = match listener.server_tls.as_ref() {
        None => "no".to_owned(),
        Some(t) if t.sni_names().is_empty() => "yes".to_owned(),
        Some(t) => {
            let names: Vec<String> = t.sni_names().iter().map(|entry| entry.join(",")).collect();
            format!("yes sni=[{}]", names.join("; "))
        }
    };
    let _ = writeln!(
        out,
        "listener \"{}\": listen={} mode={} maxconn={} tls={tls}",
        listener.name, listener.listen, mode, listener.maxconn,
    );
    // Routing (B-H3/B-H4, H4): every rule up to the first match, with the
    // predicate that failed, the winning rule and its source location.
    let rule_location = |index: usize| model.rule_locations.get(index).and_then(Option::as_ref);
    if !listener.routes.is_empty() {
        let _ = writeln!(out, "rules: {} (first match wins)", listener.routes.len());
    }
    let mut chosen_headers: Option<&eqproxy_net::ResolvedHeaders> = None;
    for evaluated in &model.trace.rules {
        let label = format!("rule[{}] \"{}\"", evaluated.index, evaluated.name);
        let source = source_suffix(model.file, rule_location(evaluated.index));
        match &evaluated.outcome {
            RuleOutcome::Matched { action, headers } => {
                let _ = writeln!(
                    out,
                    "{label}: match -> {}{}{source}",
                    action_summary(action, host, req_path),
                    headers_summary(*headers)
                );
                chosen_headers = *headers;
            }
            RuleOutcome::NoMatch { reason } => {
                let _ = writeln!(out, "{label}: no match ({reason}){source}");
            }
            RuleOutcome::NotEvaluated => {
                let _ = writeln!(out, "{label}: not evaluated (first match wins){source}");
            }
        }
    }
    let winner = model
        .trace
        .winner
        .and_then(|index| model.trace.rules.get(index));
    let winner_action = winner.and_then(|evaluated| match &evaluated.outcome {
        RuleOutcome::Matched { action, .. } => Some(*action),
        _ => None,
    });
    let route_decision = match (winner, winner_action) {
        (Some(evaluated), Some(action)) => format!(
            "first matching rule -> {}{} (rule \"{}\"{})",
            action_summary(action, host, req_path),
            headers_summary(chosen_headers),
            evaluated.name,
            at_text(model.file, rule_location(evaluated.index))
        ),
        _ => {
            if let Some(default) = &listener.default_response {
                format!(
                    "no rule matched -> default_response {} (listener \"{}\"{})",
                    default.status,
                    listener.name,
                    at_text(model.file, model.listener_location.as_ref())
                )
            } else {
                match (&listener.backend, &listener.redirect) {
                    (Some(backend), _) => format!(
                        "no rule matched -> default backend \"{}\" (backend \"{}\"{})",
                        backend.name,
                        backend.name,
                        at_text(model.file, model.source_map.backend(&backend.name).as_ref())
                    ),
                    (None, Some(redirect)) => {
                        let rendered = eqproxy_core::rules::render_location(
                            &redirect.location,
                            host,
                            req_path,
                        )
                        .unwrap_or_else(|why| format!("(invalid template: {why})"));
                        format!(
                            "no rule matched -> redirect {} -> {rendered:?} (listener \"{}\"{})",
                            redirect.status,
                            listener.name,
                            at_text(model.file, model.listener_location.as_ref())
                        )
                    }
                    (None, None) => format!(
                        "no rule matched -> no fallback (listener \"{}\"{})",
                        listener.name,
                        at_text(model.file, model.listener_location.as_ref())
                    ),
                }
            }
        }
    };
    let _ = writeln!(out, "route_decision: {route_decision}");
    // Data maps in force (C10): what `map` conditions see (the file
    // watchers keep this data fresh without any reload).
    for map in listener.maps.iter() {
        let _ = writeln!(out, "map \"{}\": {}", map.name(), map.describe());
    }
    // Backend involvement (v0.6 slice 2): local actions (redirect /
    // direct_response) never contact one, so the backend, balancer and
    // server lines only appear when a backend is actually used. For a
    // `split` (B-I11) the shown backend is the target a throwaway
    // splitter picks first — the simulated pick advances no shared
    // state, same contract as the sim balancer.
    let mut backend_source = String::new();
    if let (Some(backend), Some(simulation)) = (&model.sim_backend, &model.simulation) {
        let backend: &ResolvedBackend = backend;
        let affinity = match &backend.affinity {
            Some(affinity) => match affinity.mode {
                eqproxy_net::AffinityMode::Cookie => format!("cookie({})", affinity.cookie),
                eqproxy_net::AffinityMode::Source => "source".to_owned(),
            },
            None => "none".to_owned(),
        };
        let proxy_protocol = match backend.proxy_protocol {
            ProxyProtocolMode::None => "none",
            ProxyProtocolMode::V1 => "v1",
            ProxyProtocolMode::V2 => "v2",
        };
        let health = backend.health_check.as_ref().map_or_else(
            || "none".to_owned(),
            |hc| {
                format!(
                    "interval={:?} timeout={:?} fall={} rise={}",
                    hc.interval, hc.timeout, simulation.fall, simulation.rise
                )
            },
        );
        let balance = balance_name(simulation.algorithm);
        let slow = if simulation.slow_start.is_zero() {
            String::new()
        } else {
            format!(" slow_start={:?}", simulation.slow_start)
        };
        // `option allbackups` (B8) changes which server the simulated
        // pick reaches, so `explain` names it when it is on.
        let backups_pool = if simulation.all_backups {
            " all_backups=true".to_owned()
        } else {
            String::new()
        };
        if let Some(location) = model.source_map.backend(&backend.name) {
            backend_source = format!(" source={}", location_text(model.file, &location));
        }
        let _ = writeln!(
            out,
            "backend \"{}\": balance={} servers={} tls={} proxy_protocol={} health_check={} affinity={}{}{}{backend_source}",
            backend.name,
            balance,
            backend.servers.len(),
            if backend.tls.is_some() { "yes" } else { "no" },
            proxy_protocol,
            health,
            affinity,
            backups_pool,
            slow
        );
    } else {
        let _ = writeln!(out, "action: local response (no backend contacted)");
    }
    // Phase timeouts and their observable outcome when they fire (Q4/H5:
    // no surprises — `explain` documents what each timeout does BEFORE it
    // can fire, including the response the client receives).
    let _ = writeln!(
        out,
        "timeouts: connect={:?} idle={:?} client_header={:?} server_header={:?} max_stream={:?}",
        listener.connect_timeout,
        listener.idle_timeout,
        listener.client_header_timeout,
        listener.server_header_timeout,
        listener.max_stream_duration
    );
    let _ = writeln!(out, "timeout_on_fire: {}", timeout_on_fire_text(listener));
    if listener.quic {
        let _ = writeln!(
            out,
            "http3: yes (QUIC on udp/{}, ALPN h3; a TLS change needs a process restart)",
            listener.listen.port()
        );
    }
    if let Some(compression) = &listener.compression {
        let types = compression
            .types
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let codings = match (compression.gzip, compression.brotli) {
            (true, true) => format!(
                "gzip level={} brotli quality={}",
                compression.level, compression.brotli_quality
            ),
            (true, false) => format!("gzip level={}", compression.level),
            (false, true) => format!("brotli quality={}", compression.brotli_quality),
            (false, false) => "none".to_owned(),
        };
        let _ = writeln!(
            out,
            "compression: {codings} min_size={} types=[{types}] (negotiated from Accept-Encoding; HTTP/1.1 chunked)",
            compression.min_size
        );
    }
    if let Some(local) = &listener.local_response {
        let _ = writeln!(
            out,
            "local_response: status={} content_type=\"{}\" body_bytes={} (no-server class)",
            local.status,
            local.content_type,
            local.body.len()
        );
    }
    if let (Some(backend), Some(simulation)) = (&model.sim_backend, &model.simulation) {
        let backend: &ResolvedBackend = backend;
        let queue = backend.queue.as_ref().map_or_else(
            || "none (no server up -> 503 immediately)".to_owned(),
            |q| {
                format!(
                    "maxqueue={} timeout={:?} (full->503; expired->503)",
                    q.settings.maxqueue, q.settings.timeout
                )
            },
        );
        let _ = writeln!(out, "queue: {queue}");
        let retries = if backend.retries.max == 0 {
            "none (one dial per exchange)".to_owned()
        } else {
            format!(
                "max={} scope={} (connect-phase only; failed server excluded)",
                backend.retries.max,
                if backend.retries.non_idempotent {
                    "all methods"
                } else {
                    "idempotent-only"
                }
            )
        };
        let _ = writeln!(out, "retries: {retries}");
        for server in &backend.servers {
            let state = match server.addr.endpoint() {
                Some(endpoint) => {
                    if simulation.balance.is_up(&endpoint) {
                        "UP(initial)"
                    } else {
                        "DOWN(initial)"
                    }
                }
                // Names are resolved in the background (B-H13): the
                // simulation never blocks on DNS.
                None => "UNRESOLVED(dns)",
            };
            let _ = writeln!(
                out,
                "server {} weight={} state={state}",
                server.addr, server.weight
            );
        }
        match &simulation.pick {
            Some(addr) => {
                let reason = match simulation.balance.algorithm() {
                    eqproxy_net::Balance::RoundRobin => "first weighted round-robin pick",
                    eqproxy_net::Balance::LeastConn => "first least-connections pick",
                };
                let _ = writeln!(
                    out,
                    "decision: server {addr} reason=\"{reason} on a throwaway balancer (simulation)\""
                );
            }
            None => {
                let _ = writeln!(
                    out,
                    "decision: none reason=\"no operational server (all drained or zero-weight)\""
                );
            }
        }
    }
    let _ = config;
    out
}

/// Machine-readable shape of one explain report (docs/config-json.md):
/// request, listener, every rule trace entry with its source location and
/// failed predicate, the decision (winning rule or fallback, with location,
/// backend, pool and chosen server) and the backend/timeout facts the text
/// report prints.
#[allow(clippy::too_many_lines)]
fn explain_json(model: &ExplainModel<'_>, warnings: &[String]) -> Json {
    let listener = model.listener;
    let host = model.host;
    let req_path = model.req_path;
    let mode = match listener.mode {
        ProxyMode::Tcp => "tcp",
        ProxyMode::Http => "http",
    };
    let tls = match listener.server_tls.as_ref() {
        None => json!(false),
        Some(t) if t.sni_names().is_empty() => json!(true),
        Some(t) => json!({
            "enabled": true,
            "sni": t.sni_names().iter().map(|entry| entry.join(",")).collect::<Vec<_>>(),
        }),
    };
    let rule_location = |index: usize| model.rule_locations.get(index).and_then(Option::as_ref);
    let mut rules = Vec::with_capacity(model.trace.rules.len());
    for evaluated in &model.trace.rules {
        let location = rule_location(evaluated.index).map(|loc| location_json(model.file, loc));
        let (matched, was_evaluated, failed_predicate, action) = match &evaluated.outcome {
            RuleOutcome::Matched { action, .. } => (
                true,
                true,
                Json::Null,
                json!(action_summary(action, host, req_path)),
            ),
            RuleOutcome::NoMatch { reason } => (false, true, json!(reason), Json::Null),
            RuleOutcome::NotEvaluated => (false, false, Json::Null, Json::Null),
        };
        rules.push(json!({
            "index": evaluated.index,
            "name": evaluated.name,
            "location": location,
            "matched": matched,
            "evaluated": was_evaluated,
            "failed_predicate": failed_predicate,
            "action": action,
        }));
    }
    let winner = model
        .trace
        .winner
        .and_then(|index| model.trace.rules.get(index));
    let winner_action = winner.and_then(|evaluated| match &evaluated.outcome {
        RuleOutcome::Matched { action, headers } => Some((*action, *headers)),
        _ => None,
    });
    // Decision: the winning rule (or the fallback) and everything it reaches.
    let mut decision_kind = "no_fallback";
    let mut decision_rule: Option<Json> = None;
    let decision_location: Option<Json>;
    let decision_action: Option<String>;
    let mut decision_headers: Option<String> = None;
    let mut decision_backend: Option<String> = None;
    let mut decision_backend_location: Option<Json> = None;
    let decision_summary: String;
    if let (Some(evaluated), Some((action, headers))) = (winner, winner_action) {
        decision_kind = "rule";
        let loc = rule_location(evaluated.index);
        decision_rule = Some(json!({
            "index": evaluated.index,
            "name": evaluated.name,
            "location": loc.map(|loc| location_json(model.file, loc)),
        }));
        decision_location = loc.map(|loc| location_json(model.file, loc));
        let action_text = action_summary(action, host, req_path);
        decision_summary = format!("first matching rule -> {action_text}");
        decision_action = Some(action_text);
        let header_text = headers_summary(headers);
        if !header_text.trim().is_empty() {
            decision_headers = Some(header_text.trim().to_owned());
        }
        decision_backend = match action {
            eqproxy_net::RouteAction::Backend { backend, .. } => Some(backend.name.clone()),
            eqproxy_net::RouteAction::Split { .. } => model
                .sim_backend
                .as_ref()
                .map(|backend| backend.name.clone()),
            _ => None,
        };
        if let Some(name) = &decision_backend {
            decision_backend_location = model
                .source_map
                .backend(name)
                .as_ref()
                .map(|loc| location_json(model.file, loc));
        }
    } else if let Some(default) = &listener.default_response {
        decision_kind = "default_response";
        decision_action = Some(format!("default_response {}", default.status));
        decision_summary = format!(
            "no rule matched -> {}",
            decision_action.as_deref().unwrap_or("")
        );
        decision_location = model
            .listener_location
            .as_ref()
            .map(|loc| location_json(model.file, loc));
    } else if let Some(redirect) = &listener.redirect {
        decision_kind = "default_redirect";
        let rendered = eqproxy_core::rules::render_location(&redirect.location, host, req_path)
            .unwrap_or_else(|why| format!("(invalid template: {why})"));
        decision_action = Some(format!("redirect {} -> {rendered:?}", redirect.status));
        decision_summary = format!(
            "no rule matched -> {}",
            decision_action.as_deref().unwrap_or("")
        );
        decision_location = model
            .listener_location
            .as_ref()
            .map(|loc| location_json(model.file, loc));
    } else if let Some(backend) = &listener.backend {
        decision_kind = "default_backend";
        decision_action = Some(format!("default backend \"{}\"", backend.name));
        decision_summary = format!(
            "no rule matched -> {}",
            decision_action.as_deref().unwrap_or("")
        );
        decision_backend = Some(backend.name.clone());
        let loc = model.source_map.backend(&backend.name);
        decision_location = loc.as_ref().map(|loc| location_json(model.file, loc));
        decision_backend_location = loc.as_ref().map(|loc| location_json(model.file, loc));
    } else {
        decision_action = Some("no fallback".to_owned());
        decision_summary = "no rule matched -> no fallback".to_owned();
        decision_location = model
            .listener_location
            .as_ref()
            .map(|loc| location_json(model.file, loc));
    }
    let chosen_server = model
        .simulation
        .as_ref()
        .and_then(|simulation| simulation.pick.as_ref().map(ToString::to_string));
    let pool = model.simulation.as_ref().map(|simulation| {
        json!({
            "balance": balance_name(simulation.algorithm),
            "servers": model.sim_backend.as_ref().map_or(0, |backend| backend.servers.len()),
            "all_backups": simulation.all_backups,
            "slow_start_ms": duration_ms(simulation.slow_start),
        })
    });
    let decision = json!({
        "kind": decision_kind,
        "summary": decision_summary,
        "rule": decision_rule,
        "location": decision_location,
        "action": decision_action,
        "action_headers": decision_headers,
        "backend": decision_backend,
        "backend_location": decision_backend_location,
        "pool": pool,
        "chosen_server": chosen_server,
    });
    let backend_json = match (&model.sim_backend, &model.simulation) {
        (Some(backend), Some(simulation)) => {
            let backend: &ResolvedBackend = backend;
            let servers: Vec<Json> = backend
                .servers
                .iter()
                .map(|server| {
                    let state = match server.addr.endpoint() {
                        Some(endpoint) => {
                            if simulation.balance.is_up(&endpoint) {
                                "UP(initial)"
                            } else {
                                "DOWN(initial)"
                            }
                        }
                        None => "UNRESOLVED(dns)",
                    };
                    json!({
                        "addr": server.addr.to_string(),
                        "weight": server.weight,
                        "state": state,
                    })
                })
                .collect();
            let affinity = match &backend.affinity {
                Some(affinity) => match affinity.mode {
                    eqproxy_net::AffinityMode::Cookie => format!("cookie({})", affinity.cookie),
                    eqproxy_net::AffinityMode::Source => "source".to_owned(),
                },
                None => "none".to_owned(),
            };
            let proxy_protocol = match backend.proxy_protocol {
                ProxyProtocolMode::None => "none",
                ProxyProtocolMode::V1 => "v1",
                ProxyProtocolMode::V2 => "v2",
            };
            let health = backend.health_check.as_ref().map(|hc| {
                json!({
                    "interval_ms": duration_ms(hc.interval),
                    "timeout_ms": duration_ms(hc.timeout),
                    "fall": simulation.fall,
                    "rise": simulation.rise,
                })
            });
            let queue = backend.queue.as_ref().map(|queue| {
                json!({
                    "maxqueue": queue.settings.maxqueue,
                    "timeout_ms": duration_ms(queue.settings.timeout),
                })
            });
            let location = model
                .source_map
                .backend(&backend.name)
                .as_ref()
                .map(|loc| location_json(model.file, loc));
            Some(json!({
                "name": backend.name,
                "location": location,
                "balance": balance_name(simulation.algorithm),
                "servers": servers,
                "tls": backend.tls.is_some(),
                "proxy_protocol": proxy_protocol,
                "health_check": health,
                "affinity": affinity,
                "all_backups": simulation.all_backups,
                "slow_start_ms": duration_ms(simulation.slow_start),
                "queue": queue,
                "retries": {
                    "max": backend.retries.max,
                    "non_idempotent": backend.retries.non_idempotent,
                },
            }))
        }
        _ => None,
    };
    let compression = match &listener.compression {
        None => Json::Null,
        Some(compression) => json!({
            "gzip": compression.gzip,
            "brotli": compression.brotli,
            "gzip_level": compression.level,
            "brotli_quality": compression.brotli_quality,
            "min_size": compression.min_size,
            "types": compression.types.iter().map(ToString::to_string).collect::<Vec<_>>(),
        }),
    };
    let local_response = listener.local_response.as_ref().map(|local| {
        json!({
            "status": local.status,
            "content_type": local.content_type,
            "body_bytes": local.body.len(),
        })
    });
    let maps: Vec<Json> = listener
        .maps
        .iter()
        .map(|map| json!({"name": map.name(), "describe": map.describe()}))
        .collect();
    let request_headers: Vec<Json> = model
        .headers
        .iter()
        .map(|(name, value)| json!({"name": name, "value": value}))
        .collect();
    json!({
        "schema_version": JSON_SCHEMA_VERSION,
        "command": "config.explain",
        "ok": true,
        "file": model.file.display().to_string(),
        "warnings": warnings,
        "request": {
            "method": model.method,
            "host": host,
            "path": req_path,
            "client_ip": model.client_ip.to_string(),
            "headers": request_headers,
        },
        "listener": {
            "name": listener.name,
            "listen": listener.listen.to_string(),
            "mode": mode,
            "maxconn": listener.maxconn,
            "tls": tls,
            "location": model.listener_location.as_ref().map(|loc| location_json(model.file, loc)),
        },
        "rules": rules,
        "decision": decision,
        "backend": backend_json,
        "timeouts": {
            "connect_ms": duration_ms(listener.connect_timeout),
            "idle_ms": duration_ms(listener.idle_timeout),
            "client_header_ms": duration_ms(listener.client_header_timeout),
            "server_header_ms": duration_ms(listener.server_header_timeout),
            "max_stream_ms": duration_ms(listener.max_stream_duration),
        },
        "timeout_on_fire": timeout_on_fire_text(listener),
        "http3": listener.quic,
        "compression": compression,
        "local_response": local_response,
        "maps": maps,
    })
}

fn base_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

/// Config balancing algorithm → dataplane (B-H5/B-N12/B-E6).
fn balance_algorithm(algorithm: eqproxy_config::schema::BalanceAlgorithm) -> eqproxy_net::Balance {
    match algorithm {
        eqproxy_config::schema::BalanceAlgorithm::RoundRobin => eqproxy_net::Balance::RoundRobin,
        eqproxy_config::schema::BalanceAlgorithm::LeastConn => eqproxy_net::Balance::LeastConn,
    }
}

/// Loads the `[maps.*]` data maps (C10/PP-02) into one registry per
/// config generation: file maps are read here (fail-closed at load,
/// like certificates) and watched by the dataplane afterwards, which
/// swaps their data in hot without any reload.
fn load_maps(
    config: &Config,
    base_dir: &Path,
) -> Result<Arc<eqproxy_core::maps::MapRegistry>, String> {
    let mut registry = eqproxy_core::maps::MapRegistry::new();
    for (name, map) in &config.maps {
        let (data, file) = match (&map.file, &map.entries) {
            (Some(file), None) => {
                let path = if Path::new(file).is_absolute() {
                    PathBuf::from(file)
                } else {
                    base_dir.join(file)
                };
                let meta = std::fs::metadata(&path)
                    .map_err(|e| format!("maps.{name}.file cannot be read: {e}"))?;
                if meta.len() > eqproxy_core::maps::MAX_MAP_FILE_BYTES {
                    return Err(format!(
                        "maps.{name}.file is {} bytes (maximum {})",
                        meta.len(),
                        eqproxy_core::maps::MAX_MAP_FILE_BYTES
                    ));
                }
                let bytes = std::fs::read(&path)
                    .map_err(|e| format!("maps.{name}.file cannot be read: {e}"))?;
                let data = eqproxy_core::maps::MapData::parse_bytes_with_options(
                    &bytes,
                    map.default.clone(),
                    map.hostnames,
                    map.volatile,
                )
                .map_err(|why| format!("maps.{name}.file: {why} (example: {})", why.example))?;
                (data, Some(path))
            }
            (None, Some(entries)) => {
                let data = eqproxy_core::maps::MapData::from_entries_with_options(
                    entries,
                    map.default.clone(),
                    map.hostnames,
                    map.volatile,
                )
                .map_err(|why| format!("maps.{name}.entries: {why} (example: {})", why.example))?;
                (data, None)
            }
            _ => {
                return Err(format!("maps.{name}: set exactly one of file or entries"));
            }
        };
        registry.insert(eqproxy_core::maps::HotMap::new(
            name.clone(),
            data,
            file,
            map.reload_interval,
        ));
    }
    Ok(Arc::new(registry))
}

/// Translates `[access_log]` to the dataplane settings (ADR-0020). A
/// relative path is resolved against the configuration file, like every
/// other file the document names (TLS, CAs, maps).
fn access_settings(config: &Config, base_dir: &Path) -> Option<eqproxy_net::AccessLogSettings> {
    let access = config.access_log.as_ref()?;
    Some(eqproxy_net::AccessLogSettings {
        path: access.path.as_ref().map(|path| base_dir.join(path)),
        format: match access.format {
            eqproxy_config::schema::AccessLogFormat::Json => eqproxy_net::AccessLogFormat::Json,
            eqproxy_config::schema::AccessLogFormat::Combined => {
                eqproxy_net::AccessLogFormat::Combined
            }
        },
    })
}

/// Resolves `[admin]` (v0.8, D6): the endpoint (TCP address or Unix socket
/// path, ADR-0021) and the bearer token. The token file is read here,
/// fail-closed like certificates; the running process never re-reads it
/// (changing it needs a restart).
fn resolve_admin(config: &Config, base_dir: &Path) -> Result<Option<ResolvedAdmin>, String> {
    let Some(admin) = &config.admin else {
        return Ok(None);
    };
    let endpoint = match (&admin.listen, &admin.unix_socket) {
        (Some(listen), None) => AdminEndpoint::Tcp(
            listen
                .parse()
                .map_err(|_| format!("admin.listen invalid: \"{listen}\""))?,
        ),
        (None, Some(path)) => AdminEndpoint::Unix(base_dir.join(path)),
        (Some(_), Some(_)) => {
            return Err("admin: set exactly one of listen or unix_socket, not both".to_owned());
        }
        (None, None) => {
            return Err("admin: set exactly one of listen or unix_socket".to_owned());
        }
    };
    let unix = unix_socket_options(admin)?;
    let token = admin_secret(
        admin.token.as_deref(),
        admin.token_file.as_deref(),
        base_dir,
        "token",
    )?
    .ok_or_else(|| "admin.token: set exactly one of token or token_file".to_owned())?;
    let write_token = admin_secret(
        admin.write_token.as_deref(),
        admin.write_token_file.as_deref(),
        base_dir,
        "write_token",
    )?;
    if let Some(write) = &write_token
        && write == &token
    {
        // Defence in depth: validation already refuses a shared secret.
        return Err(
            "admin.write_token equals admin.token: one secret per privilege level".to_owned(),
        );
    }
    Ok(Some(ResolvedAdmin {
        endpoint,
        unix,
        token,
        write_token,
        panel: admin.panel,
    }))
}

/// The Unix-socket half of `[admin]` (ADR-0021/0022/0023), shared by the
/// initial bind and by the SIGHUP path that re-applies it to a live socket.
/// Only the two documented modes exist; every other value is a configuration
/// error, never a silently rounded one.
fn unix_socket_options(admin: &AdminConfig) -> Result<UnixSocketOptions, String> {
    Ok(UnixSocketOptions {
        mode: match admin.unix_socket_mode.as_deref().unwrap_or("0600") {
            "0600" => 0o600,
            "0660" => 0o660,
            other => {
                return Err(format!(
                    "admin.unix_socket_mode: \"{other}\" is not 0600 or 0660"
                ));
            }
        },
        gid: admin.unix_socket_gid,
        allow_uids: admin.unix_socket_allow_uids.iter().copied().collect(),
        acl_uids: admin.unix_socket_acl_uids.iter().copied().collect(),
    })
}

/// Reads one admin secret (`<field>` or `<field>_file`, trailing newline
/// trimmed) and enforces the minimum length. `None` when neither is set.
fn admin_secret(
    token: Option<&str>,
    file: Option<&Path>,
    base_dir: &Path,
    field: &str,
) -> Result<Option<Arc<str>>, String> {
    let value = match (token, file) {
        (Some(token), None) => token.to_owned(),
        (None, Some(file)) => {
            let path = if file.is_absolute() {
                file.to_path_buf()
            } else {
                base_dir.join(file)
            };
            let raw = std::fs::read_to_string(&path)
                .map_err(|error| format!("admin.{field}_file cannot be read: {error}"))?;
            raw.trim_end_matches(['\r', '\n']).to_owned()
        }
        (None, None) => return Ok(None),
        (Some(_), Some(_)) => {
            return Err(format!(
                "admin.{field}: set exactly one of {field} or {field}_file"
            ));
        }
    };
    if value.len() < eqproxy_config::schema::MIN_ADMIN_TOKEN_BYTES {
        return Err(format!(
            "admin.{field} is {} bytes; use at least {}",
            value.len(),
            eqproxy_config::schema::MIN_ADMIN_TOKEN_BYTES
        ));
    }
    Ok(Some(Arc::from(value.as_str())))
}

/// The listener view the API reports. `bound` carries the addresses the
/// dataplane really opened, so a configured port 0 is reported by its
/// assigned port (the operator asked what is running, not what was written).
fn listener_infos(
    config: &Config,
    bound: &[(String, SocketAddr)],
    certificates: &BTreeMap<String, String>,
) -> Vec<ListenerInfo> {
    config
        .listener
        .iter()
        .map(|(name, listener)| ListenerInfo {
            name: name.clone(),
            listen: bound
                .iter()
                .find(|(bound_name, _)| bound_name == name)
                .map_or_else(|| listener.listen.clone(), |(_, addr)| addr.to_string()),
            mode: match listener.mode {
                eqproxy_config::schema::ListenerMode::Http => "http",
                eqproxy_config::schema::ListenerMode::Tcp => "tcp",
            }
            .to_owned(),
            backend: listener
                .backend
                .clone()
                .unwrap_or_else(|| "redirect".to_owned()),
            maxconn: listener.maxconn,
            // Read from the acceptors, not from the config: a renewal that
            // was rejected must not be reported as applied (D7).
            tls_fingerprint: certificates.get(name).cloned(),
        })
        .collect()
}

/// The applied generation the API reports and `If-Match` guards. The
/// configuration task is its only writer.
fn admin_topology(
    config: &Config,
    bound: &[(String, SocketAddr)],
    backends: Vec<Arc<ResolvedBackend>>,
    caches: Vec<Arc<eqproxy_net::Cache>>,
    revision: String,
    certificates: &BTreeMap<String, String>,
) -> AdminTopology {
    AdminTopology {
        revision,
        listeners: listener_infos(config, bound, certificates),
        backends,
        caches,
    }
}

/// Synchronous snapshot of the committed backends (O-03, v0.10.5). Kept
/// outside the async function so the read guard never exists across an
/// `.await`.
fn snapshot_backends(topology: &RwLock<AdminTopology>) -> Vec<Arc<ResolvedBackend>> {
    topology
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .backends
        .clone()
}

/// Carries operational state from the previous generation into the freshly
/// resolved one (O-03, v0.10.5) and returns the reasons a piece of state had
/// to be dropped because the new configuration contradicts it. The caller
/// logs and counts those reasons only after the swap committed, so a refused
/// candidate never reports a reset that did not happen.
///
/// - Administrative state (`drain`/`maintenance`) lives in the shared
///   [`ServerModes`] registry and survives while `(backend, target)` exists;
///   entries whose server disappears are pruned after commit and reported by
///   the caller.
/// - Health-machine state (up/down, consecutive counts, slow-start ramp and
///   accumulated weight) is carried by target when the backend's
///   `health_check` is unchanged; a changed health check resets it (config
///   wins) and is reported.
/// - The completed-drain counter is carried for a backend of the same name so
///   `eqproxy_backend_drains_completed_total` does not reset.
/// - Cookie affinity tokens encode the slot index, so a changed server list
///   or affinity config is a contradiction (pinned tokens may remap) and is
///   reported; an unchanged list keeps the same pin.
#[allow(clippy::too_many_lines)]
fn carry_operational_state(
    previous: &[Arc<ResolvedBackend>],
    next: &[Arc<ResolvedBackend>],
    previous_config: &Config,
    next_config: &Config,
    modes: &eqproxy_net::ServerModes,
) -> Vec<String> {
    let mut notes = Vec::new();
    let old_by_name: BTreeMap<&str, &Arc<ResolvedBackend>> = previous
        .iter()
        .map(|backend| (backend.name.as_str(), backend))
        .collect();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    for new_backend in next {
        seen.insert(new_backend.name.as_str());
        let Some(old_backend) = old_by_name.get(new_backend.name.as_str()) else {
            continue;
        };
        new_backend
            .balancer
            .set_drains_completed(old_backend.balancer.drains_completed());
        let old_cfg = previous_config.backend.get(&new_backend.name);
        let new_cfg = next_config.backend.get(&new_backend.name);
        let old_health = old_cfg.and_then(|backend| backend.health_check.as_ref());
        let new_health = new_cfg.and_then(|backend| backend.health_check.as_ref());
        let health_same = old_health == new_health;
        // The health verdict belongs to the probed endpoint and its check.
        // A changed health check or a changed backend definition (server
        // list, TLS mode, PROXY protocol) is a configuration contradiction:
        // the new definition wins and the health machine starts fresh.
        let definition_same = match (old_cfg, new_cfg) {
            (Some(old), Some(new)) => {
                old.server == new.server
                    && old.servers == new.servers
                    && old.tls == new.tls
                    && old.proxy_protocol == new.proxy_protocol
            }
            (None, None) => true,
            _ => false,
        };
        if health_same && definition_same {
            new_backend
                .balancer
                .restore_health(&old_backend.balancer.health_view());
        } else {
            // A backend with no health check on either side has no health
            // machine to reset: nothing to report.
            if old_health.is_some() || new_health.is_some() {
                notes.push(format!(
                    "backend={} health state reset: {}",
                    new_backend.name,
                    if health_same {
                        "server definitions changed"
                    } else {
                        "health_check changed"
                    }
                ));
            }
        }
        let old_view = old_backend.balancer.servers_view();
        let new_view = new_backend.balancer.servers_view();
        let old_entries = old_cfg.map(eqproxy_config::schema::BackendConfig::server_entries);
        let new_entries = new_cfg.map(eqproxy_config::schema::BackendConfig::server_entries);
        for (index, old_server) in old_view.iter().enumerate() {
            let mode = modes.get(&new_backend.name, &old_server.target);
            let Some(new_index) = new_view
                .iter()
                .position(|server| server.target == old_server.target)
            else {
                if !old_server.up || mode != ServerMode::Ready {
                    notes.push(format!(
                        "backend={} target={} removed from configuration; {} dropped (server no longer exists)",
                        new_backend.name,
                        old_server.target,
                        if mode == ServerMode::Ready {
                            "health state".to_owned()
                        } else {
                            format!("administrative state {}", mode.as_str())
                        }
                    ));
                }
                continue;
            };
            let old_entry = old_entries.as_ref().and_then(|entries| entries.get(index));
            let new_entry = new_entries
                .as_ref()
                .and_then(|entries| entries.get(new_index));
            if let (Some(old_entry), Some(new_entry)) = (old_entry, new_entry) {
                let redefined = old_entry.addr != new_entry.addr
                    || old_entry.weight != new_entry.weight
                    || old_entry.backup != new_entry.backup
                    || old_entry.priority != new_entry.priority
                    || old_entry.maxconn != new_entry.maxconn
                    || old_entry.source != new_entry.source;
                if redefined && mode != ServerMode::Ready {
                    notes.push(format!(
                        "backend={} target={} redefined by configuration while {}; new definition applied, administrative state kept",
                        new_backend.name,
                        old_server.target,
                        mode.as_str()
                    ));
                }
            }
        }
        if let Some(old_cfg) = old_cfg
            && old_cfg.affinity.is_some()
        {
            let old_targets: Vec<&str> = old_view
                .iter()
                .map(|server| server.target.as_str())
                .collect();
            let new_targets: Vec<&str> = new_view
                .iter()
                .map(|server| server.target.as_str())
                .collect();
            let affinity_changed =
                old_cfg.affinity != new_cfg.and_then(|backend| backend.affinity.clone());
            if old_targets != new_targets || affinity_changed {
                notes.push(format!(
                    "backend={} affinity mapping changed: server list/order or affinity config differs; pinned tokens may remap",
                    new_backend.name
                ));
            }
        }
    }
    for (name, old_backend) in &old_by_name {
        if seen.contains(name) {
            continue;
        }
        let had_state = old_backend
            .balancer
            .servers_view()
            .iter()
            .any(|server| !server.up || modes.get(name, &server.target) != ServerMode::Ready);
        if had_state {
            notes.push(format!(
                "backend={name} removed from configuration; its operational state is dropped"
            ));
        }
    }
    notes
}

/// Single writer of the configuration (ADR-0019): API `PUT`s and SIGHUP
/// arrive in one queue, so a revision check and the swap it authorizes can
/// never interleave with another write. The candidate is parsed, validated
/// and resolved **before** the dataplane is asked to swap; the applied
/// document and the revision advance only after the swap commits.
struct ConfigApplier {
    path: PathBuf,
    config: Config,
    revision: u64,
    /// Combined-section ceiling of this process (ADR-0002): 1024 by default,
    /// 4096 when started with `--scale`. Every apply/reload this process
    /// accepts is validated against it.
    max_sections: usize,
    modes: Arc<eqproxy_net::ServerModes>,
    topology: Arc<RwLock<AdminTopology>>,
    reloads: tokio::sync::mpsc::Sender<SwapRequest>,
    metrics: Arc<Metrics>,
    /// D-05: last apply outcome and `serving_previous` flag, shared with the
    /// admin status; every message handled here records exactly one result.
    apply_state: Arc<eqproxy_net::ApplyTracker>,
    /// Integrated ACME managers; the candidate reload keeps the same runtime
    /// so an issued certificate is never replaced by a bootstrap one.
    acme: Option<Arc<crate::acme::AcmeRuntime>>,
    /// Access-log sink fixed at startup (ADR-0020): every generation keeps
    /// writing to the same destination, even when the file edits the section.
    access: Option<Arc<eqproxy_net::AccessLog>>,
    /// Live Unix socket policy of the admin plane (ADR-0022); `None` when the
    /// plane is on TCP or off, so no reload can widen a socket it does not own.
    admin_unix: Option<UnixSocketPolicy>,
    /// The `sha256:` leaf fingerprint each TLS listener was serving before the
    /// current generation, so a renewal can say what it actually changed
    /// (D7). Seeded from the acceptors opened at startup.
    certificates: BTreeMap<String, String>,
}

impl ConfigApplier {
    async fn run(
        mut self,
        mut messages: tokio::sync::mpsc::Receiver<ApplyMessage>,
        mut shutdown: shutdown::Shutdown,
    ) {
        loop {
            tokio::select! {
                _ = shutdown.wait() => break,
                message = messages.recv() => {
                    let Some(message) = message else { break };
                    let started = std::time::Instant::now();
                    let (reply, config_hash) = self.handle(&message).await;
                    let duration_ms =
                        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    self.observe(
                        &message.change,
                        message.origin,
                        &reply,
                        config_hash.as_deref(),
                        duration_ms,
                    );
                    // A closed receiver (the caller went away) is not an error.
                    let _ = message.reply.send(reply);
                }
            }
        }
    }

    /// D-05 + O-08: records the outcome of one handled message (exactly once
    /// per apply attempt) in `config_apply`, appends one audit record with
    /// origin, operation, input hash, result and duration, and leaves the
    /// single actionable failure line in the log. Success and swap rejection
    /// are already logged by the dataplane; an invalid candidate was not, so
    /// it is logged here.
    fn observe(
        &self,
        change: &ConfigChange,
        origin: ApplyOrigin,
        reply: &ApplyReply,
        config_hash: Option<&str>,
        duration_ms: u64,
    ) {
        let result = match reply {
            ApplyReply::Applied { .. } => {
                self.apply_state.record_ok();
                ApplyResult::Ok
            }
            ApplyReply::Invalid { message } => {
                self.apply_state
                    .record_invalid(eqproxy_net::CODE_INVALID_CONFIG, message);
                if matches!(change, ConfigChange::Reload) {
                    eprintln!("ERROR config reload rejected: {message}");
                } else {
                    eprintln!("ERROR config apply rejected: {message}");
                }
                ApplyResult::Invalid
            }
            ApplyReply::Rejected { message } => {
                self.apply_state.record_rejected(message);
                ApplyResult::Rejected
            }
            ApplyReply::Precondition { revision } => {
                self.apply_state.record_precondition(revision);
                ApplyResult::Precondition
            }
        };
        let revision = format!("v{}", self.revision);
        self.apply_state.record_audit(
            origin,
            change.kind(),
            config_hash,
            result,
            &revision,
            duration_ms,
        );
    }

    async fn handle(&mut self, message: &ApplyMessage) -> (ApplyReply, Option<String>) {
        if matches!(message.change, ConfigChange::Reload) {
            return self.reload().await;
        }
        // O-08: the audit digest covers the input the operator applied. A
        // runtime table write has no whole document, so its input is the
        // table body sent on the wire. Computed before the revision check so
        // a stale precondition is recorded with the input it carried.
        let input_hash = match &message.change {
            ConfigChange::Backend { table, .. } | ConfigChange::Listener { table, .. } => {
                Some(tls::sha256_hex(table.as_bytes()))
            }
            ConfigChange::Reload => None,
        };
        let current = format!("v{}", self.revision);
        if message.if_match.as_deref() != Some(current.as_str()) {
            return (ApplyReply::Precondition { revision: current }, input_hash);
        }
        let mut candidate = self.config.clone();
        match &message.change {
            ConfigChange::Backend { name, table } => {
                match eqproxy_config::parse_backend_table(table, &self.path, name) {
                    Ok(backend) => {
                        candidate.backend.insert(name.clone(), backend);
                    }
                    Err(err) => {
                        return (
                            ApplyReply::Invalid {
                                message: err.to_string(),
                            },
                            input_hash,
                        );
                    }
                }
            }
            ConfigChange::Listener { name, table } => {
                match eqproxy_config::parse_listener_table(table, &self.path, name) {
                    Ok(listener) => {
                        candidate.listener.insert(name.clone(), listener);
                    }
                    Err(err) => {
                        return (
                            ApplyReply::Invalid {
                                message: err.to_string(),
                            },
                            input_hash,
                        );
                    }
                }
            }
            ConfigChange::Reload => unreachable!("handled above"),
        }
        (self.apply_candidate(candidate, None).await, input_hash)
    }

    async fn reload(&mut self) -> (ApplyReply, Option<String>) {
        let loaded = match load_and_check_with_source(&self.path, self.max_sections) {
            Ok(loaded) => loaded,
            Err(err) => return (self.reload_failed(err.to_string()), None),
        };
        let (source, config, result) = loaded;
        let input_hash = Some(tls::sha256_hex(source.as_bytes()));
        for warning in &result.warnings {
            eprintln!("warning: {warning}");
        }
        if !result.is_valid() {
            return (
                self.reload_failed(
                    result
                        .errors
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("; "),
                ),
                input_hash,
            );
        }
        let reply = self.apply_candidate(config, Some(&source)).await;
        // A candidate rejected after validation (an impossible socket policy,
        // an inconsistent topology, a certificate that does not parse) is
        // still a failed reload: the counter must show it and the process log
        // must say why, or an operator sees a green metric and a silent
        // rejected renewal. Validation failures were already reported by
        // `reload_failed`.
        if let ApplyReply::Invalid { .. } = &reply {
            self.metrics
                .config_reload_failures
                .fetch_add(1, Ordering::Relaxed);
        }
        (reply, input_hash)
    }

    fn reload_failed(&self, message: String) -> ApplyReply {
        self.metrics
            .config_reload_failures
            .fetch_add(1, Ordering::Relaxed);
        ApplyReply::Invalid { message }
    }

    /// Validates and resolves the whole candidate, then asks the dataplane to
    /// swap. Nothing is committed until the dataplane confirms, and a failed
    /// validation never reaches it (the running generation keeps serving).
    #[allow(clippy::too_many_lines)]
    async fn apply_candidate(&mut self, candidate: Config, source: Option<&str>) -> ApplyReply {
        let result = validate::check_with_max_sections(
            &candidate,
            source.unwrap_or(""),
            &self.path,
            self.max_sections,
        );
        for warning in &result.warnings {
            eprintln!("warning: {warning}");
        }
        if !result.is_valid() {
            return ApplyReply::Invalid {
                message: result
                    .errors
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join("; "),
            };
        }
        if candidate.access_log != self.config.access_log {
            eprintln!(
                "WARN [access_log] changed in the configuration but the sink is fixed at startup; restart to apply the new destination or format"
            );
        }
        let (listeners, backends) = match resolve_with(
            &candidate,
            base_dir(&self.path),
            &self.modes,
            self.access.as_ref(),
            &self.metrics,
            self.acme.as_deref(),
        ) {
            Ok(resolved) => resolved,
            Err(message) => {
                let message = source
                    .and_then(|source| {
                        resolution_config_error(&self.path, source, &message)
                            .map(|err| err.to_string())
                    })
                    .unwrap_or_else(|| {
                        format!("inconsistent configuration after validation: {message}")
                    });
                return ApplyReply::Invalid { message };
            }
        };
        if listeners.is_empty() {
            return ApplyReply::Invalid {
                message: "the configuration defines no listeners; nothing to serve".to_owned(),
            };
        }
        // The swap below consumes the listeners: keep the serving cache
        // instances, so the API reports what is actually stored.
        let caches: Vec<Arc<eqproxy_net::Cache>> = listeners
            .iter()
            .filter_map(|listener| listener.cache.clone())
            .collect();
        // O-03: carry health state, completed-drain counts and report the
        // contradictions against the new configuration before the swap. The
        // notes become log lines and a metric only after the swap commits.
        let previous_backends = snapshot_backends(&self.topology);
        let state_notes = carry_operational_state(
            &previous_backends,
            &backends,
            &self.config,
            &candidate,
            &self.modes,
        );
        let live_servers: Vec<(String, String)> = backends
            .iter()
            .flat_map(|backend| {
                let name = backend.name.clone();
                backend
                    .balancer
                    .servers_view()
                    .into_iter()
                    .map(move |server| (name.clone(), server.target))
            })
            .collect();
        // O-02: the live detail series after this generation commits. Server
        // series are keyed by the dialed address; route series by the
        // resolved rule name (config name or the default `rule-N`).
        let detail_live_servers: BTreeSet<(String, String)> = backends
            .iter()
            .flat_map(|backend| {
                let name = backend.name.clone();
                backend
                    .balancer
                    .servers_view()
                    .into_iter()
                    .filter_map(move |server| {
                        server.addr.map(|addr| (name.clone(), addr.to_string()))
                    })
            })
            .collect();
        let detail_unresolved: BTreeSet<String> = backends
            .iter()
            .filter(|backend| {
                backend
                    .balancer
                    .servers_view()
                    .iter()
                    .any(|server| server.addr.is_none())
            })
            .map(|backend| backend.name.clone())
            .collect();
        let detail_live_routes: BTreeSet<(String, String)> = candidate
            .listener
            .iter()
            .flat_map(|(listener, config)| {
                config.rules.iter().enumerate().map(move |(index, rule)| {
                    (
                        listener.clone(),
                        rule.name
                            .clone()
                            .unwrap_or_else(|| format!("rule-{}", index + 1)),
                    )
                })
            })
            .collect();
        // The admin socket policy moves before the dataplane swap and is put
        // back if the swap is refused: a rejected generation leaves neither
        // a new socket mode nor a new allowlist behind.
        let previous_unix = match self.apply_admin_unix_policy(&candidate) {
            Ok(previous) => previous,
            Err(message) => return ApplyReply::Invalid { message },
        };
        let (reply, outcome) = tokio::sync::oneshot::channel();
        let swap = if self
            .reloads
            .send(SwapRequest {
                listeners,
                reply: Some(reply),
            })
            .await
            .is_err()
        {
            Err("the dataplane is not accepting swaps".to_owned())
        } else {
            match outcome.await {
                Ok(Ok(outcome)) => Ok(outcome),
                Ok(Err(message)) => Err(message),
                Err(_) => Err("the dataplane dropped the swap without an answer".to_owned()),
            }
        };
        let outcome = match swap {
            Ok(outcome) => outcome,
            Err(message) => {
                self.restore_admin_unix(previous_unix);
                return ApplyReply::Rejected { message };
            }
        };
        // What the reload actually changed, listener by listener (D7): the
        // fingerprints come from the live acceptors after the commit, so a
        // certificate that failed to load is never reported as renewed.
        let certificates: Vec<CertificateInfo> = outcome
            .certificates
            .iter()
            .map(|fact| CertificateInfo {
                listener: fact.listener.clone(),
                listen: fact.listen.to_string(),
                fingerprint: fact.fingerprint.clone(),
                changed: self.certificates.get(&fact.listener) != Some(&fact.fingerprint),
                quic: fact.quic,
            })
            .collect();
        for fact in &outcome.certificates {
            self.certificates
                .insert(fact.listener.clone(), fact.fingerprint.clone());
        }
        self.revision += 1;
        let revision = format!("v{}", self.revision);
        // The swap consumed the listeners: collect the serving cache
        // instances first, so the API reports what is actually stored.
        let view = admin_topology(
            &candidate,
            &outcome.listeners,
            backends,
            caches,
            revision.clone(),
            &self.certificates,
        );
        *self
            .topology
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = view;
        self.apply_metrics_options(&candidate);
        self.config = candidate;
        // O-02: series whose route or server left the configuration are
        // retired (marked, never reused); the active families only keep the
        // live keys, and a later series with the same labels starts at zero.
        let retired = self.metrics.detail.reconcile(
            &detail_live_servers,
            &detail_live_routes,
            &detail_unresolved,
        );
        if retired > 0 {
            eprintln!(
                "INFO metrics detail retired {retired} series absent from the applied configuration"
            );
        }
        // O-03: report contradictions and prune administrative state for
        // servers the committed configuration no longer declares.
        let mut contradicted = state_notes;
        let dropped = self.modes.prune(|backend, target| {
            live_servers
                .iter()
                .any(|(live_backend, live_target)| live_backend == backend && live_target == target)
        });
        for (backend, target, mode) in dropped {
            if !contradicted.iter().any(|note| {
                note.contains(&format!("backend={backend} target={target}"))
                    && note.contains("administrative state")
            }) {
                contradicted.push(format!(
                    "backend={backend} target={target} administrative state {} dropped: server no longer in configuration",
                    mode.as_str()
                ));
            }
        }
        if !contradicted.is_empty() {
            for note in &contradicted {
                eprintln!("WARN config apply state contradiction: {note}");
            }
            self.metrics.config_apply_state_contradictions.fetch_add(
                u64::try_from(contradicted.len()).unwrap_or(u64::MAX),
                Ordering::Relaxed,
            );
        }
        ApplyReply::Applied {
            revision,
            summary: outcome.summary.to_string(),
            elapsed_ms: u64::try_from(outcome.elapsed.as_millis()).unwrap_or(u64::MAX),
            listeners: outcome
                .listeners
                .into_iter()
                .map(|(name, addr)| (name, addr.to_string()))
                .collect(),
            certificates,
        }
    }
}

impl ConfigApplier {
    /// Applies the `[metrics]` options of `candidate` after a committed swap
    /// (CE4). `detailed` moves in hot — enabling starts an empty window and
    /// disabling drops it, so the export never shows a window whose flag is
    /// off. The budget is fixed at startup: shrinking it under live series
    /// would need an eviction policy nobody asked for, so it is reported and
    /// left for the next restart instead of being silently ignored.
    fn apply_metrics_options(&self, candidate: &Config) {
        if candidate.metrics.detailed != self.config.metrics.detailed {
            self.metrics.detail.set_enabled(candidate.metrics.detailed);
            eprintln!(
                "INFO metrics detail {} (budget {} series)",
                if candidate.metrics.detailed {
                    "enabled"
                } else {
                    "disabled; collected series dropped"
                },
                self.metrics.detail.budget()
            );
        }
        if candidate.metrics.max_series != self.config.metrics.max_series {
            eprintln!(
                "WARN [metrics] max_series changed from {} to {} but the budget is fixed at startup; restart to apply it (the live budget stays {})",
                self.config.metrics.max_series,
                candidate.metrics.max_series,
                self.metrics.detail.budget()
            );
        }
    }

    /// Applies the `[admin]` Unix socket policy of `candidate` to the socket
    /// this process already bound (ADR-0022). Returns the policy that was in
    /// force when the socket changed, so a refused swap can restore it.
    ///
    /// Only the mode, the owning group and the peer-uid allowlist are hot: the
    /// endpoint is a bound socket and the tokens were loaded at startup, so
    /// those changes are reported and left for the next restart instead of
    /// being silently pretended.
    fn apply_admin_unix_policy(
        &self,
        candidate: &Config,
    ) -> Result<Option<UnixSocketOptions>, String> {
        let Some(policy) = &self.admin_unix else {
            return Ok(None);
        };
        let Some(next_admin) = candidate.admin.as_ref() else {
            eprintln!(
                "WARN [admin] removed from the configuration but the plane is fixed at startup; it keeps serving until a restart"
            );
            return Ok(None);
        };
        let current_admin = self.config.admin.as_ref();
        let moved = current_admin.is_none_or(|current| {
            current.listen != next_admin.listen || current.unix_socket != next_admin.unix_socket
        });
        if moved {
            eprintln!(
                "WARN [admin] endpoint changed but the plane is fixed at startup; restart to move it (the bound socket keeps serving)"
            );
            return Ok(None);
        }
        let next = unix_socket_options(next_admin)?;
        let current = policy.options();
        if next.mode == current.mode
            && next.gid == current.gid
            && next.allow_uids == current.allow_uids
            && next.acl_uids == current.acl_uids
        {
            return Ok(None);
        }
        if let Err(error) = policy.apply(&next) {
            // The socket keeps the policy it had: the rejection is reported
            // once, here, with the failing syscall, and nothing is swapped.
            let message = format!("admin unix socket policy cannot be applied: {error}");
            eprintln!("ERROR {message}");
            return Err(message);
        }
        eprintln!(
            "INFO admin socket policy applied: mode {:04o}, gid {}, {} allowed uid(s)",
            next.mode,
            next.gid
                .map_or_else(|| "unchanged".to_owned(), |gid| gid.to_string()),
            next.allow_uids.len()
        );
        Ok(Some(current))
    }

    /// Puts the previous policy back after the dataplane refused the swap.
    fn restore_admin_unix(&self, previous: Option<UnixSocketOptions>) {
        let (Some(policy), Some(previous)) = (&self.admin_unix, previous) else {
            return;
        };
        if let Err(error) = policy.apply(&previous) {
            eprintln!("WARN admin socket policy cannot be restored after a refused swap: {error}");
        }
    }
}

/// Resolves the validated config to the dataplane model: parsed
/// addresses, shared backends (one [`Balancer`] per backend), PEM-loaded
/// TLS and health checks. `base_dir` is the base of relative paths.
fn resolve(config: &Config, base_dir: &Path) -> Result<Vec<ResolvedListener>, String> {
    // One-off registry: the check paths (`config validate`, `plan`) only need
    // the listeners, and no state can be declared there. No access sink: a
    // validation command never creates or writes a log file (ADR-0020); the
    // gate probes a configured destination separately. The cache gets
    // a throwaway registry: validation still loads the disk (a bad
    // directory rejects the candidate) but counts nothing live.
    resolve_with(
        config,
        base_dir,
        &Arc::new(eqproxy_net::ServerModes::new()),
        None,
        &Arc::new(Metrics::default()),
        None,
    )
    .map(|(listeners, _)| listeners)
}

/// [`resolve`] with a shared administration-state registry (ADR-0018): the
/// same registry is handed to every balancer and to the admin plane, and the
/// resolved backends come back for the admin's live view.
#[allow(clippy::too_many_lines, clippy::similar_names)]
fn resolve_with(
    config: &Config,
    base_dir: &Path,
    modes: &Arc<eqproxy_net::ServerModes>,
    access: Option<&Arc<eqproxy_net::AccessLog>>,
    metrics: &Arc<Metrics>,
    acme: Option<&crate::acme::AcmeRuntime>,
) -> Result<
    (
        Vec<ResolvedListener>,
        Vec<Arc<eqproxy_net::ResolvedBackend>>,
    ),
    String,
> {
    let maps = load_maps(config, base_dir)?;
    let mut backends: std::collections::BTreeMap<String, Arc<ResolvedBackend>> =
        std::collections::BTreeMap::new();
    for (name, backend) in &config.backend {
        let servers: Vec<ResolvedServer> = backend
            .server_entries()
            .into_iter()
            .map(|entry| {
                // Literal IPs serve immediately; hostnames start
                // unresolved and the background resolver (B-H13) fills
                // them in — nothing here blocks on DNS.
                let target = eqproxy_config::schema::parse_server_target(entry.addr)
                    .map_err(|why| format!("backend.{name} invalid server address: {why}"))?;
                let addr = match target {
                    eqproxy_config::schema::ServerTarget::Ip(ip) => eqproxy_net::ServerAddr::Ip(ip),
                    eqproxy_config::schema::ServerTarget::Name { host, port } => {
                        eqproxy_net::ServerAddr::Name { host, port }
                    }
                    // ADR-0043: a local Unix-domain socket backend.
                    eqproxy_config::schema::ServerTarget::Unix(path) => {
                        eqproxy_net::ServerAddr::Unix(path)
                    }
                };
                // ADR-0043: `source` is a literal IP, already validated;
                // parsing it here cannot change behaviour behind the
                // validator's back.
                let source = entry
                    .source
                    .map(str::parse::<std::net::IpAddr>)
                    .transpose()
                    .map_err(|why| format!("backend.{name} invalid server source: {why}"))?;
                Ok(ResolvedServer {
                    addr,
                    weight: entry.weight,
                    backup: entry.backup,
                    priority: entry.priority,
                    // B-H16 (`server … maxconn`): 0 = only the listener cap.
                    maxconn: entry.maxconn,
                    source,
                })
            })
            .collect::<Result<_, String>>()?;
        let (fall, rise) = backend
            .health_check
            .as_ref()
            .map_or((3, 2), |hc| (hc.fall, hc.rise));
        let mut resolved = ResolvedBackend::new(name.clone(), servers, fall, rise)
            .with_proxy_protocol(match backend.proxy_protocol {
                eqproxy_config::schema::ProxyProtocolMode::None => ProxyProtocolMode::None,
                eqproxy_config::schema::ProxyProtocolMode::V1 => ProxyProtocolMode::V1,
                eqproxy_config::schema::ProxyProtocolMode::V2 => ProxyProtocolMode::V2,
            })
            // Balance avanzado (B-H5/B-N12/B-E6 + B14): algoritmo y
            // ventana de slow start (ponderación dinámica).
            .with_balance(balance_algorithm(backend.balance), backend.slow_start)
            // Backups en conjunto (`option allbackups`, B8): con true la
            // tier de backup completa balancea por peso.
            .with_all_backups(backend.all_backups)
            // DNS dinámico (B-H13/B-N18/B-E15): re-resolución periódica
            // de HOSTNAME:PORT fuera de la ruta caliente.
            .with_resolve_interval(backend.resolve_interval);
        if let Some(affinity) = &backend.affinity {
            resolved = resolved.with_affinity(eqproxy_net::ResolvedAffinity {
                mode: if affinity.mode == "source" {
                    eqproxy_net::AffinityMode::Source
                } else {
                    eqproxy_net::AffinityMode::Cookie
                },
                cookie: affinity
                    .cookie
                    .clone()
                    .unwrap_or_else(|| "eqproxy_affinity".to_owned()),
            });
        }
        // Bounded wait queue (B-H7): `maxqueue = 0` = reject immediately.
        if backend.maxqueue > 0 {
            resolved = resolved.with_queue(eqproxy_net::proxy::QueueSettings {
                maxqueue: backend.maxqueue,
                timeout: backend.timeout_queue,
            });
        }
        // Connect-phase retries (B-H7): idempotent only unless the
        // explicit `retry_non_idempotent` opt-in.
        resolved = resolved.with_retries(eqproxy_net::proxy::RetryPolicy {
            max: backend.retries,
            non_idempotent: backend.retry_non_idempotent,
        });
        if let Some(client_tls) = &backend.tls {
            let ca = client_tls
                .ca_file
                .as_deref()
                .map(|ca| read_pem(base_dir, &format!("backend.{name}.tls.ca_file"), ca))
                .transpose()?;
            // mTLS egress: the gate requires both PEMs together; reading both
            // here keeps a valid pair a load-time check (a mismatched key
            // fails before the first backend handshake).
            let client_cert = client_tls
                .client_cert
                .as_deref()
                .map(|cert| read_pem(base_dir, &format!("backend.{name}.tls.client_cert"), cert))
                .transpose()?;
            let client_key = client_tls
                .client_key
                .as_deref()
                .map(|key| read_pem(base_dir, &format!("backend.{name}.tls.client_key"), key))
                .transpose()?;
            let identity = match (client_cert.as_deref(), client_key.as_deref()) {
                (Some(cert_chain_pem), Some(key_pem)) => Some(tls::ClientIdentity {
                    cert_chain_pem,
                    key_pem,
                }),
                _ => None,
            };
            // P0-14/EXT-H-05: with no explicit `server_name`, the name to
            // verify and to send as SNI is the host the backend declares, not
            // the address it resolves to (the schema documents this default).
            let declared = backend.declared_host();
            let kx = kx_policy(
                client_tls.pqc,
                client_tls.groups.as_deref(),
                &format!("backend.{name}.tls"),
            )?;
            let tls = tls::client_config_with_policy(
                ca.as_deref(),
                client_tls.verify,
                client_tls.server_name.as_deref().or(declared.as_deref()),
                &client_tls.alpn,
                tls_version(client_tls.min_version),
                identity,
                &kx,
            )
            .map_err(|e| format!("backend.{name}.tls: {e}"))?;
            resolved = resolved.with_tls(tls);
        }
        if let Some(hc) = &backend.health_check {
            let mut check = HealthCheck::tcp(hc.interval, hc.timeout).with_passive(hc.passive);
            let http_like = matches!(
                hc.kind,
                eqproxy_config::schema::HealthCheckKind::Http
                    | eqproxy_config::schema::HealthCheckKind::Https
            );
            if http_like {
                let expect_status =
                    eqproxy_core::expectation::StatusExpectation::parse(&hc.expect_status)
                        .map_err(|why| {
                            format!("backend.{name}.health_check.expect_status: {why}")
                        })?;
                let expect_rstring = hc
                    .expect_rstring
                    .as_deref()
                    .map(eqproxy_core::expectation::RegexMatcher::parse)
                    .transpose()
                    .map_err(|why| format!("backend.{name}.health_check.expect_rstring: {why}"))?;
                check = check.with_http(eqproxy_net::health::HttpCheck {
                    method: match hc.http_method {
                        eqproxy_config::schema::HealthCheckMethod::Get => {
                            eqproxy_net::health::HttpCheckMethod::Get
                        }
                        eqproxy_config::schema::HealthCheckMethod::Head => {
                            eqproxy_net::health::HttpCheckMethod::Head
                        }
                    },
                    path: hc.http_path.clone(),
                    host: hc.http_host.clone(),
                    expect_status,
                    expect_rstring,
                });
            }
            // `type = "https"` performs a real TLS handshake first, with the
            // very client the dataplane uses for this backend: same CA,
            // `server_name`, ALPN, key-exchange policy and client certificate.
            // The gate already refused a backend without `[backend.*.tls]`.
            if hc.kind == eqproxy_config::schema::HealthCheckKind::Https {
                let client_tls = resolved.tls.clone().ok_or_else(|| {
                    format!(
                        "backend.{name}.health_check: type = \"https\" requires [backend.{name}.tls]"
                    )
                })?;
                check = check.with_tls(client_tls);
            }
            resolved = resolved.with_health_check(check);
        }
        resolved = resolved.with_server_modes(Arc::clone(modes));
        backends.insert(name.clone(), Arc::new(resolved));
    }

    let listeners = config
        .listener
        .iter()
        .map(|(name, listener)| {
            let listen: SocketAddr = listener
                .listen
                .parse()
                .map_err(|_| format!("listener.{name}.listen invalid: \"{}\"", listener.listen))?;
            let mode = match listener.mode {
                eqproxy_config::ListenerMode::Tcp => ProxyMode::Tcp,
                eqproxy_config::ListenerMode::Http => ProxyMode::Http,
            };
            let mut resolved = if let Some(backend_name) = &listener.backend {
                let backend = backends.get(backend_name).ok_or_else(|| {
                    format!("listener.{name}.backend does not exist: \"{backend_name}\"")
                })?;
                ResolvedListener::new(
                    name.clone(),
                    listen,
                    backend_name.clone(),
                    backend.servers[0].addr.clone(),
                    mode,
                    listener.maxconn,
                    listener.connect_timeout,
                    listener.idle_timeout,
                    listener.client_header_timeout,
                    listener.server_header_timeout,
                )
                .with_backend(Arc::clone(backend))
            } else if let Some(redirect) = &listener.redirect {
                ResolvedListener::redirect(
                    name.clone(),
                    listen,
                    redirect.status.unwrap_or(301),
                    redirect.location.clone(),
                    mode,
                    listener.maxconn,
                    listener.connect_timeout,
                    listener.idle_timeout,
                    listener.client_header_timeout,
                    listener.server_header_timeout,
                )
            } else if listener.default_response.is_some() {
                ResolvedListener::respond(
                    name.clone(),
                    listen,
                    mode,
                    listener.maxconn,
                    listener.connect_timeout,
                    listener.idle_timeout,
                    listener.client_header_timeout,
                    listener.server_header_timeout,
                )
            } else {
                return Err(format!(
                    "listener.{name}: set exactly one of backend, redirect or default_response"
                ));
            };
            if let Some(default) = &listener.default_response {
                resolved = resolved.with_default_response(eqproxy_net::proxy::LocalResponse {
                    status: default.status,
                    content_type: default
                        .content_type
                        .clone()
                        .unwrap_or_else(|| "text/plain".to_owned()),
                    body: default.body.clone().unwrap_or_default(),
                });
            }
            resolved = resolved.with_force_proxy_date(listener.force_proxy_date);
            resolved = resolved.with_continue_headers(
                listener
                    .continue_headers
                    .iter()
                    .map(|op| (op.name.clone(), op.value.clone()))
                    .collect(),
            );
            // Routing rules (B-H3/B-H4): compiled once here (the gate and
            // the runtime share the matcher grammar), order preserved.
            let mut routes = Vec::with_capacity(listener.rules.len());
            for (i, rule) in listener.rules.iter().enumerate() {
                let spec = rule.to_spec(i).map_err(|why| {
                    let at = why
                        .field
                        .as_deref()
                        .map_or_else(Default::default, |field| format!(".{field}"));
                    format!("listener.{name}.rules[{i}]{at}: {}", why.cause)
                })?;
                let compiled = eqproxy_core::rules::Rule::compile(&spec).map_err(|why| {
                    let at = why
                        .field
                        .as_deref()
                        .map_or_else(Default::default, |field| format!(".{field}"));
                    format!("listener.{name}.rules[{i}]{at}: {}", why.cause)
                })?;
                // The rewrite applies to the forwarded request on both
                // forwarding actions (`use_backend` and `split`).
                let rewrite = || -> Result<Option<eqproxy_net::ResolvedRewrite>, String> {
                    let Some(rewrite) = rule.rewrite.as_ref() else {
                        return Ok(None);
                    };
                    let path_regex_replace = if let Some(template) = &rewrite.path_regex_replace {
                        let pattern = rule.path_regex.as_deref().ok_or_else(|| {
                            format!(
                                "listener.{name}.rules[{i}].rewrite.path_regex_replace needs path_regex"
                            )
                        })?;
                        Some(
                            eqproxy_core::expectation::RegexReplacement::parse(pattern, template)
                                .map_err(|why| format!("listener.{name}.rules[{i}]: {why}"))?,
                        )
                    } else {
                        None
                    };
                    Ok(Some(eqproxy_net::ResolvedRewrite {
                        matched_prefix: rule.path_prefix.clone().unwrap_or_default(),
                        path_prefix_rewrite: rewrite.path_prefix_rewrite.clone(),
                        path_replace: rewrite.path_replace.clone(),
                        path_regex_replace,
                        host_rewrite: rewrite.host_rewrite.clone(),
                    }))
                };
                let action = if let Some(backend_name) = &rule.use_backend {
                    let target = backends.get(backend_name).ok_or_else(|| {
                        format!(
                            "listener.{name}.rules[{i}].use_backend does not exist: \"{backend_name}\""
                        )
                    })?;
                    eqproxy_net::RouteAction::Backend {
                        backend: Arc::clone(target),
                        rewrite: rewrite()?,
                    }
                } else if let Some(targets) = &rule.split {
                    // Weighted traffic split (B-I11): one SWRR state for
                    // the rule, one target per configured backend.
                    let resolved = targets
                        .iter()
                        .map(|target| {
                            let backend = backends.get(&target.backend).ok_or_else(|| {
                                format!(
                                    "listener.{name}.rules[{i}].split backend does not exist: \"{}\"",
                                    target.backend
                                )
                            })?;
                            Ok(eqproxy_net::SplitTarget {
                                backend: Arc::clone(backend),
                                weight: target.weight,
                            })
                        })
                        .collect::<Result<Vec<_>, String>>()?;
                    eqproxy_net::RouteAction::Split {
                        targets: Arc::new(eqproxy_net::SplitTargets::new(resolved)),
                        rewrite: rewrite()?,
                        hash: rule
                            .hash_policy
                            .as_ref()
                            .map(|policy| {
                                eqproxy_net::HashPolicy::parse(&policy.key).map_err(|why| {
                                    format!(
                                        "listener.{name}.rules[{i}].hash_policy.key: {why}"
                                    )
                                })
                            })
                            .transpose()?,
                    }
                } else if let Some(redirect) = &rule.redirect {
                    eqproxy_net::RouteAction::Redirect {
                        status: redirect.status.unwrap_or(301),
                        location: redirect.location.clone(),
                        body: redirect.body.clone().unwrap_or_default(),
                        content_type: redirect
                            .content_type
                            .clone()
                            .unwrap_or_else(|| "text/plain".to_owned()),
                    }
                } else if let Some(direct) = &rule.direct_response {
                    eqproxy_net::RouteAction::Direct {
                        status: direct.status,
                        content_type: direct
                            .content_type
                            .clone()
                            .unwrap_or_else(|| "text/plain".to_owned()),
                        body: direct.body.clone().unwrap_or_default(),
                    }
                } else {
                    return Err(format!(
                        "listener.{name}.rules[{i}]: set exactly one of use_backend, split, redirect or direct_response"
                    ));
                };
                let headers = eqproxy_net::ResolvedHeaders {
                    set: rule
                        .set_headers
                        .iter()
                        .map(|op| (op.name.clone(), op.value.clone()))
                        .collect(),
                    add: rule
                        .add_headers
                        .iter()
                        .map(|op| (op.name.clone(), op.value.clone()))
                        .collect(),
                    del: rule.del_headers.clone(),
                    response: rule
                        .response_headers
                        .iter()
                        .map(|op| (op.name.clone(), op.value.clone()))
                        .collect(),
                    mirror: rule
                        .request_mirror
                        .as_ref()
                        .map(|mirror| {
                            let target = backends.get(&mirror.backend).ok_or_else(|| {
                                format!(
                                    "listener.{name}.rules[{i}].request_mirror.backend does not exist: \"{}\"",
                                    mirror.backend
                                )
                            })?;
                            Ok::<_, String>(std::sync::Arc::new(eqproxy_net::MirrorPolicy::new(
                                Arc::clone(target),
                                mirror.percentage,
                            )))
                        })
                        .transpose()?,
                    rate_limit: rule.rate_limit.as_ref().map(|limit| {
                        std::sync::Arc::new(eqproxy_net::RateLimiter::new(
                            limit.rate,
                            limit.per,
                            limit.burst.unwrap_or(limit.rate),
                        ))
                    }),
                    cors: rule.cors.as_ref().map(|cors| eqproxy_net::ResolvedCors {
                        allow_origin: cors.allow_origin.clone(),
                        allow_methods: cors
                            .allow_methods
                            .clone()
                            .unwrap_or_else(|| "GET, HEAD, POST, OPTIONS".to_owned()),
                        allow_headers: cors.allow_headers.clone(),
                        expose_headers: cors.expose_headers.clone(),
                        max_age: cors.max_age,
                        allow_credentials: cors.allow_credentials,
                    }),
                    auth: rule
                        .auth
                        .as_ref()
                        .map(|auth| -> Result<eqproxy_net::ResolvedAuth, String> {
                            let basic = if auth.kind.is_some() {
                                Some(std::sync::Arc::new(
                                    eqproxy_core::auth::BasicUsers::parse(&auth.users).map_err(
                                        |why| {
                                            format!("listener.{name}.rules[{i}].auth.users: {why}")
                                        },
                                    )?,
                                ))
                            } else {
                                None
                            };
                            Ok(eqproxy_net::ResolvedAuth {
                                url: auth
                                    .url
                                    .as_deref()
                                    .map(eqproxy_core::auth::parse_auth_url)
                                    .transpose()
                                    .map_err(|why| {
                                        format!("listener.{name}.rules[{i}].auth.url: {why}")
                                    })?,
                                basic,
                                realm: auth.realm.clone().unwrap_or_else(|| "EQProxy".to_owned()),
                            })
                        })
                        .transpose()?,
                };
                let headers = (!headers.set.is_empty()
                    || !headers.add.is_empty()
                    || !headers.del.is_empty()
                    || !headers.response.is_empty()
                    || headers.cors.is_some()
                    || headers.rate_limit.is_some()
                    || headers.auth.is_some()
                    || headers.mirror.is_some())
                .then_some(headers);
                routes.push(eqproxy_net::ResolvedRoute {
                    rule: compiled,
                    action,
                    headers,
                    overrides: eqproxy_net::RouteOverrides {
                        connect_timeout: rule.connect_timeout,
                        read_timeout: rule.backend_read_timeout,
                        send_timeout: rule.backend_send_timeout,
                        response_head_bytes: rule.response_head_bytes,
                    },
                });
            }
            resolved = resolved.with_routes(routes).with_maps(Arc::clone(&maps));
            // PROXY v1 reception (B-H9/B-E10): strict front door with
            // allowlisted origins only.
            if listener.proxy_receive {
                let allowlist =
                    eqproxy_core::expectation::IpAllowlist::parse(&listener.proxy_allow)
                        .map_err(|why| format!("listener.{name}.proxy_allow: {why}"))?;
                resolved = resolved.with_proxy_receive(allowlist);
            }
            resolved = resolved.with_max_stream_duration(listener.max_stream_duration);
            // Message limits and per-stream buffers (B-N19/B-I17/B-E19): the
            // runtime receives exactly the values the gate bounded.
            resolved = resolved.with_limits(eqproxy_net::ResolvedLimits {
                max_head_bytes: listener.limits.max_head_bytes,
                max_headers: listener.limits.max_headers,
                max_body_bytes: listener.limits.max_body_bytes,
                stream_buffer_bytes: listener.limits.stream_buffer_bytes,
                response_head_bytes: listener.limits.response_head_bytes,
            });
            resolved = resolved.with_backend_timeouts(
                listener.backend_read_timeout,
                listener.backend_send_timeout,
            );
            // WASM request filter (B-I5/B-E4, ADR-0031): compiled here, so a
            // bad module rejects the snapshot (check/apply) instead of
            // failing per request. Relative paths resolve from the config
            // file's directory, like certificates and maps.
            if let Some(plugin) = &listener.plugin {
                let host = eqproxy_net::PluginHost::load(
                    eqproxy_net::PluginSettings {
                        path: PathBuf::from(&plugin.path),
                        fuel: plugin.fuel,
                        timeout: plugin.timeout,
                        memory_bytes: plugin.memory_bytes,
                        max_header_ops: plugin.max_header_ops,
                        on_error: match plugin.on_error {
                            eqproxy_config::schema::PluginFailurePolicy::Closed => {
                                eqproxy_net::FailurePolicy::Closed
                            }
                            eqproxy_config::schema::PluginFailurePolicy::Open => {
                                eqproxy_net::FailurePolicy::Open
                            }
                        },
                    },
                    base_dir,
                )
                .map_err(|why| format!("listener.{name}.plugin: {why}"))?;
                resolved = resolved.with_plugin(std::sync::Arc::new(host));
            }
            // HTTP response cache (B-N7/H1, ADR-0034): built here, so a
            // bad directory rejects the snapshot (check/apply/startup)
            // instead of failing per request. Relative paths resolve from
            // the config file's directory, like certificates and maps.
            if let Some(cache_cfg) = &listener.cache {
                let disk_dir = cache_cfg
                    .disk_path
                    .as_ref()
                    .map(|relative| base_dir.join(relative));
                let cache = eqproxy_net::Cache::load(
                    eqproxy_net::CacheSettings {
                        listener: name.clone(),
                        default_ttl: cache_cfg.default_ttl,
                        max_memory_bytes: cache_cfg.max_memory_bytes,
                        max_entry_bytes: cache_cfg.max_entry_bytes,
                        disk_dir,
                        lock_wait: std::time::Duration::from_secs(60),
                    },
                    Arc::clone(metrics),
                )
                .map_err(|why| format!("listener.{name}.cache: {why}"))?;
                resolved = resolved.with_cache(cache);
            }
            resolved = resolved.with_forwarded_headers(match listener.forwarded_headers {
                eqproxy_config::schema::ForwardedHeaders::Off => {
                    eqproxy_net::proxy::ForwardedMode::Off
                }
                eqproxy_config::schema::ForwardedHeaders::Append => {
                    eqproxy_net::proxy::ForwardedMode::Append
                }
                eqproxy_config::schema::ForwardedHeaders::Replace => {
                    eqproxy_net::proxy::ForwardedMode::Replace
                }
            });
            if !listener.real_ip_cidrs.is_empty() {
                let trusted = eqproxy_core::expectation::IpAllowlist::parse(&listener.real_ip_cidrs)
                    .map_err(|why| format!("listener.{name}.real_ip_cidrs: {why}"))?;
                let header = listener
                    .real_ip_header
                    .clone()
                    .unwrap_or_else(|| "X-Forwarded-For".to_owned());
                resolved = resolved.with_real_ip(eqproxy_net::proxy::RealIpPolicy {
                    header,
                    trusted,
                    recursive: listener.real_ip_recursive,
                });
            }
            // Response compression (B-N6/H6): validated here so the runtime
            // receives exactly the grammar the gate accepted.
            if listener.compression.gzip || listener.compression.brotli {
                let settings = eqproxy_net::compression::ResolvedCompression::new(
                    listener.compression.gzip,
                    listener.compression.brotli,
                    listener.compression.level,
                    listener.compression.brotli_quality,
                    listener.compression.min_size,
                    &listener.compression.types,
                )
                .map_err(|why| format!("listener.{name}.compression: {why}"))?;
                resolved = resolved.with_compression(settings);
            }
            if let Some(local) = &listener.local_response {
                resolved = resolved.with_local_response(eqproxy_net::proxy::LocalResponse {
                    status: local.status,
                    content_type: local.content_type.clone(),
                    body: local.body.clone(),
                });
            }
            // Custom error pages (B-H15/B-E18/B-N14): loaded here so a bad
            // file rejects the snapshot instead of failing per request.
            if !listener.error_pages.is_empty() {
                let pages = load_error_pages(&listener.error_pages, base_dir, name)?;
                resolved = resolved.with_error_pages(pages);
            }
            if let Some(server_tls) = &listener.tls {
                // mTLS (A15): optional client CA = mutual TLS enforced.
                let client_ca = server_tls
                    .client_ca
                    .as_deref()
                    .map(|ca| read_pem(base_dir, &format!("listener.{name}.tls.client_ca"), ca))
                    .transpose()?;
                let kx = kx_policy(
                    server_tls.pqc,
                    server_tls.groups.as_deref(),
                    &format!("listener.{name}.tls"),
                )?;
                let acceptor = if let Some(reference) = &server_tls.acme {
                    let sets = reference.sets();
                    let first = *sets
                        .first()
                        .ok_or_else(|| format!("listener.{name}.tls.acme: empty set list"))?;
                    let set_cfg = config
                        .acme
                        .as_ref()
                        .and_then(|acme| acme.sets.get(first))
                        .ok_or_else(|| format!("listener.{name}.tls.acme: unknown set {first}"))?;
                    let (resolver, leaf) = if let Some(runtime) = acme {
                        let resolver: Arc<dyn weirdnet_tls::rustls::server::ResolvesServerCert> =
                            if sets.len() == 1 {
                                runtime.resolver(first).map(|r| {
                                    r as Arc<dyn weirdnet_tls::rustls::server::ResolvesServerCert>
                                })
                            } else {
                                runtime.multi_resolver(&sets)
                            }
                            .ok_or_else(|| {
                                format!(
                                    "listener.{name}.tls.acme: ACME manager for {first} is missing"
                                )
                            })?;
                        let leaf = if sets.len() == 1 {
                            runtime.leaf_fingerprint(first)
                        } else {
                            runtime.multi_leaf_fingerprint(&sets)
                        }
                        .ok_or_else(|| {
                            format!("listener.{name}.tls.acme: no leaf reporter for {first}")
                        })?;
                        (resolver, leaf)
                    } else {
                        // `validate`/`explain` never starts a listener: a
                        // throwaway self-signed resolver keeps resolution
                        // offline and is never served.
                        let resolver: Arc<dyn weirdnet_tls::rustls::server::ResolvesServerCert> =
                            Arc::new(
                                weirdnet_tls::Resolver::with_self_signed(&set_cfg.names)
                                    .map_err(|e| {
                                        format!("listener.{name}.tls.acme bootstrap: {e}")
                                    })?,
                            );
                        let leaf: Arc<dyn Fn() -> String + Send + Sync> =
                            Arc::new(|| "sha256:bootstrap".to_owned());
                        (resolver, leaf)
                    };
                    let mut alpn = server_tls.alpn.clone();
                    if set_cfg.challenge == eqproxy_config::schema::AcmeChallenge::TlsAlpn01
                        && !alpn.iter().any(|proto| proto == "acme-tls/1")
                    {
                        alpn.push("acme-tls/1".to_owned());
                    }
                    tls::server_config_with_resolver(
                        resolver,
                        leaf,
                        client_ca.as_deref(),
                        &alpn,
                        tls_version(server_tls.min_version),
                        server_tls.max_version.map(tls_version),
                        &kx,
                        format!("{name}:{}", sets.join(",")).as_bytes(),
                    )
                    .map_err(|e| format!("listener.{name}.tls.acme: {e}"))?
                } else {
                    let cert = read_pem(
                        base_dir,
                        &format!("listener.{name}.tls.cert"),
                        &server_tls.cert,
                    )?;
                    let key = read_pem(
                        base_dir,
                        &format!("listener.{name}.tls.key"),
                        &server_tls.key,
                    )?;
                    // SNI certificates (B-I2/B-H10/B-E9): each entry carries its
                    // own chain and key; the pair above stays the default.
                    let mut sni = Vec::with_capacity(server_tls.certs.len());
                    for (index, entry) in server_tls.certs.iter().enumerate() {
                        let cert_pem = read_pem(
                            base_dir,
                            &format!("listener.{name}.tls.certs[{index}].cert"),
                            &entry.cert,
                        )?;
                        let key_pem = read_pem(
                            base_dir,
                            &format!("listener.{name}.tls.certs[{index}].key"),
                            &entry.key,
                        )?;
                        sni.push(tls::SniCertPem {
                            names: entry.names.clone(),
                            cert_chain_pem: cert_pem,
                            key_pem,
                        });
                    }
                    tls::server_config_with_policy(
                        &cert,
                        &key,
                        &sni,
                        client_ca.as_deref(),
                        &server_tls.alpn,
                        tls_version(server_tls.min_version),
                        server_tls.max_version.map(tls_version),
                        &kx,
                    )
                    .map_err(|e| format!("listener.{name}.tls: {e}"))?
                };
                resolved = resolved.with_server_tls(acceptor);
            }
            if listener.mode == eqproxy_config::schema::ListenerMode::Http
                && let Some(board) = acme.and_then(crate::acme::AcmeRuntime::board)
            {
                resolved = resolved.with_acme_http01(board);
            }
            // HTTP/3 (B-H2): the UDP endpoint is opened by the dataplane on
            // the same address; validation already required TLS and http.
            resolved = resolved.with_quic(listener.quic);
            // One process-wide sink, attached to every listener (ADR-0020).
            if let Some(log) = access {
                resolved = resolved.with_access(Arc::clone(log));
            }
            Ok(resolved)
        })
        .collect::<Result<Vec<_>, String>>()?;
    Ok((listeners, backends.into_values().collect()))
}

fn tls_version(version: eqproxy_config::schema::TlsVersion) -> TlsVersion {
    match version {
        eqproxy_config::schema::TlsVersion::V1_2 => TlsVersion::V1_2,
        eqproxy_config::schema::TlsVersion::V1_3 => TlsVersion::V1_3,
    }
}

/// Resolves a validated `tls.pqc`/`tls.groups` pair into the dataplane policy.
///
/// The configuration gate already rejected unknown names and incoherent
/// lists; this repeats the check because the resolver is also the runtime
/// guard for a value that bypassed the gate (admin API, future caller) and
/// names the exact field in the error.
fn kx_policy(
    pqc: eqproxy_config::schema::PqcMode,
    groups: Option<&[String]>,
    field: &str,
) -> Result<KxPolicy, String> {
    use eqproxy_core::tls_policy::{KxGroupName, PqMode};

    let mode = match pqc {
        eqproxy_config::schema::PqcMode::Off => PqMode::Off,
        eqproxy_config::schema::PqcMode::Prefer => PqMode::Prefer,
        eqproxy_config::schema::PqcMode::Require => PqMode::Require,
    };
    let groups = groups
        .map(|names| {
            names
                .iter()
                .map(|name| {
                    KxGroupName::parse(name).map_err(|why| format!("{field}.groups: {why}"))
                })
                .collect::<Result<Vec<_>, String>>()
        })
        .transpose()?;
    let policy = KxPolicy::new(mode, groups);
    policy.validate().map_err(|why| format!("{field}: {why}"))?;
    Ok(policy)
}

/// Reads a PEM (cert, key or CA) with an actionable error when missing.
fn read_pem(base_dir: &Path, field: &str, path: &str) -> Result<Vec<u8>, String> {
    let full = base_dir.join(path);
    std::fs::read(&full).map_err(|e| {
        format!(
            "{field} \"{path}\": could not read {} — {e}",
            full.display()
        )
    })
}

/// Loads and resolves the custom error pages of one listener (ADR-0045).
///
/// Every failure becomes a configuration error here — a missing file, a
/// payload over the bound, a `raw` file that is not a complete response —
/// so the snapshot is rejected at load instead of failing per request.
fn load_error_pages(
    pages: &[eqproxy_config::schema::ErrorPageConfig],
    base_dir: &Path,
    listener: &str,
) -> Result<eqproxy_net::ErrorPages, String> {
    use eqproxy_config::schema::{ErrorPageFormat, MAX_ERROR_PAGE_BYTES};

    let mut resolved = Vec::with_capacity(pages.len());
    for (index, page) in pages.iter().enumerate() {
        let at = format!("listener.{listener}.error_pages[{index}]");
        let (status, content_type, body, location, headers) = match (
            &page.file,
            &page.body,
            &page.location,
        ) {
            (None, None, Some(location)) => {
                if page.format == ErrorPageFormat::Raw {
                    return Err(format!(
                        "{at}: format = \"raw\" cannot be a redirect (the file carries a status line)"
                    ));
                }
                (
                    Some(page.status.unwrap_or(302)),
                    page.content_type.clone(),
                    Vec::new(),
                    Some(location.clone()),
                    Vec::new(),
                )
            }
            (Some(file), None, None) => {
                let full = base_dir.join(file);
                let bytes = std::fs::read(&full).map_err(|err| {
                    format!(
                        "{at}.file \"{file}\": could not read {} — {err}",
                        full.display()
                    )
                })?;
                // The bound applies to both formats: a raw file carries a head
                // plus body, and reading an unbounded file here would defeat
                // the limit validation enforces for an inline `body`.
                if bytes.len() > MAX_ERROR_PAGE_BYTES {
                    return Err(format!(
                        "{at}.file \"{file}\": {} bytes (maximum {MAX_ERROR_PAGE_BYTES})",
                        bytes.len()
                    ));
                }
                if bytes.is_empty() {
                    return Err(format!(
                        "{at}.file \"{file}\": the file is empty and would serve a blank page"
                    ));
                }
                if page.format == ErrorPageFormat::Raw {
                    let raw = eqproxy_config::error_page::parse_raw_error_page(&bytes)
                        .map_err(|why| format!("{at}.file \"{file}\": {why}"))?;
                    if !page.codes.contains(&raw.status) {
                        return Err(format!(
                            "{at}.file \"{file}\": the status line answers {}, but codes = {:?} does not include it",
                            raw.status, page.codes
                        ));
                    }
                    (
                        Some(raw.status),
                        raw.content_type
                            .unwrap_or_else(|| page.content_type.clone()),
                        raw.body,
                        None,
                        raw.headers,
                    )
                } else {
                    (
                        page.status,
                        page.content_type.clone(),
                        bytes,
                        None,
                        Vec::new(),
                    )
                }
            }
            (None, Some(body), None) => (
                page.status,
                page.content_type.clone(),
                body.clone().into_bytes(),
                None,
                Vec::new(),
            ),
            (None, None, None) => {
                return Err(format!(
                    "{at}: an error page needs a file, a body or a location"
                ));
            }
            _ => {
                return Err(format!(
                    "{at}: location, file and body are mutually exclusive"
                ));
            }
        };
        resolved.push(eqproxy_net::ErrorPage {
            codes: page.codes.clone(),
            status,
            content_type,
            headers,
            body: body.into(),
            location,
            intercept: page.intercept,
        });
    }
    Ok(eqproxy_net::ErrorPages::from_pages(resolved))
}

#[allow(clippy::too_many_lines)]
async fn run(path: PathBuf, metrics_interval: String, max_sections: usize) -> u8 {
    let startup_started = std::time::Instant::now();
    let interval = match eqproxy_config::duration::parse(&metrics_interval) {
        Ok(value) if !value.is_zero() => value,
        _ => {
            eprintln!(
                "error: --metrics-interval \"{metrics_interval}\" is not a valid duration; example: 30s"
            );
            return 1;
        }
    };

    let (source, config, result) = match load_and_check_with_source(&path, max_sections) {
        Ok(loaded) => loaded,
        Err(err) => {
            eprintln!("{err}");
            return 1;
        }
    };
    let startup_config_hash = tls::sha256_hex(source.as_bytes());
    let prepared = match gate(config, result, &source, &path, GateMode::Serve).await {
        Ok(prepared) => prepared,
        Err(code) => return code,
    };
    let Prepared {
        config,
        listeners,
        admin: admin_cfg,
        serve,
    } = prepared;
    let Some(serve) = serve else {
        eprintln!("error: internal error: the serving gate returned no serving state");
        return 1;
    };
    let ServePrepared {
        metrics,
        acme,
        modes,
        live_backends,
        access,
        access_handle,
    } = serve;
    // D-05: one tracker shared by the admin plane (status) and the single
    // configuration task (every apply, reload or SIGHUP records exactly once).
    let apply_state = Arc::new(eqproxy_net::ApplyTracker::new(Arc::clone(&metrics)));

    // The shutdown and reload signals are armed before any listener is bound
    // or announced. `tokio::signal::unix::signal` installs the OS handler when
    // it is called, so a SIGINT, SIGTERM or SIGHUP arriving the instant the
    // first socket is ready finds the handler instead of the default action,
    // which terminates the process without a clean shutdown or a reload.
    let (handle, signal) = shutdown::channel();
    // One queue for every configuration mutation (ADR-0019): the admin API
    // and SIGHUP both land here, so the revision check and the swap it
    // authorizes are serialized in a single consumer.
    let (apply_tx, apply_rx) = tokio::sync::mpsc::channel::<ApplyMessage>(8);

    #[cfg(unix)]
    {
        let mut interrupt =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()) {
                Ok(interrupt) => interrupt,
                Err(err) => {
                    eprintln!("ERROR SIGINT handler unavailable: {err}");
                    return 1;
                }
            };
        // SIGTERM is the default `docker stop` signal, so it must drain and
        // report the final metrics exactly like Ctrl-C; without this handler
        // the process dies with 143 and the profiler never writes its dump.
        let mut terminate =
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(terminate) => terminate,
                Err(err) => {
                    eprintln!("ERROR SIGTERM handler unavailable: {err}");
                    return 1;
                }
            };
        let signal_handle = handle.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = interrupt.recv() => {}
                _ = terminate.recv() => {}
            }
            eprintln!("INFO shutdown signal received; draining connections");
            signal_handle.trigger();
        });

        // SIGHUP → hot config reload (S-CFG-01, unix). The signal does not
        // touch the dataplane directly: it asks the same single configuration
        // task that serves the API, which re-reads the file, validates it and
        // swaps (or rejects) as one serialized generation. A reload that
        // arrives before the applier starts waits in the bounded queue.
        let mut hup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
            Ok(hup) => hup,
            Err(err) => {
                eprintln!("ERROR SIGHUP handler unavailable: {err}");
                return 1;
            }
        };
        let hup_apply = apply_tx.clone();
        tokio::spawn(async move {
            while hup.recv().await.is_some() {
                let (reply, answer) = tokio::sync::oneshot::channel();
                if hup_apply
                    .send(ApplyMessage {
                        change: ConfigChange::Reload,
                        if_match: None,
                        reply,
                        origin: ApplyOrigin::Sighup,
                    })
                    .await
                    .is_err()
                {
                    break;
                }
                // The task logs validation rejections; the swap outcome is
                // logged by the dataplane when it commits or refuses.
                let _ = answer.await;
            }
        });
    }
    #[cfg(not(unix))]
    {
        let signal_handle = handle.clone();
        tokio::spawn(async move {
            if tokio::signal::ctrl_c().await.is_ok() {
                eprintln!("INFO shutdown signal received; draining connections");
                signal_handle.trigger();
            }
        });
    }

    // The bind consumes the listeners: keep the serving cache instances,
    // so the API reports what is actually stored (H1 visibility).
    let live_caches: Vec<Arc<eqproxy_net::Cache>> = listeners
        .iter()
        .filter_map(|listener| listener.cache.clone())
        .collect();
    let bound = match bind(listeners, Arc::clone(&metrics)).await {
        Ok(bound) => bound,
        Err(err) => {
            eprintln!("error: {err}");
            return 1;
        }
    };
    for (name, addr) in bound.local_addrs() {
        eprintln!("INFO listener {name} listening on {addr}");
    }
    if let Some(runtime) = &acme {
        runtime.spawn();
        #[cfg(unix)]
        {
            let runtime = Arc::clone(runtime);
            if let Ok(mut usr1) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::user_defined1())
            {
                tokio::spawn(async move {
                    while usr1.recv().await.is_some() {
                        eprintln!("INFO ACME: SIGUSR1 received; asking for an immediate renewal");
                        runtime.trigger_renewal();
                    }
                });
            }
        }
    }
    // What the acceptors are serving now: the baseline a renewal reports
    // against (D7), read from the dataplane and never from the config files.
    let certificates: BTreeMap<String, String> = bound
        .certificates()
        .into_iter()
        .map(|fact| (fact.listener, fact.fingerprint))
        .collect();
    let topology = Arc::new(RwLock::new(admin_topology(
        &config,
        &bound.local_addrs(),
        live_backends,
        live_caches,
        "v1".to_owned(),
        &certificates,
    )));
    // Bind the admin plane only after the dataplane is open, and fail the
    // process when it cannot open: a configured plane that silently downgrades
    // is worse than not starting. Dropping `bound` on this path closes the
    // dataplane sockets, so startup stays all-or-nothing.
    let admin = match admin_cfg {
        Some(cfg) => {
            let writable = cfg.write_token.is_some();
            let panel_on = cfg.panel;
            let panel = panel_on.then(|| Arc::new(eqproxy_net::Panel::new()));
            let state = Arc::new(AdminState {
                version: env!("CARGO_PKG_VERSION"),
                started: std::time::Instant::now(),
                topology: Arc::clone(&topology),
                modes: Arc::clone(&modes),
                metrics: Arc::clone(&metrics),
                // Without a write token the plane stays read-only; the sender
                // exists so a later-generated token cannot be implied.
                apply: writable.then(|| apply_tx.clone()),
                // D-05: the tracker the applier records every attempt into.
                apply_state: Some(Arc::clone(&apply_state)),
                panel,
            });
            match eqproxy_net::admin::bind(cfg, state).await {
                Ok(handle) => {
                    eprintln!(
                        "INFO admin listening on {} (routes: /api/v1/status, /metrics{}{})",
                        handle.endpoint(),
                        if writable {
                            ", PUT /api/v1/backends/{name}, PUT /api/v1/listeners/{name}, \
                             PUT /api/v1/backends/{backend}/servers/{target}/state, \
                             POST /api/v1/certificates/reload"
                        } else {
                            " (read-only)"
                        },
                        if panel_on { ", panel /panel" } else { "" }
                    );
                    Some(handle)
                }
                Err(err) => {
                    eprintln!("error: admin plane cannot bind: {err}");
                    return 1;
                }
            }
        }
        None => None,
    };
    // O-08: the startup load is the first audit record (origin `startup`),
    // recorded once the dataplane and admin plane are bound and serving.
    let startup_duration_ms =
        u64::try_from(startup_started.elapsed().as_millis()).unwrap_or(u64::MAX);
    apply_state.record_audit(
        ApplyOrigin::Startup,
        "startup",
        Some(&startup_config_hash),
        ApplyResult::Ok,
        "v1",
        startup_duration_ms,
    );
    let (reload_tx, reload_rx) = tokio::sync::mpsc::channel(4);
    let grace = config.shutdown_grace;
    let applier = tokio::spawn(
        ConfigApplier {
            path: path.clone(),
            config,
            revision: 1,
            max_sections,
            modes: Arc::clone(&modes),
            topology: Arc::clone(&topology),
            reloads: reload_tx,
            metrics: Arc::clone(&metrics),
            apply_state: Arc::clone(&apply_state),
            acme: acme.clone(),
            access: access.clone(),
            admin_unix: admin
                .as_ref()
                .and_then(|handle| handle.unix_policy().cloned()),
            certificates,
        }
        .run(apply_rx, signal.clone()),
    );

    // Metrics reporter: exits on the shutdown signal.
    let reporter_metrics = Arc::clone(&metrics);
    let mut reporter_signal = signal.clone();
    let reporter = tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        loop {
            tokio::select! {
                _ = tick.tick() => eprintln!("METRICS {}", reporter_metrics.snapshot()),
                _ = reporter_signal.wait() => break,
            }
        }
    });

    #[cfg(not(unix))]
    let _ = apply_tx;

    let serve_result = bound.serve_with_reloads(signal, grace, reload_rx).await;
    let _ = applier.await;
    // The dataplane and the applier hold the last clones: drop ours, then
    // flush what the writer still has (ADR-0020).
    drop(access);
    if let Some(handle) = access_handle {
        handle.shutdown().await;
    }
    if let Some(admin) = admin {
        admin.shutdown().await;
    }
    let _ = reporter.await;
    eprintln!("METRICS {} (final)", metrics.snapshot());
    match serve_result {
        Ok(()) => {
            eprintln!("shutdown complete");
            0
        }
        Err(err) => {
            eprintln!("error: {err}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::time::Duration;

    fn two_server_listener() -> (Config, ResolvedListener) {
        let mut backend = BTreeMap::new();
        backend.insert(
            "api".to_owned(),
            eqproxy_config::schema::BackendConfig {
                servers: Some(vec![
                    eqproxy_config::schema::ServerConfig {
                        addr: "127.0.0.1:9000".to_owned(),
                        weight: 3,
                        backup: false,
                        priority: 0,
                        maxconn: 0,
                        source: None,
                    },
                    eqproxy_config::schema::ServerConfig {
                        addr: "127.0.0.1:9001".to_owned(),
                        weight: 1,
                        backup: false,
                        priority: 0,
                        maxconn: 0,
                        source: None,
                    },
                ]),
                ..eqproxy_config::schema::BackendConfig::default()
            },
        );
        let config = Config {
            acme: None,
            schema_version: 1,
            listener: BTreeMap::new(),
            backend,
            maps: BTreeMap::new(),
            shutdown_grace: Duration::from_secs(10),
            metrics: eqproxy_config::schema::MetricsConfig::default(),
            admin: None,
            access_log: None,
        };
        let backend = Arc::new(ResolvedBackend::new(
            "api",
            vec![
                ResolvedServer {
                    addr: eqproxy_net::ServerAddr::Ip("127.0.0.1:9000".parse().expect("addr")),
                    source: None,
                    weight: 3,
                    backup: false,
                    priority: 0,
                    maxconn: 0,
                },
                ResolvedServer {
                    addr: eqproxy_net::ServerAddr::Ip("127.0.0.1:9001".parse().expect("addr")),
                    source: None,
                    weight: 1,
                    backup: false,
                    priority: 0,
                    maxconn: 0,
                },
            ],
            3,
            2,
        ));
        let listener = ResolvedListener::new(
            "web",
            "127.0.0.1:8080".parse().expect("addr"),
            "api",
            "127.0.0.1:9000".parse::<SocketAddr>().expect("addr"),
            ProxyMode::Http,
            1024,
            Duration::from_secs(5),
            Duration::from_secs(60),
            Duration::from_secs(5),
            Duration::from_secs(30),
        )
        .with_backend(backend);
        (config, listener)
    }

    #[test]
    fn select_listener_prefers_the_only_one() {
        let (_, listener) = two_server_listener();
        let all = [listener];
        assert_eq!(select_listener(&all, None).expect("one").name, "web");
        assert_eq!(
            select_listener(&all, Some("web")).expect("named").name,
            "web"
        );
    }

    #[test]
    fn select_listener_errors_name_candidates() {
        let (_, first) = two_server_listener();
        let (_, second) = two_server_listener();
        let all = [first, second];
        let err = select_listener(&all, None).expect_err("ambiguous");
        assert!(err.contains("--listener"), "error: {err}");
        let err = select_listener(&all, Some("nope")).expect_err("unknown");
        assert!(err.contains("unknown listener"), "error: {err}");
    }

    fn parse_config(source: &str) -> Config {
        eqproxy_config::parse_str(source, Path::new("test.toml")).expect("test config")
    }

    const CLIENT_IP: std::net::IpAddr = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);

    /// Renders the explain report of a test listener against an unlocated
    /// source (no `SourceMap` positions), so unit tests pin the text fields
    /// without depending on a TOML file.
    fn render_explain(
        config: &Config,
        listener: &ResolvedListener,
        method: &str,
        host: &str,
        path: &str,
        headers: &[(String, String)],
    ) -> String {
        let source_map = SourceMap::new("");
        let file = Path::new("test.toml");
        let model = explain_model(
            config,
            listener,
            &source_map,
            file,
            method,
            host,
            path,
            headers,
            CLIENT_IP,
        );
        explain_report(&model)
    }

    #[test]
    fn diff_report_is_empty_for_identical_configs() {
        let source = "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nbackend = \"api\"\n[backend.api]\nserver = \"127.0.0.1:9000\"\n";
        let report = diff_report(&parse_config(source), &parse_config(source));
        assert_eq!(report, "no differences");
    }

    #[test]
    fn diff_report_names_changed_weight_and_added_listener() {
        let left = parse_config(
            "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nbackend = \"api\"\n[backend.api]\nservers = [{ addr = \"127.0.0.1:9000\", weight = 3 }]\n",
        );
        let right = parse_config(
            "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nbackend = \"api\"\n[listener.extra]\nlisten = \"127.0.0.1:8081\"\nbackend = \"api\"\n[backend.api]\nservers = [{ addr = \"127.0.0.1:9000\", weight = 1 }]\n",
        );
        let report = diff_report(&left, &right);
        for expected in [
            "2 difference(s):",
            "+ listener \"extra\" (only in right)",
            "~ backend \"api\" servers: [127.0.0.1:9000(3)] -> [127.0.0.1:9000(1)]",
        ] {
            assert!(
                report.contains(expected),
                "missing {expected:?} in:\n{report}"
            );
        }
    }

    #[test]
    fn diff_report_names_a_server_turning_backup() {
        let left = parse_config(
            "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nbackend = \"api\"\n[backend.api]\nservers = [{ addr = \"127.0.0.1:9000\" }]\n",
        );
        let right = parse_config(
            "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nbackend = \"api\"\n[backend.api]\nservers = [{ addr = \"127.0.0.1:9000\", backup = true }]\n",
        );
        let report = diff_report(&left, &right);
        assert!(
            report.contains(
                "~ backend \"api\" servers: [127.0.0.1:9000(1)] -> [127.0.0.1:9000(1,backup)]"
            ),
            "missing the backup transition in:\n{report}"
        );
    }

    #[test]
    fn diff_report_names_a_priority_change() {
        let left = parse_config(
            "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nbackend = \"api\"\n[backend.api]\nservers = [{ addr = \"127.0.0.1:9000\", backup = true }]\n",
        );
        let right = parse_config(
            "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nbackend = \"api\"\n[backend.api]\nservers = [{ addr = \"127.0.0.1:9000\", backup = true, priority = 10 }]\n",
        );
        let report = diff_report(&left, &right);
        assert!(
            report.contains(
                "~ backend \"api\" servers: [127.0.0.1:9000(1,backup)] -> [127.0.0.1:9000(1,backup,10)]"
            ),
            "missing the priority transition in:\n{report}"
        );
    }

    #[test]
    fn diff_report_names_an_all_backups_change() {
        let left = parse_config(
            "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nbackend = \"api\"\n[backend.api]\nservers = [{ addr = \"127.0.0.1:9000\", backup = true }, { addr = \"127.0.0.1:9001\", backup = true }]\n",
        );
        let right = parse_config(
            "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nbackend = \"api\"\n[backend.api]\nall_backups = true\nservers = [{ addr = \"127.0.0.1:9000\", backup = true }, { addr = \"127.0.0.1:9001\", backup = true }]\n",
        );
        let report = diff_report(&left, &right);
        assert!(
            report.contains("~ backend \"api\" all_backups: false -> true"),
            "missing the all_backups transition in:\n{report}"
        );
    }

    #[test]
    fn explain_report_golden_is_stable_with_locations() {
        // Golden output: changing any field or source line ordering breaks
        // this test on purpose (D-01: stable, located explain output).
        let source = "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nmode = \"http\"\nbackend = \"fallback\"\n[[listener.web.rules]]\nname = \"api\"\npath_prefix = \"/api/\"\nuse_backend = \"api\"\n[[listener.web.rules]]\nname = \"shop\"\nhost = \"shop.example.com\"\nuse_backend = \"web\"\n[[listener.web.rules]]\nname = \"after\"\nhost = \"shop.example.com\"\nuse_backend = \"api\"\n[backend.web]\nserver = \"127.0.0.1:9000\"\n[backend.api]\nserver = \"127.0.0.1:9001\"\n[backend.fallback]\nserver = \"127.0.0.1:9002\"\n";
        let config = parse_config(source);
        let source_map = SourceMap::new(source);
        let file = Path::new("/tmp/golden/eqproxy.toml");
        let listeners = resolve(&config, base_dir(file)).expect("resolve golden config");
        let listener = select_listener(&listeners, Some("web")).expect("listener web");
        let model = explain_model(
            &config,
            listener,
            &source_map,
            file,
            "GET",
            "shop.example.com",
            "/",
            &[],
            CLIENT_IP,
        );
        let expected = concat!(
            "simulation: true (no requests issued, no state changed)\n",
            "request: GET / host=shop.example.com\n",
            "listener \"web\": listen=127.0.0.1:8080 mode=http maxconn=1024 tls=no\n",
            "rules: 3 (first match wins)\n",
            "rule[0] \"api\": no match (path: expected prefix \"/api/\", got \"/\") [source: /tmp/golden/eqproxy.toml:6:1]\n",
            "rule[1] \"shop\": match -> use_backend \"web\" [source: /tmp/golden/eqproxy.toml:10:1]\n",
            "rule[2] \"after\": not evaluated (first match wins) [source: /tmp/golden/eqproxy.toml:14:1]\n",
            "route_decision: first matching rule -> use_backend \"web\" (rule \"shop\" at /tmp/golden/eqproxy.toml:10:1)\n",
            "backend \"web\": balance=roundrobin servers=1 tls=no proxy_protocol=none health_check=none affinity=none source=/tmp/golden/eqproxy.toml:18:1\n",
            "timeouts: connect=5s idle=60s client_header=5s server_header=30s max_stream=0ns\n",
            "timeout_on_fire: connect=502 after 5s; client_header=408(first exchange)/close after 5s; server_header=504 after 30s; idle=close after 60s\n",
            "queue: none (no server up -> 503 immediately)\n",
            "retries: none (one dial per exchange)\n",
            "server 127.0.0.1:9000 weight=1 state=UP(initial)\n",
            "decision: server 127.0.0.1:9000 reason=\"first weighted round-robin pick on a throwaway balancer (simulation)\"\n",
        );
        assert_eq!(explain_report(&model), expected);
    }

    #[test]
    fn explain_report_golden_fallback_states_the_default_backend_location() {
        let source = "schema_version = 1\n[listener.web]\nlisten = \"127.0.0.1:8080\"\nmode = \"http\"\nbackend = \"fallback\"\n[[listener.web.rules]]\nname = \"shop\"\nhost = \"shop.example.com\"\nuse_backend = \"web\"\n[backend.web]\nserver = \"127.0.0.1:9000\"\n[backend.fallback]\nserver = \"127.0.0.1:9002\"\n";
        let config = parse_config(source);
        let source_map = SourceMap::new(source);
        let file = Path::new("/tmp/golden/eqproxy.toml");
        let listeners = resolve(&config, base_dir(file)).expect("resolve golden config");
        let listener = select_listener(&listeners, Some("web")).expect("listener web");
        let model = explain_model(
            &config,
            listener,
            &source_map,
            file,
            "GET",
            "other.example.com",
            "/x",
            &[],
            CLIENT_IP,
        );
        let report = explain_report(&model);
        for expected in [
            "rule[0] \"shop\": no match (host: expected \"shop.example.com\", got \"other.example.com\") [source: /tmp/golden/eqproxy.toml:6:1]",
            "route_decision: no rule matched -> default backend \"fallback\" (backend \"fallback\" at /tmp/golden/eqproxy.toml:12:1)",
            "backend \"fallback\": balance=roundrobin servers=1 tls=no proxy_protocol=none health_check=none affinity=none source=/tmp/golden/eqproxy.toml:12:1",
        ] {
            assert!(
                report.contains(expected),
                "missing {expected:?} in:\n{report}"
            );
        }
    }

    #[test]
    fn plan_report_inventories_listeners_backends_and_servers() {
        let (config, listener) = two_server_listener();
        let report = plan_report(&config, &[listener]);
        for expected in [
            "plan: 1 listener(s), 1 backend(s) — nothing started (dry run)",
            "listener \"web\": bind 127.0.0.1:8080 mode=http maxconn=1024 tls=no backend=\"api\"",
            "backend \"api\": servers=2 tls=no proxy_protocol=none health_check=none",
            "server 127.0.0.1:9000 weight=3",
            "server 127.0.0.1:9001 weight=1",
        ] {
            assert!(
                report.contains(expected),
                "missing {expected:?} in:\n{report}"
            );
        }
    }

    #[test]
    fn explain_report_labels_simulation_and_decision() {
        let (config, listener) = two_server_listener();
        let report = render_explain(&config, &listener, "GET", "example.com", "/a", &[]);
        for expected in [
            "simulation: true",
            "request: GET /a host=example.com",
            "listener \"web\": listen=127.0.0.1:8080 mode=http",
            "backend \"api\": balance=roundrobin servers=2",
            "server 127.0.0.1:9000 weight=3 state=UP(initial)",
            "decision: server 127.0.0.1:9000",
        ] {
            assert!(
                report.contains(expected),
                "missing {expected:?} in:\n{report}"
            );
        }
    }

    #[test]
    fn explain_report_shows_leastconn_and_slow_start() {
        let (mut config, listener) = two_server_listener();
        let backend = config.backend.get_mut("api").expect("backend api");
        backend.balance = eqproxy_config::schema::BalanceAlgorithm::LeastConn;
        backend.slow_start = Duration::from_secs(30);
        let report = render_explain(&config, &listener, "GET", "example.com", "/a", &[]);
        for expected in [
            "backend \"api\": balance=leastconn servers=2",
            "slow_start=30s",
            "decision: server 127.0.0.1:9000",
            "least-connections pick",
        ] {
            assert!(
                report.contains(expected),
                "missing {expected:?} in:\n{report}"
            );
        }
    }

    #[test]
    fn explain_report_details_what_each_timeout_fires() {
        use eqproxy_net::proxy::{LocalResponse, QueueSettings, RetryPolicy, WaitQueue};

        let (config, mut listener) = two_server_listener();
        let backend =
            Arc::get_mut(listener.backend.as_mut().expect("backend")).expect("unique backend");
        backend.queue = Some(WaitQueue::new(QueueSettings {
            maxqueue: 8,
            timeout: Duration::from_millis(500),
        }));
        backend.retries = RetryPolicy {
            max: 1,
            non_idempotent: false,
        };
        let listener = listener.with_local_response(LocalResponse {
            status: 503,
            content_type: "text/plain".to_owned(),
            body: "back soon".to_owned(),
        });
        let report = render_explain(&config, &listener, "GET", "example.com", "/a", &[]);
        for expected in [
            "timeouts: connect=5s idle=60s client_header=5s server_header=30s",
            "timeout_on_fire: connect=502 after 5s; client_header=408(first exchange)/close after 5s; server_header=504 after 30s; idle=close after 60s",
            "queue: maxqueue=8 timeout=500ms (full->503; expired->503)",
            "retries: max=1 scope=idempotent-only (connect-phase only; failed server excluded)",
            "local_response: status=503 content_type=\"text/plain\" body_bytes=9 (no-server class)",
        ] {
            assert!(
                report.contains(expected),
                "missing {expected:?} in:\n{report}"
            );
        }
    }

    #[test]
    fn history_names_sequence_and_sort() {
        assert_eq!(next_history_name(&[], 7), "0001-7.toml");
        let entries = vec!["0001-9.toml".to_owned(), "0009-1.toml".to_owned()];
        assert_eq!(next_history_name(&entries, 3), "0010-3.toml");
        // Non-conforming names never reset the sequence.
        let entries = vec!["scratch.toml".to_owned(), "0002-0.toml".to_owned()];
        assert_eq!(next_history_name(&entries, 0), "0003-0.toml");
    }

    #[test]
    fn history_header_round_trips_origin_and_body() {
        let raw = [
            history_header(Path::new("/etc/eqproxy"), 42).into_bytes(),
            b"schema_version = 1\n".to_vec(),
        ]
        .concat();
        assert_eq!(history_origin(&raw), Some(PathBuf::from("/etc/eqproxy")));
        assert_eq!(history_body(&raw), b"schema_version = 1\n");
        // Entries without a header resolve against the history dir.
        assert_eq!(history_origin(b"schema_version = 1\n"), None);
        assert_eq!(
            history_body(b"schema_version = 1\n"),
            b"schema_version = 1\n"
        );
    }

    #[test]
    fn atomic_write_replaces_whole_content() {
        let target = std::env::temp_dir().join(format!(
            "eqproxy-atomic-{}-{}.toml",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::write(&target, b"old").expect("seed");
        atomic_write(&target, b"new").expect("replace");
        assert_eq!(std::fs::read(&target).expect("read"), b"new");
        std::fs::remove_file(&target).expect("cleanup");
    }

    #[test]
    fn fd_needed_matches_the_spec_budget() {
        assert_eq!(fd_needed(&[]), 0);
        // (2*1024 + 1 listener) * 11/10 = 2253.
        let (_, listener) = two_server_listener();
        assert_eq!(fd_needed(&[listener]), 2253);
    }

    #[test]
    fn doctor_report_counts_and_verdict() {
        let mut report = DoctorReport::new("test".to_owned());
        report.ok("bind 127.0.0.1:0".to_owned());
        report.warn("fds tight".to_owned());
        let shown = report.to_string();
        assert!(
            shown.contains("doctor: PASS (1 ok, 1 warn, 0 err)"),
            "{shown}"
        );
        assert_eq!(report.exit_code(), 0);
        report.err("bind 127.0.0.1:1: permission denied".to_owned());
        let shown = report.to_string();
        assert!(
            shown.contains("doctor: FAIL (1 ok, 1 warn, 1 err)"),
            "{shown}"
        );
        assert_eq!(report.exit_code(), 1);
    }

    fn public_listener(default_status: Option<u16>) -> ResolvedListener {
        let mut listener = ResolvedListener::new(
            "web",
            "0.0.0.0:8080"
                .parse::<std::net::SocketAddr>()
                .expect("listen"),
            "api",
            "127.0.0.1:9000"
                .parse::<std::net::SocketAddr>()
                .expect("server"),
            eqproxy_net::ProxyMode::Http,
            1,
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(1),
            std::time::Duration::from_secs(1),
        );
        if let Some(status) = default_status {
            listener = listener.with_default_response(eqproxy_net::proxy::LocalResponse {
                status,
                content_type: "text/plain".to_owned(),
                body: "not found".to_owned(),
            });
        }
        listener
    }

    #[test]
    fn doctor_warns_about_a_public_catch_all() {
        let mut report = DoctorReport::new("test".to_owned());
        report.push_public_fallback(&public_listener(None));
        let shown = report.to_string();
        assert!(shown.contains("without rules"), "{shown}");
        assert!(shown.contains("misclassify"), "{shown}");
        assert!(
            shown.contains("default_response = { status = 404"),
            "{shown}"
        );
    }

    #[test]
    fn doctor_accepts_a_public_listener_with_a_404_default() {
        let mut report = DoctorReport::new("test".to_owned());
        report.push_public_fallback(&public_listener(Some(404)));
        assert!(!report.to_string().contains("without rules"));
    }

    #[test]
    fn doctor_probe_warns_only_when_the_backend_answers_200() {
        let mut report = DoctorReport::new("test".to_owned());
        report.push_backend_probe(
            "web",
            "api",
            "127.0.0.1:9000".parse().expect("addr"),
            Ok(200),
        );
        report.push_backend_probe(
            "web",
            "api",
            "127.0.0.1:9001".parse().expect("addr"),
            Ok(404),
        );
        let shown = report.to_string();
        assert!(shown.contains("answers 200 to a random path"), "{shown}");
        assert!(shown.contains("answers 404 to a random path"), "{shown}");
        assert!(shown.contains("(1 ok, 1 warn, 0 err)"), "{shown}");
    }

    #[test]
    fn http_status_reads_the_status_line() {
        assert_eq!(http_status(b"HTTP/1.1 200 OK\r\n"), Some(200));
        assert_eq!(http_status(b"HTTP/1.0 404 Not Found\r\n"), Some(404));
        assert_eq!(http_status(b"not http"), None);
        assert_eq!(http_status(b""), None);
    }

    // `push_fd` reads the soft NOFILE limit through `rlimit::getrlimit`
    // (FFI): miri has no shim for it on macOS. The test runs in every
    // normal `cargo test`; only the miri pass skips it (repo convention).
    #[cfg_attr(
        miri,
        ignore = "needs getrlimit (FFI): miri does not support foreign functions on macOS"
    )]
    #[test]
    fn doctor_fd_line_names_limit_and_formula() {
        let (_, listener) = two_server_listener();
        let mut report = DoctorReport::new("test".to_owned());
        report.push_fd(Some(&[listener]));
        let shown = report.to_string();
        assert!(shown.contains("need~2253"), "{shown}");
        assert!(
            shown.contains("fds: limit=") || shown.contains("fd limit unreadable"),
            "{shown}"
        );
        // Warnings never fail the run.
        assert_eq!(report.exit_code(), 0);
    }

    /// O-09-RSS (v0.10.5): mimalloc's `MADV_HUGEPAGE` made khugepaged inflate
    /// RSS by +2–4 MiB in 2 MiB steps without new live memory (final-tree
    /// soak failed the 5 % drift criterion at +9.006 %). The global allocator
    /// must keep the `no_thp` feature; this manifest guard catches a silent
    /// removal (the behavioural diagnostics live in
    /// docs/evidence/v0105-o09-rss/ and the 24 h soak).
    #[test]
    fn global_allocator_keeps_mimalloc_no_thp_enabled() {
        const MANIFEST: &str = include_str!("../Cargo.toml");
        assert!(
            MANIFEST.contains("mimalloc = { version = \"0.1\", default-features = false, features = [\"no_thp\"] }"),
            "mimalloc must keep features = [\"no_thp\"]: without it THP collapses inflate RSS without new live memory"
        );
    }
}
