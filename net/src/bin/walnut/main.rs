//! `walnut`: one command for the walnut-dns tools.
//!
//! - `walnut query`: look up a name through the configured nameservers
//! - `walnut zone`: load, show, notify and sign the zones in a walnut database
//! - `walnut master-key`: create the key which encrypts DNSSEC signing keys
//!
//! The DNS server is a separate binary, `walnut-server`.
#![cfg(feature = "cli")]

use std::process::ExitCode;

use tracing_subscriber::EnvFilter;

#[cfg(any(feature = "dnssec-ring", feature = "dnssec-aws-lc-rs"))]
mod dnssec;
mod query;
mod zone;

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .compact()
        .with_ansi(use_colour())
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    let command = clap::Command::new("walnut")
        .about("Tools for walnut-dns")
        .subcommand_required(true)
        .arg_required_else_help(true)
        .subcommand(query::command())
        .subcommand(zone::command());
    #[cfg(any(feature = "dnssec-ring", feature = "dnssec-aws-lc-rs"))]
    let command = command.subcommand(dnssec::master_key_command());
    let args = command.get_matches();

    let result = match args.subcommand() {
        Some(("query", matches)) => query::run(matches),
        Some(("zone", matches)) => zone::run(matches),
        #[cfg(any(feature = "dnssec-ring", feature = "dnssec-aws-lc-rs"))]
        Some(("master-key", matches)) => dnssec::create_master_key(matches),
        _ => unreachable!("a subcommand is required"),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(()) => ExitCode::FAILURE,
    }
}

/// Colour the log only for a person at a terminal: not in a file or a pipe, and not when
/// `NO_COLOR` asks for none (<https://no-color.org>).
fn use_colour() -> bool {
    use std::io::IsTerminal as _;
    std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
}
