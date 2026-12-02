use std::path::PathBuf;

use clap::{ArgAction, Args, Parser, Subcommand};

pub const DEFAULT_PORT: u16 = 9333;

#[derive(Debug, Parser)]
#[command(
    name = "cdp-mux",
    version,
    about = "Lightweight localhost Chrome DevTools Protocol (CDP) multiplexer",
    subcommand_negates_reqs = true
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Command>,

    #[command(flatten)]
    pub start: StartArgs,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Start the CDP multiplexer (default when no subcommand is given).
    Start(StartArgs),
    /// Show status of a running cdp-mux instance.
    Status(StatusArgs),
    /// Stop a running cdp-mux instance.
    Stop(StopArgs),
}

#[derive(Debug, Clone, Args)]
pub struct StartArgs {
    /// Loopback TCP port to listen on (always bound to 127.0.0.1).
    #[arg(short, long, default_value_t = DEFAULT_PORT)]
    pub port: u16,

    /// Explicit upstream Chrome/Brave CDP URL (http://... or ws://...).
    #[arg(long, value_name = "URL")]
    pub chrome: Option<String>,

    /// Bearer token mode: "auto" (default, 256-bit random token) or an explicit token value.
    #[arg(long, value_name = "auto|TOKEN", conflicts_with = "no_token")]
    pub token: Option<String>,

    /// Disable bearer token authentication (not recommended).
    #[arg(long, conflicts_with = "token")]
    pub no_token: bool,

    /// Prevent clients from stealing window/tab focus.
    #[arg(long)]
    pub no_focus: bool,

    /// Disable automatic Emulation.setFocusEmulationEnabled when --no-focus is active.
    #[arg(long)]
    pub no_focus_emulation: bool,

    /// Exclude targets whose URL matches this regex (repeatable).
    #[arg(long = "exclude-url", value_name = "REGEX", action = ArgAction::Append)]
    pub exclude_url: Vec<String>,

    /// Restrict targets to URLs matching at least one regex (repeatable).
    #[arg(long = "include-url", value_name = "REGEX", action = ArgAction::Append)]
    pub include_url: Vec<String>,

    /// Optional JSONL audit log path (records metadata only; never logs params/passwords).
    #[arg(long, value_name = "PATH")]
    pub log: Option<PathBuf>,

    /// Override runtime state file path.
    #[arg(long, value_name = "PATH")]
    pub state_file: Option<PathBuf>,

    /// Run in the foreground (default).
    #[arg(long, conflicts_with = "daemon")]
    pub foreground: bool,

    /// Start detached in the background and exit once ready.
    #[arg(
        short = 'd',
        long,
        visible_alias = "background",
        conflicts_with = "foreground"
    )]
    pub daemon: bool,
}

#[derive(Debug, Clone, Args)]
pub struct StatusArgs {
    /// Port of the cdp-mux instance to inspect.
    #[arg(short, long, default_value_t = DEFAULT_PORT)]
    pub port: u16,

    /// Override runtime state file path.
    #[arg(long, value_name = "PATH")]
    pub state_file: Option<PathBuf>,

    /// Output raw JSON status response.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone, Args)]
pub struct StopArgs {
    /// Port of the cdp-mux instance to stop.
    #[arg(short, long, default_value_t = DEFAULT_PORT)]
    pub port: u16,

    /// Override runtime state file path.
    #[arg(long, value_name = "PATH")]
    pub state_file: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TokenMode {
    Auto,
    Fixed(String),
    Disabled,
}

impl StartArgs {
    pub fn token_mode(&self) -> Result<TokenMode, String> {
        if self.no_token {
            return Ok(TokenMode::Disabled);
        }
        match self.token.as_deref() {
            None | Some("auto") => Ok(TokenMode::Auto),
            Some("") => Err("--token must not be empty (use --no-token to disable auth)".into()),
            Some(tok) => Ok(TokenMode::Fixed(tok.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_default_and_explicit_start() {
        let cli = Cli::try_parse_from(["cdp-mux", "--port", "9444", "--no-focus"]).unwrap();
        assert!(cli.command.is_none());
        assert_eq!(cli.start.port, 9444);
        assert!(cli.start.no_focus);
        assert_eq!(cli.start.token_mode().unwrap(), TokenMode::Auto);

        let cli2 = Cli::try_parse_from([
            "cdp-mux",
            "start",
            "--no-token",
            "--exclude-url",
            "bank",
            "--exclude-url",
            "mail",
        ])
        .unwrap();
        match cli2.command {
            Some(Command::Start(args)) => {
                assert_eq!(args.token_mode().unwrap(), TokenMode::Disabled);
                assert_eq!(args.exclude_url, vec!["bank", "mail"]);
            }
            other => panic!("expected Start, got {other:?}"),
        }
    }

    #[test]
    fn rejects_token_and_no_token_together() {
        let err = Cli::try_parse_from(["cdp-mux", "--token", "abc", "--no-token"]);
        assert!(err.is_err());
    }

    #[test]
    fn parses_status_and_stop() {
        let st = Cli::try_parse_from(["cdp-mux", "status", "--port", "9555", "--json"]).unwrap();
        match st.command {
            Some(Command::Status(args)) => {
                assert_eq!(args.port, 9555);
                assert!(args.json);
            }
            other => panic!("expected Status, got {other:?}"),
        }

        let sp = Cli::try_parse_from(["cdp-mux", "stop", "--port", "9555"]).unwrap();
        match sp.command {
            Some(Command::Stop(args)) => assert_eq!(args.port, 9555),
            other => panic!("expected Stop, got {other:?}"),
        }
    }
}
