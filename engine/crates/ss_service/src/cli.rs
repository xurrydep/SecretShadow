//! Command line parsing for `secretshadow-engine`.
//!
//! Implemented without an external argument parser to keep the dependency
//! tree small; the accepted syntax is intentionally tiny.

use std::ffi::OsString;
use std::path::PathBuf;

use ss_core::version::{CONFIG_FILE_NAME, DATA_DIR_NAME, ENV_DATA_DIR};

/// Parsed command line options.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Cli {
    /// Run in the foreground (development) instead of as a Windows service.
    pub console: bool,
    /// Overrides the data directory (default `%ProgramData%\SecretShadow`).
    pub data_dir: Option<PathBuf>,
    /// Overrides the config file path (default `<data_dir>\config.json`).
    pub config: Option<PathBuf>,
    /// Overrides `ipc.pipe_name` from the config (development / tests).
    pub pipe_override: Option<String>,
    pub show_help: bool,
    pub show_version: bool,
}

impl Cli {
    /// Parses arguments (without the program name).
    pub fn parse<I>(args: I) -> Result<Self, String>
    where
        I: IntoIterator<Item = OsString>,
    {
        let mut cli = Cli::default();
        let mut iter = args.into_iter();
        while let Some(arg) = iter.next() {
            let Some(text) = arg.to_str() else {
                return Err("arguments must be valid Unicode".to_string());
            };
            match text {
                "--console" => cli.console = true,
                "--help" | "-h" => cli.show_help = true,
                "--version" | "-V" => cli.show_version = true,
                "--data-dir" => {
                    cli.data_dir = Some(PathBuf::from(next_value(&mut iter, "--data-dir")?))
                }
                "--config" => cli.config = Some(PathBuf::from(next_value(&mut iter, "--config")?)),
                "--pipe" => {
                    let value = next_value(&mut iter, "--pipe")?;
                    let pipe = value
                        .into_string()
                        .map_err(|_| "--pipe value must be valid Unicode".to_string())?;
                    cli.pipe_override = Some(pipe);
                }
                other => return Err(format!("unknown argument: {other}")),
            }
        }
        Ok(cli)
    }

    pub fn help_text() -> String {
        format!(
            "SecretShadow Engine {version}\n\
             \n\
             USAGE:\n\
             \x20   secretshadow-engine [--console] [--data-dir <path>] [--config <path>] [--pipe <name>]\n\
             \n\
             OPTIONS:\n\
             \x20   --console           Run in the foreground instead of as a Windows service\n\
             \x20   --data-dir <path>   Data directory (default: %ProgramData%\\{dir}, or ${env})\n\
             \x20   --config <path>     Config file (default: <data-dir>\\{config})\n\
             \x20   --pipe <name>       Override the IPC pipe name (must start with \\\\.\\pipe\\)\n\
             \x20   -h, --help          Print help\n\
             \x20   -V, --version       Print version",
            version = ss_core::version::ENGINE_VERSION,
            dir = DATA_DIR_NAME,
            env = ENV_DATA_DIR,
            config = CONFIG_FILE_NAME,
        )
    }
}

fn next_value<I>(iter: &mut I, flag: &str) -> Result<OsString, String>
where
    I: Iterator<Item = OsString>,
{
    match iter.next() {
        Some(v) if !v.is_empty() => Ok(v),
        _ => Err(format!("{flag} requires a value")),
    }
}

/// Fully resolved startup options (CLI + environment + defaults).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupOptions {
    pub data_dir: PathBuf,
    pub config_file: PathBuf,
    pub pipe_override: Option<String>,
    pub console: bool,
}

impl StartupOptions {
    /// Resolves CLI options against environment variables and defaults.
    pub fn from_cli(cli: &Cli) -> Self {
        let data_dir = cli
            .data_dir
            .clone()
            .or_else(|| std::env::var_os(ENV_DATA_DIR).map(PathBuf::from))
            .unwrap_or_else(Self::default_data_dir);
        let config_file = cli
            .config
            .clone()
            .unwrap_or_else(|| data_dir.join(CONFIG_FILE_NAME));
        Self {
            data_dir,
            config_file,
            pipe_override: cli.pipe_override.clone(),
            console: cli.console,
        }
    }

    /// `%ProgramData%\SecretShadow` (falls back to the temp directory when
    /// `ProgramData` is not defined, e.g. in minimal test environments).
    pub fn default_data_dir() -> PathBuf {
        std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(DATA_DIR_NAME)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, String> {
        Cli::parse(args.iter().map(OsString::from))
    }

    #[test]
    fn parses_all_flags() {
        let cli = parse(&[
            "--console",
            "--data-dir",
            r"C:\data",
            "--config",
            r"C:\cfg.json",
            "--pipe",
            r"\\.\pipe\Test",
        ])
        .unwrap();
        assert!(cli.console);
        assert_eq!(cli.data_dir, Some(PathBuf::from(r"C:\data")));
        assert_eq!(cli.config, Some(PathBuf::from(r"C:\cfg.json")));
        assert_eq!(cli.pipe_override.as_deref(), Some(r"\\.\pipe\Test"));
        assert!(!cli.show_help);
    }

    #[test]
    fn rejects_unknown_argument_and_missing_values() {
        assert!(parse(&["--nope"]).is_err());
        assert!(parse(&["--data-dir"]).is_err());
        assert!(parse(&["--pipe", ""]).is_err());
        assert!(parse(&["--config"]).is_err());
    }

    #[test]
    fn help_and_version_flags() {
        let cli = parse(&["--help"]).unwrap();
        assert!(cli.show_help);
        let cli = parse(&["-V"]).unwrap();
        assert!(cli.show_version);
        assert!(Cli::help_text().contains("--console"));
    }

    #[test]
    fn startup_options_derive_paths() {
        let cli = parse(&["--console", "--data-dir", r"C:\ss-data"]).unwrap();
        let opts = StartupOptions::from_cli(&cli);
        assert_eq!(opts.data_dir, PathBuf::from(r"C:\ss-data"));
        assert_eq!(
            opts.config_file,
            PathBuf::from(r"C:\ss-data").join(CONFIG_FILE_NAME)
        );
        assert!(opts.console);
    }
}
