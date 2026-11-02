use std::ffi::OsString;

use clap::{CommandFactory, Parser, error::ErrorKind};

pub const VERSION: &str = match option_env!("JWTDEBUG_VERSION") {
    Some(version) => version,
    None => env!("CARGO_PKG_VERSION"),
};
pub const COMMIT: &str = match option_env!("JWTDEBUG_COMMIT") {
    Some(commit) => commit,
    None => "unknown",
};
pub const BUILD_DATE: &str = match option_env!("JWTDEBUG_BUILD_DATE") {
    Some(date) => date,
    None => "unknown",
};

const AFTER_HELP: &str = r#"If no token is provided, jwtdebug reads from stdin.

Examples:
  jwtdebug eyJhbGci...              # Decode a token
  echo "Bearer eyJ..." | jwtdebug   # Read from pipe
  pbpaste | jwtdebug                # Decode from the macOS clipboard
  jwtdebug -a token                 # Show all token parts and expiration
  jwtdebug -V -k pub.pem --algorithm RS256 token
                                    # Verify with a trusted algorithm and key
  jwtdebug --raw-claims token | jq  # Pipe claims to jq

Exit codes:
  0  Success
  1  General error
  2  Invalid token format
  3  Signature verification failed

Token inputs are limited to 1 MiB per argument or stdin line.

For more information, see: https://github.com/rselbach/jwtdebug"#;

#[derive(Debug, Parser)]
#[command(
    name = "jwtdebug",
    disable_help_flag = true,
    disable_version_flag = true,
    about = "JWT Debug Tool - Decode and analyze JWT tokens",
    after_help = AFTER_HELP
)]
struct Args {
    #[arg(
        short = 'H',
        long,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        help = "show token header"
    )]
    header: bool,

    #[arg(
        short = 'c',
        long,
        default_value_t = true,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        help = "show token claims (payload)"
    )]
    claims: bool,

    #[arg(
        short = 's',
        long,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        help = "show token signature"
    )]
    signature: Option<bool>,

    #[arg(
        short = 'a',
        long = "all",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        help = "show all token parts and info"
    )]
    show_all: bool,

    #[arg(
        short = 'e',
        long,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        help = "check token expiration status"
    )]
    expiration: Option<bool>,

    #[arg(
        long = "raw-claims",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        help = "output only raw claims JSON (for piping to jq)"
    )]
    raw_claims: bool,

    #[arg(
        short = 'V',
        long = "verify",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        help = "verify token signature (requires --key-file)"
    )]
    verify_signature: bool,

    #[arg(
        long,
        value_name = "algorithm",
        help = "expected signing algorithm for verification"
    )]
    algorithm: Option<String>,

    #[arg(
        short = 'k',
        long = "key-file",
        value_name = "file",
        help = "key file for signature verification"
    )]
    key_file: Option<String>,

    #[arg(
        long = "ignore-expiration",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        help = "ignore token expiration when verifying"
    )]
    ignore_expiration: Option<bool>,

    #[arg(
        long,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        help = "disable smart extraction (expect exact JWT input)"
    )]
    strict: bool,

    #[arg(
        long = "version",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        help = "show version information"
    )]
    show_version: bool,

    #[arg(
        short = 'q',
        long,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        help = "suppress informational notices"
    )]
    quiet: bool,

    #[arg(
        short = 'v',
        long,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        help = "enable verbose output for debugging"
    )]
    verbose: bool,

    #[arg(long = "key", hide = true)]
    deprecated_key: Option<String>,

    #[arg(
        long = "sig",
        hide = true,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true"
    )]
    deprecated_signature: Option<bool>,

    #[arg(
        long = "expiry",
        hide = true,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true"
    )]
    deprecated_expiry: Option<bool>,

    #[arg(
        long = "ignore-exp",
        hide = true,
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true"
    )]
    deprecated_ignore_expiration: Option<bool>,

    #[arg(
        short = 'h',
        long = "help",
        num_args = 0..=1,
        require_equals = true,
        default_missing_value = "true",
        help = "Print help"
    )]
    show_help: bool,

    #[arg(value_name = "token")]
    tokens: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flags {
    pub key_file: Option<String>,
    pub algorithm: Option<String>,
    pub header: bool,
    pub claims: bool,
    pub signature: bool,
    pub expiration: bool,
    pub ignore_expiration: bool,
    pub verify_signature: bool,
    pub show_help: bool,
    pub show_version: bool,
    pub quiet: bool,
    pub verbose: bool,
    pub raw_claims: bool,
    pub strict: bool,
}

pub struct ParsedArgs {
    pub flags: Flags,
    pub tokens: Vec<String>,
    pub warnings: Vec<&'static str>,
}

pub fn help_text() -> String {
    Args::command().render_long_help().to_string()
}

pub fn parse<I, T>(args: I) -> Result<ParsedArgs, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let args = Args::try_parse_from(normalize_single_dash_long_flags(args))?;
    if !args.show_help && args.algorithm.is_some() && !args.verify_signature {
        return Err(clap::Error::raw(
            ErrorKind::MissingRequiredArgument,
            "--algorithm requires --verify",
        ));
    }

    let mut warnings = Vec::new();
    if args.deprecated_key.is_some() {
        warnings.push("Warning: --key is deprecated, use --key-file");
    }
    if args.deprecated_signature.is_some() {
        warnings.push("Warning: --sig is deprecated, use --signature");
    }
    if args.deprecated_expiry.is_some() {
        warnings.push("Warning: --expiry is deprecated, use --expiration");
    }
    if args.deprecated_ignore_expiration.is_some() {
        warnings.push("Warning: --ignore-exp is deprecated, use --ignore-expiration");
    }

    Ok(ParsedArgs {
        flags: Flags {
            key_file: args.key_file.or(args.deprecated_key),
            algorithm: args.algorithm,
            header: args.header || args.show_all,
            claims: args.claims || args.show_all,
            signature: args
                .signature
                .or(args.deprecated_signature)
                .unwrap_or(false)
                || args.show_all,
            expiration: args.expiration.or(args.deprecated_expiry).unwrap_or(false)
                || args.show_all,
            ignore_expiration: args
                .ignore_expiration
                .or(args.deprecated_ignore_expiration)
                .unwrap_or(false),
            verify_signature: args.verify_signature,
            show_help: args.show_help,
            show_version: args.show_version,
            quiet: args.quiet,
            verbose: args.verbose,
            raw_claims: args.raw_claims,
            strict: args.strict,
        },
        tokens: args.tokens,
        warnings,
    })
}

fn normalize_single_dash_long_flags<I, T>(args: I) -> Vec<OsString>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let mut normalized = vec![OsString::from("jwtdebug")];
    let command = Args::command();
    let long_flags: Vec<&str> = command
        .get_arguments()
        .filter_map(clap::Arg::get_long)
        .collect();
    let mut options_done = false;

    for argument in args {
        let argument = argument.into();
        let Some(text) = argument.to_str() else {
            normalized.push(argument);
            continue;
        };
        if options_done {
            normalized.push(argument);
            continue;
        }
        if text == "--" {
            options_done = true;
            normalized.push(argument);
            continue;
        }
        if text.starts_with("--") || !text.starts_with('-') || text == "-" {
            normalized.push(argument);
            continue;
        }

        let name = text[1..]
            .split_once('=')
            .map_or(&text[1..], |(name, _)| name);
        if long_flags.contains(&name) {
            normalized.push(OsString::from(format!("-{text}")));
        } else {
            normalized.push(argument);
        }
    }

    normalized
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boolean_defaults_are_preserved() {
        let parsed = parse(Vec::<&str>::new()).expect("parse default flags");
        assert_eq!(
            parsed.flags,
            Flags {
                key_file: None,
                algorithm: None,
                header: false,
                claims: true,
                signature: false,
                expiration: false,
                ignore_expiration: false,
                verify_signature: false,
                show_help: false,
                show_version: false,
                quiet: false,
                verbose: false,
                raw_claims: false,
                strict: false,
            }
        );
        assert!(parsed.warnings.is_empty());
    }

    #[test]
    fn boolean_flags_accept_optional_values_after_equals() {
        type IsEnabled = fn(&Flags) -> bool;
        let cases: [(&[&str], IsEnabled); 16] = [
            (&["-header", "--header", "-H"], |flags| flags.header),
            (&["-claims", "--claims", "-c"], |flags| flags.claims),
            (&["-signature", "--signature", "-s"], |flags| {
                flags.signature
            }),
            (&["-all", "--all", "-a"], |flags| flags.header),
            (&["-expiration", "--expiration", "-e"], |flags| {
                flags.expiration
            }),
            (&["-raw-claims", "--raw-claims"], |flags| flags.raw_claims),
            (&["-verify", "--verify", "-V"], |flags| {
                flags.verify_signature
            }),
            (&["-ignore-expiration", "--ignore-expiration"], |flags| {
                flags.ignore_expiration
            }),
            (&["-strict", "--strict"], |flags| flags.strict),
            (&["-version", "--version"], |flags| flags.show_version),
            (&["-help", "--help", "-h"], |flags| flags.show_help),
            (&["-quiet", "--quiet", "-q"], |flags| flags.quiet),
            (&["-verbose", "--verbose", "-v"], |flags| flags.verbose),
            (&["-sig", "--sig"], |flags| flags.signature),
            (&["-expiry", "--expiry"], |flags| flags.expiration),
            (&["-ignore-exp", "--ignore-exp"], |flags| {
                flags.ignore_expiration
            }),
        ];
        for (forms, is_enabled) in cases {
            for form in forms {
                for (suffix, want) in [("", true), ("=true", true), ("=false", false)] {
                    let argument = format!("{form}{suffix}");
                    let parsed = parse([argument.as_str(), "false"])
                        .unwrap_or_else(|error| panic!("{argument}: {error}"));
                    assert_eq!(is_enabled(&parsed.flags), want, "{argument}");
                    assert_eq!(parsed.tokens, ["false"], "{argument}");
                }
            }
        }
    }

    #[test]
    fn all_overrides_explicitly_disabled_display_flags() {
        for all in ["-all", "--all=true", "-a"] {
            let parsed = parse([
                all,
                "--header=false",
                "--claims=false",
                "--signature=false",
                "--sig=false",
                "--expiration=false",
                "--expiry=false",
            ])
            .expect("parse disabled display flags with all");
            assert!(parsed.flags.header);
            assert!(parsed.flags.claims);
            assert!(parsed.flags.signature);
            assert!(parsed.flags.expiration);
        }

        let parsed = parse(["--all=false", "--claims=false", "--signature=true"])
            .expect("parse disabled all flag");
        assert!(!parsed.flags.header);
        assert!(!parsed.flags.claims);
        assert!(parsed.flags.signature);
        assert!(!parsed.flags.expiration);
    }

    #[test]
    fn supports_all_legacy_argument_forms() {
        let parsed =
            parse(["-all", "-claims=false", "-expiry", "token"]).expect("parse compatible flags");

        assert!(parsed.flags.header);
        assert!(parsed.flags.claims, "--all takes precedence");
        assert!(parsed.flags.signature);
        assert!(parsed.flags.expiration);
        assert_eq!(parsed.tokens, ["token"]);
        assert_eq!(parsed.warnings.len(), 1);
    }

    #[test]
    fn options_can_follow_tokens_and_double_dash_stops_parsing() {
        let parsed =
            parse(["first", "--quiet", "--", "--verbose"]).expect("parse interspersed options");

        assert!(parsed.flags.quiet);
        assert!(!parsed.flags.verbose);
        assert_eq!(parsed.tokens, ["first", "--verbose"]);
    }

    #[test]
    fn current_key_option_wins_over_deprecated_alias() {
        let parsed = parse(["--key-file", "new", "--key", "old"]).expect("parse key options");
        assert_eq!(parsed.flags.key_file.as_deref(), Some("new"));
    }

    #[test]
    fn deprecated_boolean_aliases_warn_when_false() {
        for (name, warning) in [
            ("sig", "Warning: --sig is deprecated, use --signature"),
            (
                "expiry",
                "Warning: --expiry is deprecated, use --expiration",
            ),
            (
                "ignore-exp",
                "Warning: --ignore-exp is deprecated, use --ignore-expiration",
            ),
        ] {
            for prefix in ["-", "--"] {
                let argument = format!("{prefix}{name}=false");
                let parsed = parse([&argument]).expect("parse disabled deprecated alias");
                assert_eq!(parsed.warnings, [warning], "{argument}");
            }
        }
    }

    #[test]
    fn current_boolean_options_win_over_deprecated_aliases_in_both_orders() {
        type IsEnabled = fn(&Flags) -> bool;
        let cases: [(&str, &str, IsEnabled); 3] = [
            ("signature", "sig", |flags| flags.signature),
            ("expiration", "expiry", |flags| flags.expiration),
            ("ignore-expiration", "ignore-exp", |flags| {
                flags.ignore_expiration
            }),
        ];
        for (current, deprecated, is_enabled) in cases {
            for prefix in ["-", "--"] {
                for want in [false, true] {
                    let current = format!("{prefix}{current}={want}");
                    let deprecated = format!("{prefix}{deprecated}={}", !want);
                    for arguments in [[&current, &deprecated], [&deprecated, &current]] {
                        let parsed = parse(arguments).expect("parse conflicting boolean options");
                        assert_eq!(is_enabled(&parsed.flags), want, "{arguments:?}");
                    }
                }
            }
        }
    }
}
