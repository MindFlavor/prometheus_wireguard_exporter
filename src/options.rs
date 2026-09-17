use clap::parser::{ValueSource, ValuesRef};
use clap::{crate_authors, crate_name, crate_version, value_parser, Arg, ArgMatches, Command};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Backend {
    Netlink,
    Wg,
}

#[derive(Debug, Clone)]
pub(crate) struct Options {
    pub verbose: bool,
    pub prepend_sudo: bool,
    pub backend: Backend,
    pub separate_allowed_ips: bool,
    pub extract_names_config_files: Option<Vec<String>>,
    pub interfaces: Option<Vec<String>>,
    pub export_remote_ip_and_port: bool,
    pub export_latest_handshake_delay: bool,
}

pub(crate) fn build_cli() -> Command {
    Command::new(crate_name!())
        .version(crate_version!())
        .author(crate_authors!("\n"))
        .arg(
            Arg::new("addr")
                .short('l')
                .long("address")
                .env("PROMETHEUS_WIREGUARD_EXPORTER_ADDRESS")
                .value_parser(value_parser!(IpAddr))
                .help("exporter address")
                .default_value("0.0.0.0")
        )
        .arg(
            Arg::new("port")
                .short('p')
                .long("port")
                .env("PROMETHEUS_WIREGUARD_EXPORTER_PORT")
                .value_parser(value_parser!(u16))
                .help("exporter port")
                .default_value("9586")
        )
        .arg(
            Arg::new("verbose")
                .short('v')
                .long("verbose")
                .env("PROMETHEUS_WIREGUARD_EXPORTER_VERBOSE_ENABLED")
                .value_parser(value_parser!(bool))
                .help("verbose logging")
                .default_value("false")
        )
        .arg(
            Arg::new("prepend_sudo")
                .short('a')
                .long("prepend_sudo")
                .env("PROMETHEUS_WIREGUARD_EXPORTER_PREPEND_SUDO_ENABLED")
                .value_parser(value_parser!(bool))
                .help("Prepend sudo to the wg show commands (implies --backend wg)")
                .default_value("false")
        )
        .arg(
            Arg::new("backend")
                .short('b')
                .long("backend")
                .env("PROMETHEUS_WIREGUARD_EXPORTER_BACKEND")
                .value_parser(["netlink", "wg"])
                .help("WireGuard data source: 'netlink' queries the kernel directly (requires root or CAP_NET_ADMIN); 'wg' runs `wg show ... dump` (legacy)")
                .default_value(if cfg!(target_os = "linux") { "netlink" } else { "wg" })
        )
        .arg(
            Arg::new("separate_allowed_ips")
                .short('s')
                .long("separate_allowed_ips")
                .env("PROMETHEUS_WIREGUARD_EXPORTER_SEPARATE_ALLOWED_IPS_ENABLED")
                .value_parser(value_parser!(bool))
                .help("separate allowed ips and ports")
                .default_value("false")
        )
        .arg(
            Arg::new("export_remote_ip_and_port")
                .short('r')
                .long("export_remote_ip_and_port")
                .env("PROMETHEUS_WIREGUARD_EXPORTER_EXPORT_REMOTE_IP_AND_PORT_ENABLED")
                .value_parser(value_parser!(bool))
                .help("exports peer's remote ip and port as labels (if available)")
                .default_value("false")
        )
        .arg(
            Arg::new("extract_names_config_files")
                .short('n')
                .long("extract_names_config_files")
                .num_args(0..)
                .env("PROMETHEUS_WIREGUARD_EXPORTER_CONFIG_FILE_NAMES")
                .help("If set, the exporter will look in the specified WireGuard config file for peer names (must be in [Peer] definition and be a comment). Multiple files are supported.")
                .use_value_delimiter(false))
        .arg(
            Arg::new("interfaces")
                .short('i')
                .long("interfaces")
                .num_args(0..)
                .env("PROMETHEUS_WIREGUARD_EXPORTER_INTERFACES")
                .help("If set specifies the interface(s) to query. With the wg backend they are passed to the wg show command. If not specified, all will be used.")
                .use_value_delimiter(false))
        .arg(
            Arg::new("export_latest_handshake_delay")
                .short('d')
                .long("export_latest_handshake_delay")
                .env("EXPORT_LATEST_HANDSHAKE_DELAY")
                .value_parser(value_parser!(bool))
                .help("exports runtime calculated latest handshake delay")
                .default_value("false")
        )
}

impl Options {
    pub fn from_claps(matches: &ArgMatches) -> Result<Options, String> {
        let prepend_sudo = *matches.get_one("prepend_sudo").unwrap_or(&false);
        let backend_raw = matches
            .get_one::<String>("backend")
            .map(|backend| backend.as_str())
            .unwrap_or("wg");
        let backend_explicit = match matches.value_source("backend") {
            Some(source) => source != ValueSource::DefaultValue,
            None => false,
        };

        let backend = match (prepend_sudo, backend_explicit, backend_raw) {
            // --prepend_sudo only makes sense when shelling out to wg.
            (true, true, "netlink") => {
                return Err("--prepend_sudo requires the 'wg' backend".to_owned())
            }
            // --prepend_sudo implies the legacy wg backend.
            (true, _, _) => Backend::Wg,
            (false, _, "wg") => Backend::Wg,
            (false, _, _) => Backend::Netlink,
        };

        if backend == Backend::Netlink && !cfg!(target_os = "linux") {
            return Err("the netlink backend is only supported on Linux".to_owned());
        }

        let options = Options {
            verbose: *matches.get_one("verbose").unwrap_or(&false),
            prepend_sudo,
            backend,
            separate_allowed_ips: *matches.get_one("separate_allowed_ips").unwrap_or(&false),
            extract_names_config_files: matches
                .get_many("extract_names_config_files")
                .map(|e: ValuesRef<'_, String>| e.into_iter().map(|a| a.to_owned()).collect()),
            interfaces: matches
                .get_many("interfaces")
                .map(|e: ValuesRef<'_, String>| e.into_iter().map(|a| a.to_string()).collect()),
            export_remote_ip_and_port: *matches
                .get_one("export_remote_ip_and_port")
                .unwrap_or(&false),
            export_latest_handshake_delay: *matches
                .get_one("export_latest_handshake_delay")
                .unwrap_or(&false),
        };

        Ok(options)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options_from(args: &[&str]) -> Result<Options, String> {
        let matches = build_cli().try_get_matches_from(args).unwrap();
        Options::from_claps(&matches)
    }

    #[test]
    fn test_default_backend() {
        let options = options_from(&["test"]).unwrap();
        assert!(!options.prepend_sudo);
        if cfg!(target_os = "linux") {
            assert_eq!(options.backend, Backend::Netlink);
        } else {
            assert_eq!(options.backend, Backend::Wg);
        }
    }

    #[test]
    fn test_explicit_wg_backend() {
        let options = options_from(&["test", "-b", "wg"]).unwrap();
        assert_eq!(options.backend, Backend::Wg);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_explicit_netlink_backend() {
        let options = options_from(&["test", "-b", "netlink"]).unwrap();
        assert_eq!(options.backend, Backend::Netlink);
    }

    #[test]
    fn test_prepend_sudo_implies_wg() {
        let options = options_from(&["test", "-a", "true"]).unwrap();
        assert!(options.prepend_sudo);
        assert_eq!(options.backend, Backend::Wg);
    }

    #[test]
    fn test_wg_without_sudo() {
        let options = options_from(&["test", "-b", "wg", "-a", "false"]).unwrap();
        assert!(!options.prepend_sudo);
        assert_eq!(options.backend, Backend::Wg);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_prepend_sudo_with_explicit_netlink_errors() {
        assert!(options_from(&["test", "-a", "true", "-b", "netlink"]).is_err());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn test_netlink_rejected_on_non_linux() {
        assert!(options_from(&["test", "-b", "netlink"]).is_err());
    }
}
