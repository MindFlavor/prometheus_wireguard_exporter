use anyhow::Context;
use clap::crate_name;
use hyper::{Body, Request};
use log::{debug, info, trace};
use prometheus_exporter_base::prelude::{Authorization, ServerOptions};
use std::env;
mod options;
use options::{Backend, Options};
mod wireguard;
use std::convert::TryFrom;
use std::process::Command;
mod friendly_description;
pub use friendly_description::*;
use wireguard::WireGuard;
mod exporter_error;
mod wireguard_config;
#[cfg(target_os = "linux")]
mod wireguard_netlink;
use prometheus_exporter_base::render_prometheus;
use std::net::IpAddr;
use std::sync::Arc;
use wireguard_config::peer_entry_hashmap_try_from;

async fn perform_request(
    _req: Request<Body>,
    options: Arc<Options>,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let interfaces_to_handle = match &options.interfaces {
        Some(interfaces_str) => interfaces_str.clone(),
        None => vec!["all".to_owned()],
    };
    log::trace!("interfaces_to_handle == {:?}", interfaces_to_handle);

    let peer_entry_contents = options
        .extract_names_config_files
        .as_ref()
        .map(|files| {
            files // if we have values
                .iter() // for each value
                .map(|file| std::fs::read_to_string(file as &str)) // read the contents into a String
                .collect::<Result<Vec<String>, std::io::Error>>() // And transform it into a vec (stopping in case of errors)
        })
        .transpose()
        .with_context(|| "failed to read peer config file")? // bail out if there was an error
        .map(|strings| strings.join("\n")); // now join the strings in a new string

    let peer_entry_hashmap = peer_entry_contents
        .as_ref()
        .map(|contents| peer_entry_hashmap_try_from(contents))
        .transpose()?;

    trace!("peer_entry_hashmap == {:#?}", peer_entry_hashmap);

    let wg_accumulator: Option<WireGuard> = if options.backend == Backend::Wg {
        let mut wg_accumulator: Option<WireGuard> = None;

        for interface_to_handle in interfaces_to_handle {
            let output = if options.prepend_sudo {
                Command::new("sudo")
                    .arg("wg")
                    .arg("show")
                    .arg(&interface_to_handle)
                    .arg("dump")
                    .output()?
            } else {
                Command::new("wg")
                    .arg("show")
                    .arg(&interface_to_handle)
                    .arg("dump")
                    .output()?
            };

            let output_stdout_str = String::from_utf8(output.stdout)?;
            trace!(
                "wg show {} dump stdout == {}",
                interface_to_handle,
                output_stdout_str
            );
            let output_stderr_str = String::from_utf8(output.stderr)?;
            trace!(
                "wg show {} dump stderr == {}",
                interface_to_handle,
                output_stderr_str
            );

            // the output of wg show is different if we use all or we specify an interface.
            // In the first case the first column will be the interface name. In the second case
            // the interface name will be omitted. We need to compensate for the skew somehow (one
            // column less in the second case). We solve this prepending the interface name in every
            // line so the output of the second case will be equal to the first case.
            let output_stdout_str = if interface_to_handle != "all" {
                debug!("injecting {} to the wg show output", interface_to_handle);
                let mut result = String::new();
                for s in output_stdout_str.lines() {
                    result.push_str(&format!("{}\t{}\n", interface_to_handle, s));
                }
                result
            } else {
                output_stdout_str
            };

            if let Some(wg_accumulator) = &mut wg_accumulator {
                let wg = WireGuard::try_from(&output_stdout_str as &str)?;
                wg_accumulator.merge(&wg);
            } else {
                wg_accumulator = Some(WireGuard::try_from(&output_stdout_str as &str)?);
            };
        }

        wg_accumulator
    } else {
        #[cfg(target_os = "linux")]
        {
            Some(wireguard_netlink::query(&interfaces_to_handle).await?)
        }
        #[cfg(not(target_os = "linux"))]
        {
            unreachable!("the netlink backend is rejected on non-Linux by Options::from_claps")
        }
    };

    if let Some(wg_accumulator) = wg_accumulator {
        Ok(wg_accumulator.render_with_names(peer_entry_hashmap.as_ref(), &options))
    } else {
        panic!();
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let matches = options::build_cli().get_matches();

    let options = Options::from_claps(&matches)?;

    if options.verbose {
        env::set_var(
            "RUST_LOG",
            format!("{}=trace,prometheus_exporter_base=trace", crate_name!()),
        );
    } else {
        env::set_var(
            "RUST_LOG",
            format!("{}=info,prometheus_exporter_base=info", crate_name!()),
        );
    }
    env_logger::init();

    info!(
        "{} v{} starting...",
        env!("CARGO_PKG_NAME"),
        env!("CARGO_PKG_VERSION")
    );
    info!("using options: {:?}", options);

    // The netlink backend cannot query anything without CAP_NET_ADMIN, so
    // refuse to start instead of serving empty metrics. The wg backend (also
    // selected implicitly by -a true) is checked by the kernel/sudo instead.
    #[cfg(target_os = "linux")]
    if options.backend == Backend::Netlink {
        if let Some(false) = wireguard_netlink::has_cap_net_admin() {
            return Err(wireguard_netlink::CAP_NET_ADMIN_HINT.into());
        }
    }

    let bind: u16 = *matches.get_one("port").unwrap();
    let ip: IpAddr = *matches.get_one("addr").unwrap();
    let addr: std::net::SocketAddr = (ip, bind).into();

    info!("starting exporter on http://{}/metrics", addr);

    let server_options = ServerOptions {
        addr,
        authorization: Authorization::None,
    };

    render_prometheus(server_options, options, |request, options| {
        Box::pin(perform_request(request, options))
    })
    .await;

    Ok(())
}
