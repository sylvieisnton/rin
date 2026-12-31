// Copyright (c) 2026 rin contributors
// SPDX-License-Identifier: Apache-2.0

#![deny(unsafe_code)]

use std::ffi::OsString;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use rin_client::{
    ClientError, Config, Destination, Requirements, SessionHandle, TcpAdapter, TlsClient,
    UdpAdapter, connect, daemon, default_interface, load_credentials, resolve_trust, run_tunnel,
};
use rin_core::params::{
    FEATURE_IP, FEATURE_IP_DATAGRAM, FEATURE_IP_MULTICAST, FEATURE_UDP_DELIVERY_MODES,
};
use rin_core::service::{DeliveryMode, ServiceId};
use tokio::net::lookup_host;
use tokio::runtime::Builder;
use tokio::signal::unix::{SignalKind, signal};

const USAGE: &str = "usage: rin check <config.json>
       rin resolve <config.json>
       rin connect <config.json>
       rin vpn <config.json>
       rin passthrough <config.json> <tcp|udp> <listen address> <host:port>
       rin service config
       rin service config vpn <config.json>
       rin service config passthrough <config.json> <tcp|udp> <listen address> <host:port>
       rin service <start|stop|restart|status|enable|disable|remove>
       rin service logs [--follow]
       rin --help
       rin --version";

fn main() -> ExitCode {
    let arguments: Vec<OsString> = std::env::args_os().skip(1).collect();
    let words: Vec<Option<&str>> = arguments.iter().map(|argument| argument.to_str()).collect();
    match words.as_slice() {
        [Some("--help" | "-h")] => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        [Some("--version" | "-V")] => {
            println!("rin {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        [Some("check"), _] => report(check(Path::new(&arguments[1]))),
        [Some("resolve"), _] => report(resolve(Path::new(&arguments[1]))),
        [Some("connect"), _] => report(probe(Path::new(&arguments[1]))),
        [Some("vpn"), _] => report(tunnel(Path::new(&arguments[1]))),
        [
            Some("passthrough"),
            _,
            Some(protocol @ ("tcp" | "udp")),
            Some(listen),
            Some(destination),
        ] => report(passthrough(
            Path::new(&arguments[1]),
            protocol,
            listen,
            destination,
        )),
        [Some("service"), Some("config")] => report(show_service()),
        [Some("service"), Some("config"), Some("vpn"), _] => {
            report(configure_vpn_service(Path::new(&arguments[3])))
        }
        [
            Some("service"),
            Some("config"),
            Some("passthrough"),
            _,
            Some(protocol @ ("tcp" | "udp")),
            Some(listen),
            Some(destination),
        ] => report(configure_passthrough_service(
            Path::new(&arguments[3]),
            protocol,
            listen,
            destination,
        )),
        [
            Some("service"),
            Some(action @ ("start" | "stop" | "restart" | "enable" | "disable")),
        ] => report(daemon::control(action).map_err(ClientError::Daemon)),
        [Some("service"), Some("remove")] => report(daemon::remove().map_err(ClientError::Daemon)),
        [Some("service"), Some("status")] => forwarded(daemon::status()),
        [Some("service"), Some("logs")] => forwarded(daemon::logs(false)),
        [Some("service"), Some("logs"), Some("--follow" | "-f")] => forwarded(daemon::logs(true)),
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn show_service() -> Result<(), ClientError> {
    print!("{}", daemon::show().map_err(ClientError::Daemon)?);
    Ok(())
}

fn configure_vpn_service(path: &Path) -> Result<(), ClientError> {
    let path = absolute(path)?;
    let config = Config::load(&path)?;
    load_credentials(&config.auth)?;
    config.vpn.ok_or(ClientError::MissingVpn)?;
    install_service(&["vpn".into(), path.into_os_string()])
}

fn configure_passthrough_service(
    path: &Path,
    protocol: &str,
    listen: &str,
    destination: &str,
) -> Result<(), ClientError> {
    let path = absolute(path)?;
    let config = Config::load(&path)?;
    load_credentials(&config.auth)?;
    if !parse_listen(listen)?.ip().is_loopback() {
        return Err(ClientError::ListenNotLoopback);
    }
    parse_destination(destination)?;
    install_service(&[
        "passthrough".into(),
        path.into_os_string(),
        protocol.into(),
        listen.into(),
        destination.into(),
    ])
}

fn install_service(arguments: &[OsString]) -> Result<(), ClientError> {
    let unit = daemon::install(arguments).map_err(ClientError::Daemon)?;
    println!("wrote {}", unit.display());
    println!("run `rin service start`, or `rin service restart` if it is already running");
    Ok(())
}

fn absolute(path: &Path) -> Result<PathBuf, ClientError> {
    path.canonicalize().map_err(|error| ClientError::Io {
        path: path.to_owned(),
        error,
    })
}

fn forwarded(result: Result<u8, daemon::DaemonError>) -> ExitCode {
    match result {
        Ok(code) => ExitCode::from(code),
        Err(error) => report(Err(ClientError::Daemon(error))),
    }
}

fn check(path: &Path) -> Result<(), ClientError> {
    Config::load(path)?;
    println!("configuration is valid");
    Ok(())
}

fn resolve(path: &Path) -> Result<(), ClientError> {
    let config = Config::load(path)?;
    load_credentials(&config.auth)?;
    let tls = tls_client(&config)?;
    let runtime = Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(ClientError::Runtime)?;
    let trust = runtime.block_on(resolve_trust(&config, &tls))?;
    println!(
        "endpoint: {}{}",
        trust.endpoint.origin(),
        trust.endpoint.path()
    );
    println!(
        "identity: {}",
        if trust.document.is_some() {
            "verified from discovery"
        } else {
            "pinned"
        }
    );
    Ok(())
}

fn probe(path: &Path) -> Result<(), ClientError> {
    let config = Config::load(path)?;
    load_credentials(&config.auth)?;
    let tls = tls_client(&config)?;
    let runtime = Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(ClientError::Runtime)?;
    runtime.block_on(async {
        let trust = resolve_trust(&config, &tls).await?;
        let session = connect(&config, &trust, &tls, &Requirements::default()).await?;
        println!("session established");
        println!("features: {:#06x}", session.features());
        report_latency(&session);
        session.close().await
    })
}

fn tunnel(path: &Path) -> Result<(), ClientError> {
    let mut config = Config::load(path)?;
    load_credentials(&config.auth)?;
    let vpn = config.vpn.clone().ok_or(ClientError::MissingVpn)?;
    if config.interface.is_none() {
        config.interface = Some(default_interface()?);
    }
    let tls = tls_client(&config)?;
    let mut requirements = Requirements {
        features: FEATURE_IP,
        services: vec![ServiceId::IP],
    };
    if vpn.delivery == DeliveryMode::DatagramOnly {
        requirements.features |= FEATURE_IP_DATAGRAM;
    }
    if !vpn.groups.is_empty() {
        requirements.features |= FEATURE_IP_MULTICAST;
    }
    let runtime = Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(ClientError::Runtime)?;
    runtime.block_on(async {
        let shutdown = shutdown_signal()?;
        tokio::pin!(shutdown);

        let establish = async {
            let trust = resolve_trust(&config, &tls).await?;
            let host = (trust.endpoint.host(), trust.endpoint.port());
            let relay_addresses: Vec<IpAddr> = lookup_host(host)
                .await
                .map_err(|error| ClientError::Connect {
                    host: trust.endpoint.host().to_owned(),
                    error,
                })?
                .map(|address| address.ip())
                .collect();
            let session = connect(&config, &trust, &tls, &requirements).await?;
            Ok::<_, ClientError>((session, relay_addresses))
        };
        let (session, relay_addresses) = tokio::select! {
            established = establish => established?,
            () = &mut shutdown => return Ok(()),
        };
        report_latency(&session);
        let tunnelled = run_tunnel(&session, &vpn, &relay_addresses, shutdown).await;
        let closed = session.close().await;
        closed.and(tunnelled)
    })
}

fn passthrough(
    path: &Path,
    protocol: &str,
    listen: &str,
    destination: &str,
) -> Result<(), ClientError> {
    let listen = parse_listen(listen)?;
    let destination = parse_destination(destination)?;
    let mut config = Config::load(path)?;
    load_credentials(&config.auth)?;
    let interface = match config.interface.take() {
        Some(interface) => interface,
        None => default_interface()?,
    };
    config.interface = Some(interface.clone());
    let tls = tls_client(&config)?;
    let service = if protocol == "tcp" {
        ServiceId::TCP
    } else {
        ServiceId::UDP
    };
    let requirements = Requirements {
        features: if service == ServiceId::UDP {
            FEATURE_UDP_DELIVERY_MODES
        } else {
            0
        },
        services: vec![service],
    };
    let runtime = Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(ClientError::Runtime)?;
    runtime.block_on(async {
        let shutdown = shutdown_signal()?;
        tokio::pin!(shutdown);
        let establish = async {
            let trust = resolve_trust(&config, &tls).await?;
            connect(&config, &trust, &tls, &requirements).await
        };
        let session = tokio::select! {
            established = establish => Arc::new(established?),
            () = &mut shutdown => return Ok(()),
        };
        report_latency(&session);
        let forwarding = async {
            if service == ServiceId::TCP {
                let adapter = TcpAdapter::bind(session.clone(), listen, destination).await?;
                println!(
                    "forwarding tcp {} through the relay via {interface}",
                    adapter.local_addr()?
                );
                adapter.serve().await
            } else {
                let adapter = UdpAdapter::bind(session.clone(), listen, destination).await?;
                println!(
                    "forwarding udp {} through the relay via {interface}",
                    adapter.local_addr()?
                );
                adapter.serve().await
            }
        };
        tokio::select! {
            forwarded = forwarding => session.shutdown().await.and(forwarded),
            () = &mut shutdown => session.shutdown().await,
        }
    })
}

fn shutdown_signal() -> Result<impl Future<Output = ()>, ClientError> {
    let mut interrupt = signal(SignalKind::interrupt()).map_err(ClientError::Signal)?;
    let mut terminate = signal(SignalKind::terminate()).map_err(ClientError::Signal)?;
    let mut hangup = signal(SignalKind::hangup()).map_err(ClientError::Signal)?;
    Ok(async move {
        tokio::select! {
            _ = interrupt.recv() => {}
            _ = terminate.recv() => {}
            _ = hangup.recv() => {}
        }
    })
}

fn report_latency(session: &SessionHandle) {
    let added = session.added_latency();
    if !added.is_zero() {
        println!(
            "traffic shaping adds up to {} ms of latency per record",
            added.as_millis()
        );
    }
}

fn parse_listen(listen: &str) -> Result<SocketAddr, ClientError> {
    listen.parse().map_err(|_| ClientError::InvalidEndpoint {
        endpoint: listen.to_owned(),
    })
}

fn parse_destination(destination: &str) -> Result<Destination, ClientError> {
    let (host, port) = destination
        .rsplit_once(':')
        .ok_or(ClientError::InvalidDestination)?;
    let host = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(host);
    Ok(Destination {
        host: host.to_owned(),
        port: port.parse().map_err(|_| ClientError::InvalidDestination)?,
    })
}

fn tls_client(config: &Config) -> Result<TlsClient, ClientError> {
    let mut tls = TlsClient::new(config.ca_file.as_deref())?;
    if let Some(interface) = &config.interface {
        tls.bind_interface(interface.clone());
    }
    Ok(tls)
}

fn report(result: Result<(), ClientError>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("rin: {error}");
            ExitCode::FAILURE
        }
    }
}
