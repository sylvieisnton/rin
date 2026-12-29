// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only
// Additional terms under Section 7: see COPYRIGHT.md.

use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;

use brotli_decompressor::Decompressor;
use btls::ssl::{
    CertificateCompressionAlgorithm, CertificateCompressor, SslConnector, SslMethod, SslVersion,
};
use tokio::net::{TcpSocket, TcpStream, UdpSocket, lookup_host};
use tokio_btls::SslStream;

use crate::browser::{CIPHER_LIST, CURVES_LIST, SIGNATURE_ALGORITHMS};
use crate::config::Endpoint;
use crate::error::ClientError;

const DECOMPRESSION_BUFFER_SIZE: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alpn {
    Web,
    WebSocket,
}

impl Alpn {
    const fn wire(self) -> &'static [u8] {
        match self {
            Self::Web => b"\x02h2\x08http/1.1",
            Self::WebSocket => b"\x08http/1.1",
        }
    }
}

struct Brotli;

impl CertificateCompressor for Brotli {
    const ALGORITHM: CertificateCompressionAlgorithm = CertificateCompressionAlgorithm::BROTLI;
    const CAN_COMPRESS: bool = false;
    const CAN_DECOMPRESS: bool = true;

    fn decompress<W>(&self, input: &[u8], output: &mut W) -> io::Result<()>
    where
        W: Write,
    {
        io::copy(
            &mut Decompressor::new(input, DECOMPRESSION_BUFFER_SIZE),
            output,
        )?;
        Ok(())
    }
}

#[derive(Clone)]
pub struct TlsClient {
    connector: SslConnector,
    interface: Option<String>,
    ca_file: Option<PathBuf>,
}

impl TlsClient {
    pub fn new(ca_file: Option<&Path>) -> Result<Self, ClientError> {
        let mut builder = SslConnector::builder(SslMethod::tls())?;
        builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
        builder.set_max_proto_version(Some(SslVersion::TLS1_3))?;
        builder.set_grease_enabled(true);
        builder.set_permute_extensions(true);
        builder.set_cipher_list(CIPHER_LIST)?;
        builder.set_curves_list(CURVES_LIST)?;
        builder.set_sigalgs_list(SIGNATURE_ALGORITHMS)?;
        builder.enable_ocsp_stapling();
        builder.enable_signed_cert_timestamps();
        builder.add_certificate_compression_algorithm(Brotli)?;
        if let Some(ca_file) = ca_file {
            builder.set_ca_file(ca_file)?;
        }
        Ok(Self {
            connector: builder.build(),
            interface: None,
            ca_file: ca_file.map(Path::to_owned),
        })
    }

    pub fn bind_interface(&mut self, interface: String) {
        self.interface = Some(interface);
    }

    pub(crate) fn interface(&self) -> Option<&str> {
        self.interface.as_deref()
    }

    pub(crate) fn ca_file(&self) -> Option<&Path> {
        self.ca_file.as_deref()
    }

    pub async fn connect(
        &self,
        host: &str,
        port: u16,
        alpn: Alpn,
    ) -> Result<SslStream<TcpStream>, ClientError> {
        let mut configuration = self.connector.configure()?;
        configuration.set_alpn_protos(alpn.wire())?;
        configuration.set_enable_ech_grease(true);
        if alpn == Alpn::Web {
            configuration.add_application_settings(b"h2")?;
            configuration.set_alps_use_new_codepoint(true);
        }
        let ssl = configuration.into_ssl(host)?;

        let mut stream = SslStream::new(
            ssl,
            connect_tcp(host, port, self.interface.as_deref()).await?,
        )?;
        Pin::new(&mut stream).connect().await?;
        if stream.ssl().version2() != Some(SslVersion::TLS1_3) {
            return Err(ClientError::TlsVersion);
        }
        Ok(stream)
    }
}

pub async fn connect_plaintext(endpoint: &Endpoint) -> Result<TcpStream, ClientError> {
    if !endpoint.is_loopback() {
        return Err(ClientError::PlaintextNotLoopback);
    }
    connect_tcp(endpoint.host(), endpoint.port(), None).await
}

pub(crate) fn bind_udp(
    remote: SocketAddr,
    local: Option<IpAddr>,
    interface: Option<&str>,
) -> io::Result<UdpSocket> {
    let unspecified = if remote.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    };
    let socket = std::net::UdpSocket::bind((local.unwrap_or(unspecified), 0))?;
    socket.set_nonblocking(true)?;
    let socket = UdpSocket::from_std(socket)?;
    if let Some(interface) = interface
        && !remote.ip().is_loopback()
    {
        socket.bind_device(Some(interface.as_bytes()))?;
    }
    Ok(socket)
}

async fn connect_tcp(
    host: &str,
    port: u16,
    interface: Option<&str>,
) -> Result<TcpStream, ClientError> {
    let connect_error = |error| ClientError::Connect {
        host: host.to_owned(),
        error,
    };
    let stream = match interface {
        Some(interface) => connect_bound(host, port, interface).await,
        None => TcpStream::connect((host, port)).await,
    }
    .map_err(connect_error)?;
    stream.set_nodelay(true).map_err(connect_error)?;
    Ok(stream)
}

async fn connect_bound(host: &str, port: u16, interface: &str) -> io::Result<TcpStream> {
    let mut failure = io::Error::from(io::ErrorKind::AddrNotAvailable);
    for address in lookup_host((host, port)).await? {
        let socket = if address.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        if !address.ip().is_loopback() {
            socket.bind_device(Some(interface.as_bytes()))?;
        }
        match socket.connect(address).await {
            Ok(stream) => return Ok(stream),
            Err(error) => failure = error,
        }
    }
    Err(failure)
}
