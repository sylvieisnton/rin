// Copyright (c) 2026 Rin contributors
// SPDX-License-Identifier: AGPL-3.0-only

use std::path::Path;
use std::pin::Pin;
use std::time::Duration;

use btls::pkey::{PKey, Private};
use btls::ssl::{AlpnError, Ssl, SslAcceptor, SslMethod, SslVersion, select_next_proto};
use btls::x509::X509;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_btls::SslStream;

use crate::config::read_bounded;
use crate::credentials::read_secret;
use crate::error::ServerError;

pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_CERTIFICATE_SIZE: usize = 65_536;
const HTTPS_PROTOCOLS: &[u8] = b"\x02h2\x08http/1.1";
const DIRECT_PROTOCOLS: &[u8] = b"\x08http/1.1";

#[derive(Clone)]
pub struct TlsServer {
    https: SslAcceptor,
    direct: SslAcceptor,
}

impl TlsServer {
    pub fn new(certificate_file: &Path, private_key_file: &Path) -> Result<Self, ServerError> {
        let chain = X509::stack_from_pem(&read_bounded(certificate_file, MAX_CERTIFICATE_SIZE)?)?;
        if chain.is_empty() {
            return Err(ServerError::InvalidCertificate {
                path: certificate_file.to_owned(),
            });
        }
        let private_key = PKey::private_key_from_pem(&read_secret(private_key_file)?)?;
        Ok(Self {
            https: acceptor(&chain, &private_key, HTTPS_PROTOCOLS)?,
            direct: acceptor(&chain, &private_key, DIRECT_PROTOCOLS)?,
        })
    }

    pub async fn accept(&self, stream: TcpStream) -> Result<SslStream<TcpStream>, ServerError> {
        handshake(&self.https, stream).await
    }

    pub async fn accept_direct(
        &self,
        stream: TcpStream,
    ) -> Result<SslStream<TcpStream>, ServerError> {
        handshake(&self.direct, stream).await
    }
}

fn acceptor(
    chain: &[X509],
    private_key: &PKey<Private>,
    protocols: &'static [u8],
) -> Result<SslAcceptor, ServerError> {
    let mut builder = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
    builder.set_min_proto_version(Some(SslVersion::TLS1_3))?;
    builder.set_max_proto_version(Some(SslVersion::TLS1_3))?;
    let mut chain = chain.iter();
    if let Some(certificate) = chain.next() {
        builder.set_certificate(certificate)?;
    }
    for intermediate in chain {
        builder.add_extra_chain_cert(intermediate.clone())?;
    }
    builder.set_private_key(private_key)?;
    builder.check_private_key()?;
    builder.set_alpn_select_callback(move |_, offered| {
        select_next_proto(protocols, offered).ok_or(AlpnError::ALERT_FATAL)
    });
    Ok(builder.build())
}

async fn handshake(
    acceptor: &SslAcceptor,
    stream: TcpStream,
) -> Result<SslStream<TcpStream>, ServerError> {
    let mut stream = SslStream::new(Ssl::new(acceptor.context())?, stream)?;
    timeout(HANDSHAKE_TIMEOUT, Pin::new(&mut stream).accept())
        .await
        .map_err(|_| ServerError::TlsTimeout)??;
    Ok(stream)
}
