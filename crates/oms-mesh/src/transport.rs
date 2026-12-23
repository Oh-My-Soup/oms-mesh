//! Byte streams between mesh programs: TCP, a socket for programs of the same user, or memory.
//!
//! A stream proves nothing about the other side, whatever its address is. That is the job of the
//! [handshake](crate::protocol).

use std::{fmt, io, net::SocketAddr, path::PathBuf, str::FromStr, time::Duration};

use oms_platform_ipc::{LocalListener, LocalStream};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::{TcpListener, TcpStream},
    time::timeout,
};

use crate::{
    address::{printable, serde_as_text},
    error::MeshError,
};

/// Longest time to open a connection.
const CONNECT_DEADLINE: Duration = Duration::from_secs(10);
/// Bytes that an in-memory stream holds before its writer has to wait.
const MEMORY_BUFFER_BYTES: usize = 64 * 1024;
const LOCAL_PREFIX: &str = "unix:";

pub(crate) type BoxedReader = Box<dyn AsyncRead + Send + Unpin>;
pub(crate) type BoxedWriter = Box<dyn AsyncWrite + Send + Unpin>;

/// Both halves of a connection before anybody has proved an identity.
pub struct RawStream {
    pub(crate) reader: BoxedReader,
    pub(crate) writer: BoxedWriter,
}

impl fmt::Debug for RawStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RawStream")
    }
}

impl RawStream {
    pub fn new(stream: impl AsyncRead + AsyncWrite + Send + 'static) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: Box::new(Box::pin(reader)),
            writer: Box::new(Box::pin(writer)),
        }
    }

    /// Two streams that are connected to each other, without any network.
    pub fn pair() -> (Self, Self) {
        let (left, right) = tokio::io::duplex(MEMORY_BUFFER_BYTES);
        (Self::new(left), Self::new(right))
    }
}

/// Where a mesh program can be reached: `host:port`, or `unix:<path>` for programs of the same
/// user. On Windows the path names a pipe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    Tcp(String),
    Local(PathBuf),
}

impl Endpoint {
    pub async fn connect(&self) -> Result<RawStream, MeshError> {
        let connecting = async {
            match self {
                Self::Tcp(address) => {
                    let stream = TcpStream::connect(address).await?;
                    stream.set_nodelay(true)?;
                    Ok(RawStream::new(stream))
                }
                Self::Local(path) => LocalStream::connect(path).await.map(RawStream::new),
            }
        };
        timeout(CONNECT_DEADLINE, connecting)
            .await
            .map_err(|_| MeshError::Timeout("connecting"))?
            .map_err(|error: io::Error| {
                let text = format!("cannot connect to {self}: {error}");
                MeshError::Io(io::Error::new(error.kind(), text))
            })
    }

    /// Whether this stands for all addresses of the machine. A program can listen there, but
    /// nobody can connect to it from elsewhere.
    pub(crate) fn is_wildcard(&self) -> bool {
        match self {
            Self::Tcp(address) => address
                .parse::<SocketAddr>()
                .is_ok_and(|address| address.ip().is_unspecified()),
            Self::Local(_) => false,
        }
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp(address) => f.write_str(address),
            Self::Local(path) => write!(f, "{LOCAL_PREFIX}{}", path.display()),
        }
    }
}

impl FromStr for Endpoint {
    type Err = MeshError;

    fn from_str(text: &str) -> Result<Self, MeshError> {
        if let Some(path) = text.strip_prefix(LOCAL_PREFIX) {
            if path.is_empty() {
                return Err(MeshError::invalid("address", "the path is empty"));
            }
            return Ok(Self::Local(path.into()));
        }
        let has_port = text
            .rsplit_once(':')
            .is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok());
        if has_port && text.len() <= 256 && !text.contains(|ch: char| ch.is_control()) {
            Ok(Self::Tcp(text.to_owned()))
        } else {
            Err(MeshError::invalid(
                "address",
                format!("`{}` is not `<host>:<port>`", printable(text)),
            ))
        }
    }
}

serde_as_text!(Endpoint);

/// Accepts connections at an [`Endpoint`].
#[derive(Debug)]
pub enum MeshListener {
    Tcp(TcpListener),
    Local {
        listener: LocalListener,
        path: PathBuf,
    },
}

impl MeshListener {
    /// Starts to listen. With port 0 the system chooses a free port.
    pub async fn bind(endpoint: &Endpoint) -> Result<Self, MeshError> {
        let bound = match endpoint {
            Endpoint::Tcp(address) => TcpListener::bind(address).await.map(Self::Tcp),
            Endpoint::Local(path) => LocalListener::bind(path).map(|listener| Self::Local {
                listener,
                path: path.clone(),
            }),
        };
        bound.map_err(|error| {
            let text = format!("cannot listen at {endpoint}: {error}");
            MeshError::Io(io::Error::new(error.kind(), text))
        })
    }

    /// The address with the port that the system chose.
    pub fn endpoint(&self) -> Result<Endpoint, MeshError> {
        match self {
            Self::Tcp(listener) => Ok(Endpoint::Tcp(listener.local_addr()?.to_string())),
            Self::Local { path, .. } => Ok(Endpoint::Local(path.clone())),
        }
    }

    /// Waits for the next connection. Fails if the system cannot accept any at the moment.
    pub async fn accept(&mut self) -> Result<RawStream, MeshError> {
        loop {
            let accepted = match self {
                Self::Tcp(listener) => listener.accept().await.map(|(stream, _)| {
                    // This can only fail because the client is gone already.
                    let is_ready = stream.set_nodelay(true).is_ok();
                    is_ready.then(|| RawStream::new(stream))
                }),
                Self::Local { listener, .. } => listener
                    .accept()
                    .await
                    .map(|(stream, _)| Some(RawStream::new(stream))),
            };
            match accepted {
                Ok(Some(stream)) => return Ok(stream),
                // A client that gives up must not hold up the others.
                Ok(None) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionAborted | io::ErrorKind::ConnectionReset
                    ) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_need_a_port_or_a_path() {
        for text in ["127.0.0.1:7946", "[::1]:7946", "mesh.example.com:1"] {
            let endpoint: Endpoint = text.parse().unwrap();
            assert_eq!(endpoint, Endpoint::Tcp(text.into()));
            assert_eq!(endpoint.to_string(), text);
        }
        assert_eq!(
            "unix:/run/mesh.sock".parse::<Endpoint>().unwrap(),
            Endpoint::Local("/run/mesh.sock".into())
        );
        for text in ["", "host", ":1", "host:", "host:99999", "unix:"] {
            assert!(text.parse::<Endpoint>().is_err(), "{text:?}");
        }
    }

    #[test]
    fn only_an_address_of_one_machine_can_be_announced() {
        let is_wildcard = |text: &str| text.parse::<Endpoint>().unwrap().is_wildcard();
        for text in ["0.0.0.0:7946", "[::]:7946"] {
            assert!(is_wildcard(text), "{text}");
        }
        for text in [
            "127.0.0.1:7946",
            "mesh.example.com:7946",
            "unix:/run/mesh.sock",
        ] {
            assert!(!is_wildcard(text), "{text}");
        }
    }
}
