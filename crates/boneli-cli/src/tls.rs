//! The one dial every HTTPS client of this program uses: the image store,
//! and later the artifact fetch and the trust refresh (ADR-093, D7).

use std::collections::BTreeSet;
use std::io;
use std::sync::Arc;
use std::time::Instant;

use boneli_https::{ConnectOptions, Dial, Proxy, Roots, Stream, TlsConfig, TlsDial};
use boneli_oci::{CONNECT_TIMEOUT, HANDSHAKE_TIMEOUT, IO_TIMEOUT};

use crate::config::Tls;
use crate::log::{Level, Log};

/// Dials with the hybrid key exchange, or with the classical one for
/// exactly the hosts the operator listed (ADR-016, D7). A listed name says
/// nothing about its subdomains, and a hybrid handshake that fails is an
/// error, never a second, classical try: whoever can break a handshake
/// could otherwise choose the key exchange. Clones share everything.
#[derive(Debug)]
pub struct KexRouter<D = TlsDial>(Arc<Routes<D>>);

#[derive(Debug)]
struct Routes<D> {
    hybrid: D,
    classical: D,
    classical_hosts: BTreeSet<String>,
    log: Log,
}

impl<D> Clone for KexRouter<D> {
    fn clone(&self) -> KexRouter<D> {
        KexRouter(Arc::clone(&self.0))
    }
}

impl KexRouter {
    /// The router for `tls`, with the Mozilla roots and, when `tls` has a
    /// proxy, through it on both routes (ADR-039, D8).
    pub fn new(tls: &Tls, log: &Log) -> Result<KexRouter, String> {
        let said = |e: boneli_https::Error| format!("tls: {e}");
        let options =
            ConnectOptions::new(CONNECT_TIMEOUT, HANDSHAKE_TIMEOUT, IO_TIMEOUT).map_err(said)?;
        let proxy = match &tls.proxy {
            Some((host, port)) => Some(Proxy::new(host, *port).map_err(said)?),
            None => None,
        };
        let dial = |config: TlsConfig| {
            let config = match &proxy {
                Some(proxy) => config.with_proxy(proxy.clone()),
                None => config,
            };
            TlsDial::new(config, options)
        };
        Ok(KexRouter::over(
            dial(TlsConfig::new(Roots::mozilla()).map_err(said)?),
            dial(TlsConfig::classical(Roots::mozilla()).map_err(said)?),
            tls.classical_hosts.clone(),
            log.clone(),
        ))
    }
}

impl<D: Dial> KexRouter<D> {
    fn over(hybrid: D, classical: D, classical_hosts: BTreeSet<String>, log: Log) -> KexRouter<D> {
        KexRouter(Arc::new(Routes {
            hybrid,
            classical,
            classical_hosts,
            log,
        }))
    }
}

impl<D: Dial> Dial for KexRouter<D> {
    fn dial(&self, host: &str, port: u16, deadline: Instant) -> io::Result<Box<dyn Stream>> {
        let routes = &*self.0;
        let (dial, key_exchange) = if routes.classical_hosts.contains(host) {
            (&routes.classical, "classical")
        } else {
            (&routes.hybrid, "hybrid")
        };
        let fields = [
            ("host", host.into()),
            ("port", u64::from(port).into()),
            ("key_exchange", key_exchange.into()),
        ];
        routes.log.event(Level::Info, "tls.dial", fields);
        dial.dial(host, port, deadline)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::tests::{Lines, text};
    use std::io::Read;
    use std::net::TcpListener;
    use std::sync::Mutex;
    use std::time::Duration;

    /// A dial that fails and notes the host.
    #[derive(Clone, Default)]
    struct Refusing(Arc<Mutex<Vec<String>>>);

    impl Refusing {
        fn hosts(&self) -> Vec<String> {
            self.0.lock().expect("hosts").clone()
        }
    }

    impl Dial for Refusing {
        fn dial(&self, host: &str, _: u16, _: Instant) -> io::Result<Box<dyn Stream>> {
            self.0.lock().expect("hosts").push(host.to_owned());
            Err(io::Error::other("a failed handshake"))
        }
    }

    fn routed(listed: &[&str], dialed: &[&str]) -> (Vec<String>, Vec<String>, Lines) {
        let (log, lines) = Lines::log();
        let (hybrid, classical) = (Refusing::default(), Refusing::default());
        let listed = listed.iter().map(|h| String::from(*h)).collect();
        let router = KexRouter::over(hybrid.clone(), classical.clone(), listed, log).clone();
        for host in dialed {
            assert!(router.dial(host, 443, Instant::now()).is_err());
        }
        (hybrid.hosts(), classical.hosts(), lines)
    }

    #[test]
    fn classical_routing_is_exact() {
        let dialed = [
            "a.example",
            "x.a.example",
            "xa.example",
            "a.example.org",
            "example",
        ];
        let (hybrid, classical, lines) = routed(&["a.example"], &dialed);
        assert_eq!(classical, ["a.example"]);
        assert_eq!(hybrid, dialed[1..]);
        let objects = lines.objects();
        assert_eq!(objects.len(), dialed.len());
        assert_eq!(text(&objects[0], "event"), "tls.dial");
        assert_eq!(text(&objects[0], "key_exchange"), "classical");
        assert_eq!(text(&objects[1], "host"), "x.a.example");
        assert_eq!(text(&objects[1], "key_exchange"), "hybrid");
    }

    #[test]
    fn no_entry_keeps_the_hybrid() {
        let (hybrid, classical, _) = routed(&[], &["a.example", "b.example"]);
        assert_eq!(hybrid.len(), 2);
        assert!(classical.is_empty());
    }

    /// The hybrid's failure is the caller's, after one dial.
    #[test]
    fn no_classical_retry() {
        let (hybrid, classical, _) = routed(&["b.example"], &["a.example"]);
        assert_eq!(hybrid, ["a.example"]);
        assert!(classical.is_empty());
    }

    /// The length of the first TLS record a real router sends to a local
    /// listener as `proxy` says.
    fn first_record(tls: &Tls) -> (usize, Vec<u8>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = listener.local_addr().expect("the address").port();
        let mut tls = tls.clone();
        let proxied = tls.proxy.is_some();
        if let Some(proxy) = &mut tls.proxy {
            proxy.1 = port;
        }
        let server = std::thread::spawn(move || {
            let (mut tcp, _) = listener.accept().expect("accept");
            let mut head = vec![0; 5];
            tcp.read_exact(&mut head).expect("the first bytes");
            usize::from(u16::from_be_bytes([head[3], head[4]]))
                .checked_mul(usize::from(!proxied))
                .map(|n| (n, head))
                .expect("a length")
        });
        let router = KexRouter::new(&tls, &Lines::log().0).expect("a router");
        let deadline = Instant::now() + Duration::from_secs(60);
        assert!(router.dial("127.0.0.1", port, deadline).is_err());
        server.join().expect("the server")
    }

    /// The real configurations on their routes: the ClientHello of the
    /// hybrid carries an ML-KEM-768 key of 1,184 bytes, the classical one
    /// has room for none.
    #[test]
    fn each_route_has_its_key_exchange() {
        let (hybrid, _) = first_record(&Tls::default());
        assert!(hybrid > 1_184, "{hybrid}");
        let (classical, _) = first_record(&Tls {
            classical_hosts: [String::from("127.0.0.1")].into(),
            proxy: None,
        });
        assert!((1..1_184).contains(&classical), "{classical}");
    }

    /// Both routes ask the proxy, not the host.
    #[test]
    fn both_routes_go_through_the_proxy() {
        for listed in [None, Some(String::from("127.0.0.1"))] {
            let (_, head) = first_record(&Tls {
                classical_hosts: listed.into_iter().collect(),
                proxy: Some((String::from("127.0.0.1"), 1)),
            });
            assert_eq!(head, b"CONNE");
        }
    }
}
