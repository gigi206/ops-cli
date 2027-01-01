//! The proxy's certificate machinery: an ephemeral per-session CA that mints (and caches) a leaf
//! per requested host, the rustls resolver that hands those leaves out by SNI, and the upstream
//! client configs that validate the real server against the bundled roots so the interception
//! never weakens transport security.

use std::collections::HashMap;
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, OnceLock};

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, ExtendedKeyUsagePurpose, IsCa,
    KeyPair, KeyUsagePurpose,
};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use rustls::{
    ClientConfig, ConfigBuilder, ConfigSide, RootCertStore, ServerConfig, WantsVerifier,
    WantsVersions,
};

/// The crypto provider behind every TLS configuration of the proxy, and behind the key of each leaf
/// it mints.
///
/// The one place that names it. Each configuration is handed this provider rather than left to look
/// up a process-wide default, so none of them depends on an install having run first.
fn provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider())))
}

/// The TLS versions rustls enables by default, on a builder that already holds [`provider`].
fn default_versions<S: ConfigSide>(
    builder: ConfigBuilder<S, WantsVersions>,
) -> ConfigBuilder<S, WantsVerifier> {
    #[expect(
        clippy::expect_used,
        reason = "refused only for a provider with no cipher suite or key exchange group for these \
                  versions, and `provider` is a constant that has both"
    )]
    builder
        .with_safe_default_protocol_versions()
        .expect("the provider supports the default TLS versions")
}

/// A client configuration that trusts `roots` and presents no certificate of its own.
pub(super) fn client_tls(roots: RootCertStore) -> ClientConfig {
    default_versions(ClientConfig::builder_with_provider(provider()))
        .with_root_certificates(roots)
        .with_no_client_auth()
}

/// A server configuration that answers each name with a leaf `ca` mints, and asks the client for no
/// certificate.
pub(super) fn server_tls(ca: Arc<Ca>) -> ServerConfig {
    default_versions(ServerConfig::builder_with_provider(provider()))
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(CertResolver::new(ca)))
}

/// A server configuration that presents the leaf `ca` mints for `host`, whatever name the client
/// asks for: what a server holding one certificate does, where [`server_tls`] always has the one it
/// is asked for.
#[cfg(test)]
pub(super) fn server_tls_for(ca: &Ca, host: &str) -> ServerConfig {
    let leaf = ca.leaf_for(host).expect("a leaf for the name");
    default_versions(ServerConfig::builder_with_provider(provider()))
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(leaf)))
}

/// An ephemeral certificate authority: a self-signed CA minted fresh for one proxy session,
/// used to sign per-host leaf certificates on demand. The private key lives only in memory and
/// is never written to the host; its certificate is trusted only inside the cage, so the
/// interception cannot be leveraged against the user's own (Mode-A) traffic.
pub(crate) struct Ca {
    /// The CA certificate together with the signing key behind it — the issuer of every minted
    /// leaf. The key is kept private and never serialized off-process.
    issuer: CertifiedIssuer<'static, KeyPair>,
    /// The CA certificate in DER, appended to each leaf's chain.
    cert_der: CertificateDer<'static>,
    /// The CA certificate in PEM, for injection into the cage trust store.
    cert_pem: String,
    /// Minted leaves, cached by host so a repeated connection reuses one certificate. Bounded at
    /// [`LEAF_CACHE_CAP`] — the key is the attacker-controlled SNI, so it must not grow without end.
    leaves: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

/// The most host leaves cached at once. Past this, a new host is minted per request but not stored,
/// so a flood of unique SNIs from the cage cannot grow host memory without bound. Far above the
/// handful of hosts any real workload contacts.
pub(super) const LEAF_CACHE_CAP: usize = 1024;

// A manual `Debug` that never prints key material — and frees us from requiring `Debug` on the
// rcgen key/cert types. Needed because the resolver that holds a `Ca` must be `Debug`.
impl fmt::Debug for Ca {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ca").finish_non_exhaustive()
    }
}

impl Ca {
    /// Mint a fresh ephemeral CA. The certificate carries the key usages a signing CA needs
    /// (`keyCertSign`); the private key stays in memory for the proxy's lifetime only.
    ///
    /// Neither this certificate nor a leaf is given dates of its own, and `rcgen` writes a span of
    /// centuries: what ends them is the end of the key, with the proxy, and a date close to now
    /// would refuse every handshake of a cage or a tool whose clock is off.
    pub(crate) fn ephemeral() -> io::Result<Self> {
        let key = KeyPair::generate().map_err(io::Error::other)?;
        let mut params = CertificateParams::new(Vec::new()).map_err(io::Error::other)?;
        // A path length of zero: this CA signs leaves and nothing else, so a certificate it issued
        // can never act as an intermediate, whatever that certificate claims.
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params
            .distinguished_name
            .push(DnType::CommonName, "sbx egress proxy CA");
        let issuer = CertifiedIssuer::self_signed(params, key).map_err(io::Error::other)?;
        let cert_der = issuer.der().clone();
        let cert_pem = issuer.pem();
        Ok(Ca {
            issuer,
            cert_der,
            cert_pem,
            leaves: Mutex::new(HashMap::new()),
        })
    }

    /// The CA certificate in PEM — what a launch injects into the cage's trust store so in-cage
    /// tools accept the minted leaves. The private key is deliberately not exposed.
    pub(crate) fn ca_cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// The CA certificate in DER, for adding to a rustls root store (a client that should trust
    /// the minted leaves anchors on this). The launch injects the PEM, not the DER; this serves
    /// the in-process tests that build a client trusting the proxy.
    #[cfg(test)]
    pub(crate) fn ca_cert_der(&self) -> CertificateDer<'static> {
        self.cert_der.clone()
    }

    /// A leaf certificate for `host`, minted on first use and cached thereafter. The returned
    /// [`CertifiedKey`] is what the TLS server hands the client for that host.
    pub(crate) fn leaf_for(&self, host: &str) -> io::Result<Arc<CertifiedKey>> {
        // The cache is the fast path; only a miss does the (relatively costly) keygen + signing.
        //
        // A poisoned lock degrades to minting instead of panicking, like the two other caches this
        // proxy keeps ([`super::dns`] and [`super::pool`]). Nothing here can poison it today —
        // `mint_leaf`, the only fallible step, deliberately runs **outside** the guard, and the
        // critical sections do nothing that unwinds — so this is a property to keep rather than a
        // bug to fix: a `.unwrap()` would turn a future panic in one connection thread into a panic
        // in every later handshake, which is the opposite of what a certificate cache should cost.
        if let Ok(leaves) = self.leaves.lock()
            && let Some(ck) = leaves.get(host)
        {
            return Ok(ck.clone());
        }
        let ck = self.mint_leaf(host)?;
        // The cache key is the attacker-controlled SNI, minted before any policy check, so it must
        // not grow without bound: past the cap, mint per request but stop inserting (a legitimate
        // workload reaches few hosts; only a flood of unique SNIs hits the cap). This bounds host
        // memory; the connection cap bounds the concurrent keygen cost.
        //
        // **Minting before the check stands, and it is a decision rather than an oversight.**
        // Consulting the policy first would mean asking "could any rule admit this host", which no
        // rule matcher answers: a match needs a path, and a rule may carry a prefix or a regex. The
        // only way to ask it is a second reader of the rules beside the one that decides — and a
        // second reader that disagreed would refuse a host the policy allows. What the ordering
        // costs is held by the two caps above rather than by the peer's own effort: the resolver
        // runs while the ClientHello is being processed, before the server's flight, so a peer
        // forces a mint without completing a handshake of its own.
        //
        // What would reopen it: a way to ask the *existing* matcher whether a host is reachable at
        // all — a host-level predicate the decision itself goes through, not a copy of it.
        //
        // Two handshakes for one new host can both miss and both mint. The first to insert wins and
        // the other hands out the winner, so a host is served one certificate, not two.
        if let Ok(mut leaves) = self.leaves.lock() {
            if let Some(winner) = leaves.get(host) {
                return Ok(winner.clone());
            }
            if leaves.len() < LEAF_CACHE_CAP {
                leaves.insert(host.to_string(), ck.clone());
            }
        }
        Ok(ck)
    }

    /// Generate and CA-sign a leaf certificate for `host`, valid for TLS server authentication,
    /// and pair it with a rustls signing key.
    fn mint_leaf(&self, host: &str) -> io::Result<Arc<CertifiedKey>> {
        let leaf_key = KeyPair::generate().map_err(io::Error::other)?;
        let mut params =
            CertificateParams::new(vec![host.to_string()]).map_err(io::Error::other)?;
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        // An Authority Key Identifier naming the signing CA. RFC 5280 §4.2.1.1 requires it on every
        // certificate a conforming CA issues (only a self-signed root may omit it), and OpenSSL 3.6
        // began enforcing that: without it, a client on such a build refuses the leaf outright with
        // `Missing Authority Key Identifier` and cannot reach any inspected host. Not every TLS
        // stack checks, which is exactly why its absence went unnoticed — one stack fails, another
        // does not.
        params.use_authority_key_identifier_extension = true;
        let leaf = params
            .signed_by(&leaf_key, &self.issuer)
            .map_err(io::Error::other)?;

        let leaf_der = leaf.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der()));
        let signing_key = provider()
            .key_provider
            .load_private_key(key_der)
            .map_err(io::Error::other)?;
        // Send the leaf with the CA appended; the client anchors on the CA, so either order of
        // trust resolves — including the CA is robust against clients that build the full chain.
        Ok(Arc::new(CertifiedKey::new(
            vec![leaf_der, self.cert_der.clone()],
            signing_key,
        )))
    }
}

/// A rustls server certificate resolver that mints (and caches) a leaf for whatever host the
/// client requests by SNI. A handshake with no SNI, or a minting failure, resolves to no
/// certificate, which aborts the handshake — fail-closed.
#[derive(Debug)]
pub(crate) struct CertResolver {
    ca: Arc<Ca>,
}

impl CertResolver {
    pub(crate) fn new(ca: Arc<Ca>) -> Self {
        Self { ca }
    }
}

impl ResolvesServerCert for CertResolver {
    fn resolve(&self, client_hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        // rustls hands the SNI over already lowercased, without a trailing dot, and validated as a
        // DNS name; an IP literal in the extension reaches here as no SNI at all.
        let host = client_hello.server_name()?;
        self.ca
            .leaf_for(host)
            .map_err(|e| crate::diag::warn(&no_certificate_warning(host, &e)))
            .ok()
    }
}

/// What [`CertResolver`] warns when it has no certificate for `host`, so the handshake is refused.
/// Separate from the resolver so the text can be tested: no test makes a mint fail.
fn no_certificate_warning(host: &str, e: &io::Error) -> String {
    format!("egress proxy: no certificate for `{host}`, the handshake is refused: {e}")
}

/// The shared client configuration the proxy uses for its own connections to real upstreams:
/// validate the server against the bundled root certificates (`webpki-roots`), so the
/// interception never weakens the transport — a forged or self-signed upstream is rejected
/// exactly as it would be without the proxy.
///
/// It advertises ALPN `http/1.1`, the protocol every connection opened with it speaks, as an
/// HTTP/1.1 client over TLS does: a ClientHello naming no protocol at all is a shape few clients
/// send. A server that does not speak HTTP/1.1 either refuses the offer during the handshake or
/// ignores it and fails on the first request.
///
/// Built once per process and shared: the root store is the same bundled set every time, and a
/// shared config is what lets rustls resume sessions across connections.
pub(crate) fn upstream_config() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    Arc::clone(CONFIG.get_or_init(|| Arc::new(upstream_client(vec![b"http/1.1".to_vec()]))))
}

/// A client config anchored on the bundled roots, advertising `alpn`.
fn upstream_client(alpn: Vec<Vec<u8>>) -> ClientConfig {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let mut cfg = client_tls(roots);
    cfg.alpn_protocols = alpn;
    cfg
}

/// The upstream config for the HTTP/2 branch: identical trust anchoring to [`upstream_config`] (so
/// the interception never weakens transport — a forged upstream is still rejected), but advertising
/// ALPN `h2` so the proxy negotiates HTTP/2 with the real gRPC server. gRPC is HTTP/2 end-to-end;
/// the h2 branch does not translate to HTTP/1.1, so an upstream that will not speak `h2` fails closed.
/// Built once per process and shared, as [`upstream_config`] is.
pub(crate) fn upstream_config_h2() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    Arc::clone(CONFIG.get_or_init(|| Arc::new(upstream_client(vec![b"h2".to_vec()]))))
}

/// A static `ServerName` for a host string, for opening the proxy's upstream connection.
///
/// Shared by the serve loop and the tests so they build it identically.
pub(crate) fn upstream_server_name(host: &str) -> io::Result<ServerName<'static>> {
    ServerName::try_from(host.to_string())
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The warning a handshake with no certificate prints is the bare text: [`crate::diag::warn`]
    /// writes `sbx: warning:`, so a text that opened with `sbx:` would read the prefix twice.
    #[test]
    fn a_handshake_with_no_certificate_warns_in_bare_text() {
        let why = no_certificate_warning("api.example.com", &io::Error::other("refused"));
        assert!(
            why.starts_with("egress proxy: no certificate for `api.example.com`"),
            "{why}"
        );
    }

    /// Every configuration names its provider: building one reads no process-wide default and
    /// leaves none behind.
    #[test]
    fn a_configuration_is_built_without_a_process_wide_provider() {
        let ca = Arc::new(Ca::ephemeral().unwrap());
        ca.leaf_for("leaf.example.com").unwrap();
        let _ = server_tls(ca);
        let _ = client_tls(RootCertStore::empty());
        assert!(CryptoProvider::get_default().is_none());
    }

    /// A tool and an upstream that support the post-quantum hybrid get it from the proxy: its two
    /// configurations, set against each other, agree on that group.
    #[test]
    fn both_sides_of_the_proxy_agree_on_a_post_quantum_key_exchange() {
        let ca = Arc::new(Ca::ephemeral().unwrap());
        let mut roots = RootCertStore::empty();
        roots.add(ca.ca_cert_der()).unwrap();
        let name = upstream_server_name("hybrid.example.com").unwrap();
        let mut client = rustls::ClientConnection::new(Arc::new(client_tls(roots)), name).unwrap();
        let mut server = rustls::ServerConnection::new(Arc::new(server_tls(ca))).unwrap();
        while client.is_handshaking() || server.is_handshaking() {
            let mut wire = Vec::new();
            client.write_tls(&mut wire).unwrap();
            server.read_tls(&mut wire.as_slice()).unwrap();
            server.process_new_packets().unwrap();
            wire.clear();
            server.write_tls(&mut wire).unwrap();
            client.read_tls(&mut wire.as_slice()).unwrap();
            client.process_new_packets().unwrap();
        }
        let hybrid = Some(rustls::NamedGroup::X25519MLKEM768);
        let agreed = |group: Option<&dyn rustls::crypto::SupportedKxGroup>| group.map(|g| g.name());
        assert_eq!(agreed(client.negotiated_key_exchange_group()), hybrid);
        assert_eq!(agreed(server.negotiated_key_exchange_group()), hybrid);
    }

    /// The random generator is built to seed itself from `getrandom`: `.cargo/config.toml` reaches
    /// every build made in this tree, the crate that compiles it included.
    #[test]
    fn the_random_generator_is_built_without_its_timing_seed() {
        assert_eq!(option_env!("AWS_LC_SYS_NO_JITTER_ENTROPY"), Some("1"));
    }

    #[test]
    fn the_upstream_configs_are_built_once_and_shared() {
        assert!(Arc::ptr_eq(&upstream_config(), &upstream_config()));
        assert!(Arc::ptr_eq(&upstream_config_h2(), &upstream_config_h2()));
        assert_eq!(upstream_config().alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert_eq!(upstream_config_h2().alpn_protocols, vec![b"h2".to_vec()]);
    }

    #[test]
    fn handshakes_racing_on_a_new_host_are_served_one_certificate() {
        let ca = Arc::new(Ca::ephemeral().unwrap());
        let start = Arc::new(std::sync::Barrier::new(8));
        let leaves: Vec<Arc<CertifiedKey>> = (0..8)
            .map(|_| {
                let (ca, start) = (Arc::clone(&ca), Arc::clone(&start));
                std::thread::spawn(move || {
                    start.wait();
                    ca.leaf_for("race.example.com").unwrap()
                })
            })
            .collect::<Vec<_>>()
            .into_iter()
            .map(|t| t.join().unwrap())
            .collect();
        let kept = ca.leaf_for("race.example.com").unwrap();
        for leaf in &leaves {
            assert!(
                Arc::ptr_eq(leaf, &kept),
                "a racing handshake was served its own leaf"
            );
        }
    }

    /// The name a leaf is minted for is the cage's to choose, so the leaves kept are bounded: past
    /// the bound a new name still gets a certificate, minted each time and kept nowhere, and the
    /// names already there keep theirs.
    #[test]
    fn leaves_past_the_cap_are_minted_and_not_kept() {
        let ca = Ca::ephemeral().unwrap();
        let first = ca.leaf_for("h0.example.com").unwrap();
        for i in 1..LEAF_CACHE_CAP {
            ca.leaf_for(&format!("h{i}.example.com")).unwrap();
        }
        let kept = || ca.leaves.lock().unwrap().len();
        assert_eq!(kept(), LEAF_CACHE_CAP);
        let past = || ca.leaf_for("past.example.com").unwrap();
        assert!(!Arc::ptr_eq(&past(), &past()));
        assert_eq!(kept(), LEAF_CACHE_CAP);
        assert!(Arc::ptr_eq(&ca.leaf_for("h0.example.com").unwrap(), &first));
    }

    /// Each certificate says what it is for and nothing more: a leaf authenticates a server, and
    /// the CA signs certificates. DER: the extension's identifier, then the value it holds.
    #[test]
    fn each_certificate_is_limited_to_its_use() {
        // `extendedKeyUsage`: `serverAuth` alone.
        const SERVER_AUTH: &[u8] = &[
            0x55, 0x1d, 0x25, 0x04, 0x0c, 0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05,
            0x07, 0x03, 0x01,
        ];
        // `keyUsage`, critical: `keyCertSign` and `cRLSign`.
        const SIGNS: &[u8] = &[
            0x55, 0x1d, 0x0f, 0x01, 0x01, 0xff, 0x04, 0x04, 0x03, 0x02, 0x01, 0x06,
        ];
        let ca = Ca::ephemeral().unwrap();
        let leaf = ca.leaf_for("api.example.com").unwrap();
        let holds = |der: &[u8], what: &[u8]| der.windows(what.len()).any(|w| w == what);
        assert!(holds(leaf.cert[0].as_ref(), SERVER_AUTH));
        assert!(holds(ca.ca_cert_der().as_ref(), SIGNS));
    }

    /// A client that names no host gets no certificate and the handshake ends there: there is no
    /// name to mint one for, nor one to hold the requests that would follow to.
    #[test]
    fn a_client_that_names_no_host_gets_no_certificate() {
        let ca = Arc::new(Ca::ephemeral().unwrap());
        let mut roots = RootCertStore::empty();
        roots.add(ca.ca_cert_der()).unwrap();
        let answered = |names_it: bool| {
            let mut config = client_tls(roots.clone());
            config.enable_sni = names_it;
            let name = upstream_server_name("api.example.com").unwrap();
            let mut client = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
            let served = Arc::new(server_tls(Arc::clone(&ca)));
            let mut server = rustls::ServerConnection::new(served).unwrap();
            let mut hello = Vec::new();
            client.write_tls(&mut hello).unwrap();
            server.read_tls(&mut hello.as_slice()).unwrap();
            server.process_new_packets().map(drop)
        };
        assert!(answered(true).is_ok(), "one that names it is answered");
        assert!(answered(false).is_err());
        let minted = ca.leaves.lock().unwrap();
        assert_eq!(minted.keys().collect::<Vec<_>>(), ["api.example.com"]);
    }

    /// The CA's basicConstraints carries a path length of zero, so nothing it signs can serve as an
    /// intermediate. DER: `SEQUENCE { BOOLEAN TRUE, INTEGER 0 }`; unconstrained it would end after
    /// the boolean (`30 03 01 01 ff`).
    #[test]
    fn the_ca_can_sign_leaves_and_nothing_below_them() {
        const CA_PATHLEN_0: &[u8] = &[0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x00];
        let ca = Ca::ephemeral().unwrap();
        assert!(
            ca.ca_cert_der()
                .as_ref()
                .windows(CA_PATHLEN_0.len())
                .any(|w| w == CA_PATHLEN_0),
            "the CA certificate must constrain its path length to zero"
        );
    }

    #[test]
    fn upstream_config_builds() {
        // Constructing it exercises the provider and the root store load.
        let _ = upstream_config();
        assert!(upstream_server_name("cache.nixos.org").is_ok());
    }

    /// A minted leaf carries an Authority Key Identifier. RFC 5280 §4.2.1.1 requires it on every
    /// certificate a conforming CA issues, and a TLS stack that enforces it (OpenSSL 3.6 onward)
    /// rejects a leaf without one — which makes every inspected host unreachable for that client.
    ///
    /// Checked on the DER because that is what the client parses: the extension's OID is 2.5.29.35,
    /// encoded as the bytes `06 03 55 1d 23`. A self-signed root may omit it, and the CA here does,
    /// so this looks at the leaf specifically.
    #[test]
    fn a_minted_leaf_names_the_authority_that_signed_it() {
        const AKI_OID_DER: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x23];
        let ca = Ca::ephemeral().unwrap();
        let leaf = ca.leaf_for("api.example.com").unwrap();
        let der = leaf.cert.first().expect("a leaf is sent first");
        assert!(
            der.as_ref()
                .windows(AKI_OID_DER.len())
                .any(|w| w == AKI_OID_DER),
            "the leaf must carry an Authority Key Identifier, or a strict TLS stack refuses it"
        );
    }

    /// The leaf's Authority Key Identifier must name *the signing CA*, not merely hold some
    /// identifier: an extension carrying the wrong key satisfies a presence check while still
    /// failing a verifier that walks the chain. The expected value is read from the CA's own
    /// Subject Key Identifier (OID 2.5.29.14) — a different certificate than the one under test,
    /// so neither side of the comparison is derived from the other.
    #[test]
    fn the_leaf_authority_identifier_is_the_signing_ca_own_key_identifier() {
        const SKI_OID_DER: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x0e];
        const AKI_OID_DER: &[u8] = &[0x06, 0x03, 0x55, 0x1d, 0x23];
        let ca = Ca::ephemeral().unwrap();
        let ca_der = ca.ca_cert_der();

        // The extension is `OID, OCTET STRING { OCTET STRING (the identifier) }`, so the identifier
        // starts four bytes past the OID: two for each of the nested tag/length pairs.
        let ski_at = ca_der
            .as_ref()
            .windows(SKI_OID_DER.len())
            .position(|w| w == SKI_OID_DER)
            .expect("the CA carries a Subject Key Identifier");
        let value = &ca_der.as_ref()[ski_at + SKI_OID_DER.len()..];
        let len = *value.get(3).expect("the identifier is length-prefixed") as usize;
        assert_eq!(
            len, 20,
            "a key identifier is a 20-byte SHA-1 of the public key"
        );
        let ca_key_id = value.get(4..4 + len).expect("the identifier is complete");

        let leaf = ca.leaf_for("api.example.com").unwrap();
        let leaf_der = leaf.cert.first().expect("a leaf is sent first");
        let aki_at = leaf_der
            .as_ref()
            .windows(AKI_OID_DER.len())
            .position(|w| w == AKI_OID_DER)
            .expect("the leaf carries an Authority Key Identifier");
        assert!(
            leaf_der.as_ref()[aki_at..]
                .windows(ca_key_id.len())
                .any(|w| w == ca_key_id),
            "the leaf's Authority Key Identifier must hold the CA's key identifier"
        );
    }
}
