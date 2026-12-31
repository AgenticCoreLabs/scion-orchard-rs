use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use orchard_core::errors::{fail, ErrorCode, OrchardError, Result};
use orchard_core::keys::KeySigner;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::rs256::RsaKey;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtHeader {
    pub alg: String,
    #[serde(default)]
    pub typ: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
}

/// "aud" and the scopes are one text or a list of texts. A list is kept as its texts, one a line.
fn texts<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Aud {
        One(String),
        Many(Vec<String>),
    }
    let list = match Aud::deserialize(d)? {
        Aud::One(a) => vec![a],
        Aud::Many(l) => l,
    };
    if list.iter().any(|a| a.contains('\n')) {
        return Err(serde::de::Error::custom("a text of the token holds a line break"));
    }
    Ok(list.join("\n"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwtClaims {
    pub iss: String,
    #[serde(default)]
    pub sub: String,
    #[serde(deserialize_with = "texts")]
    pub aud: String,
    pub exp: i64,
    #[serde(default)]
    pub nbf: i64,
    #[serde(default)]
    pub iat: i64,
    #[serde(default, alias = "scp", deserialize_with = "texts")]
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jti: Option<String>,
}

#[derive(Debug, Clone)]
pub struct JwtVerifierConfig {
    pub public_key: [u8; 32],
    pub issuer: String,
    pub audience: String,
    pub required_scope: Option<String>,
}

/// RFC 7517 JWK entry: Ed25519 (`kty: "OKP"`, `crv: "Ed25519"`, `x`) or RSA (`n`, `e`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct JwkEntry {
    kty: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    crv: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    x: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    n: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    e: Option<String>,
    #[serde(rename = "use", skip_serializing_if = "Option::is_none")]
    usage: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    alg: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct JwksDocument {
    keys: Vec<JwkEntry>,
}

#[derive(Debug, Clone)]
enum LoginKey {
    Ed([u8; 32]),
    Rsa(Box<RsaKey>),
}

impl LoginKey {
    /// The key says how a token is checked, not the token: a token that names the other
    /// algorithm matches no key.
    const fn algorithm(&self) -> &'static str {
        match self {
            Self::Ed(_) => "EdDSA",
            Self::Rsa(_) => "RS256",
        }
    }

    fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        match self {
            Self::Rsa(key) => key.verify(message, signature),
            Self::Ed(key) => match (VerifyingKey::from_bytes(key), Signature::from_slice(signature)) {
                (Ok(vk), Ok(sig)) => vk.verify(message, &sig).is_ok(),
                _ => false,
            },
        }
    }
}

/// The public keys of the login service, by `kid`, so that it can change its keys without a
/// restart of the server.
#[derive(Debug, Clone, Default)]
pub struct JwksKeySet {
    keys: Vec<(Option<String>, JwkEntry, LoginKey)>,
}

impl JwksKeySet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, kid: impl Into<String>, public_key: [u8; 32]) {
        let kid = Some(kid.into());
        let entry = JwkEntry { kty: "OKP".into(), crv: Some("Ed25519".into()), kid: kid.clone(), x: Some(URL_SAFE_NO_PAD.encode(public_key)), ..JwkEntry::default() };
        self.put(kid, entry, LoginKey::Ed(public_key));
    }

    fn put(&mut self, kid: Option<String>, entry: JwkEntry, key: LoginKey) {
        if kid.is_some() {
            self.keys.retain(|(k, _, _)| *k != kid);
        }
        self.keys.push((kid, entry, key));
    }

    /// A key of another kind, or one that is not for signatures, is left out.
    pub fn parse_json(raw: &str) -> Result<Self> {
        let doc: JwksDocument = serde_json::from_str(raw)
            .map_err(|e| OrchardError::new(ErrorCode::Usage, format!("invalid JWKS JSON: {e}")))?;
        let bytes = |text: &Option<String>| {
            URL_SAFE_NO_PAD
                .decode(text.as_deref().unwrap_or("").trim_end_matches('='))
                .map_err(|_| OrchardError::new(ErrorCode::Usage, "invalid base64url in a JWK"))
        };
        let mut set = Self::new();
        for k in doc.keys {
            if k.usage.as_deref().is_some_and(|u| u != "sig") {
                continue;
            }
            let key = if k.kty == "OKP" && k.crv.as_deref() == Some("Ed25519") {
                let key: [u8; 32] = bytes(&k.x)?
                    .try_into()
                    .map_err(|_| OrchardError::new(ErrorCode::Usage, "JWK Ed25519 key must be 32 bytes"))?;
                LoginKey::Ed(key)
            } else if k.kty == "RSA" && k.alg.as_deref().is_none_or(|a| a == "RS256") {
                match RsaKey::new(&bytes(&k.n)?, &bytes(&k.e)?) {
                    Some(key) => LoginKey::Rsa(Box::new(key)),
                    None => continue,
                }
            } else {
                continue;
            };
            set.put(k.kid.clone().filter(|id| !id.is_empty()), k, key);
        }
        if set.keys.is_empty() {
            return fail(ErrorCode::Usage, "the key file holds no Ed25519 key and no RSA key of 2048 bits or more");
        }
        Ok(set)
    }

    pub fn load_file(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("cannot read JWKS file: {e}")))?;
        Self::parse_json(&raw)
    }

    pub fn to_jwks_json(&self) -> Result<String> {
        serde_json::to_string_pretty(&JwksDocument { keys: self.keys.iter().map(|(_, entry, _)| entry.clone()).collect() })
            .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))
    }

    /// The keys a token may have been signed with: the one it names, else each of them.
    fn candidates(&self, kid: Option<&str>) -> Vec<&LoginKey> {
        let named: Vec<&LoginKey> = self.keys.iter().filter(|(k, _, _)| kid.is_some() && k.as_deref() == kid).map(|(_, _, key)| key).collect();
        if named.is_empty() { self.keys.iter().map(|(_, _, key)| key).collect() } else { named }
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// The logins that are refused: token ids (`jti`), and `sub:NAME` for a person whose every
/// token is refused.
#[derive(Debug, Clone, Default)]
pub struct JtiRevocationList {
    revoked: HashSet<String>,
}

impl JtiRevocationList {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn revoke(&mut self, jti: impl Into<String>) {
        self.revoked.insert(jti.into());
    }

    pub fn is_revoked(&self, jti: &str) -> bool {
        self.revoked.contains(jti)
    }
}

/// Mints a short-lived, audience-bound RFC 8037 EdDSA (Ed25519) JWT.
pub fn mint_eddsa_jwt(
    signer: &KeySigner,
    issuer: &str,
    subject: &str,
    audience: &str,
    scope: &str,
    ttl_secs: i64,
    now_secs: i64,
) -> Result<String> {
    mint_eddsa_jwt_with_jti(signer, issuer, subject, audience, scope, ttl_secs, now_secs, None)
}

/// Mints a short-lived, audience-bound RFC 8037 EdDSA JWT with an optional `jti` token ID.
#[allow(clippy::too_many_arguments)]
pub fn mint_eddsa_jwt_with_jti(
    signer: &KeySigner,
    issuer: &str,
    subject: &str,
    audience: &str,
    scope: &str,
    ttl_secs: i64,
    now_secs: i64,
    jti: Option<&str>,
) -> Result<String> {
    if ttl_secs <= 0 || ttl_secs > 86_400 {
        return fail(ErrorCode::Usage, "JWT ttl_secs must be between 1 and 86400");
    }
    let header = JwtHeader {
        alg: "EdDSA".to_string(),
        typ: "JWT".to_string(),
        kid: Some(signer.key_id.clone()),
    };
    let claims = JwtClaims {
        iss: issuer.to_string(),
        sub: subject.to_string(),
        aud: audience.to_string(),
        exp: now_secs + ttl_secs,
        nbf: now_secs,
        iat: now_secs,
        scope: scope.to_string(),
        jti: jti.map(|s| s.to_string()),
    };
    let h_json = serde_json::to_vec(&header)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    let c_json = serde_json::to_vec(&claims)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, e.to_string()))?;
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(&h_json),
        URL_SAFE_NO_PAD.encode(&c_json)
    );
    let sig = signer.sign_raw(signing_input.as_bytes());
    Ok(format!(
        "{}.{}",
        signing_input,
        URL_SAFE_NO_PAD.encode(sig)
    ))
}

/// Verifies an RFC 8037 EdDSA (Ed25519) JWT against issuer, audience, expiration, nbf, and required scope.
pub fn verify_eddsa_jwt(
    token: &str,
    cfg: &JwtVerifierConfig,
    now_secs: i64,
) -> Result<JwtClaims> {
    let mut jwks = JwksKeySet::new();
    jwks.insert("", cfg.public_key);
    verify_jwt(token, &jwks, &cfg.issuer, &cfg.audience, cfg.required_scope.as_deref(), None, now_secs, 0)
}

/// Verifies an EdDSA or RS256 JWT against a rotating JWKS key set and optional list of refused logins.
pub fn verify_eddsa_jwt_with_jwks(
    token: &str,
    jwks: &JwksKeySet,
    issuer: &str,
    audience: &str,
    required_scope: Option<&str>,
    revoked: Option<&JtiRevocationList>,
    now_secs: i64,
) -> Result<JwtClaims> {
    verify_jwt(token, jwks, issuer, audience, required_scope, revoked, now_secs, 0)
}

/// `skew`: how many seconds the clock of the login service may differ from this one.
#[allow(clippy::too_many_arguments)]
fn verify_jwt(
    token: &str,
    jwks: &JwksKeySet,
    issuer: &str,
    audience: &str,
    required_scope: Option<&str>,
    revoked: Option<&JtiRevocationList>,
    now_secs: i64,
    skew: i64,
) -> Result<JwtClaims> {
    let parts: Vec<&str> = token.split('.').collect();
    if parts.len() != 3 {
        return fail(ErrorCode::NotAllowed, "malformed JWT");
    }
    let header_bytes = URL_SAFE_NO_PAD
        .decode(parts[0])
        .map_err(|_| OrchardError::new(ErrorCode::NotAllowed, "invalid JWT header encoding"))?;
    let header: JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| OrchardError::new(ErrorCode::NotAllowed, "invalid JWT header JSON"))?;
    let signature = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|_| OrchardError::new(ErrorCode::NotAllowed, "invalid JWT signature encoding"))?;
    let signed = &token.as_bytes()[..parts[0].len() + 1 + parts[1].len()];
    if !jwks.candidates(header.kid.as_deref()).iter().any(|k| k.algorithm() == header.alg && k.verify(signed, &signature)) {
        return fail(ErrorCode::NotAllowed, "JWT signature verification failed (EdDSA or RS256, by a key of the login service)");
    }

    let claims_bytes = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|_| OrchardError::new(ErrorCode::NotAllowed, "invalid JWT claims encoding"))?;
    let claims: JwtClaims = serde_json::from_slice(&claims_bytes)
        .map_err(|_| OrchardError::new(ErrorCode::NotAllowed, "invalid JWT claims JSON"))?;

    if let (Some(denylist), Some(ref jti)) = (revoked, &claims.jti) {
        if denylist.is_revoked(jti) {
            return fail(ErrorCode::NotAllowed, "JWT token has been revoked (jti)");
        }
    }
    if revoked.is_some_and(|d| d.is_revoked(&format!("sub:{}", claims.sub))) {
        return fail(ErrorCode::NotAllowed, "the login of this person is refused");
    }
    if claims.iss != issuer {
        return fail(ErrorCode::NotAllowed, "JWT issuer mismatch");
    }
    if !claims.aud.split('\n').any(|a| a == audience) {
        return fail(ErrorCode::NotAllowed, "JWT audience mismatch");
    }
    if now_secs >= claims.exp.saturating_add(skew) {
        return fail(ErrorCode::NotAllowed, "JWT token expired");
    }
    if claims.nbf > 0 && now_secs + skew < claims.nbf {
        return fail(ErrorCode::NotAllowed, "JWT token not yet valid");
    }
    if let Some(req_scope) = required_scope {
        let has_scope = claims
            .scope
            .split_whitespace()
            .any(|s| s == req_scope || s == "orchard:admin");
        if !has_scope {
            return fail(
                ErrorCode::NotAllowed,
                format!("JWT missing required scope '{req_scope}'"),
            );
        }
    }
    Ok(claims)
}

/// Zero-restart hot-reloading JWKS + `jti` revocation state backed by atomic files on disk.
/// Checks file modification times (`mtime`) and swaps in-memory key/denylist state without
/// dropping in-flight requests or restarting the server.
pub struct HotReloadAuthState {
    jwks_path: std::path::PathBuf,
    jti_path: Option<std::path::PathBuf>,
    jwks: std::sync::RwLock<(Option<std::time::SystemTime>, JwksKeySet)>,
    denylist: std::sync::RwLock<(Option<std::time::SystemTime>, JtiRevocationList)>,
}

impl HotReloadAuthState {
    pub fn load(jwks_path: std::path::PathBuf, jti_path: Option<std::path::PathBuf>) -> Result<Self> {
        let initial_jwks = JwksKeySet::load_file(&jwks_path)?;
        let jwks_mtime = std::fs::metadata(&jwks_path).and_then(|m| m.modified()).ok();
        let (jti_mtime, initial_jti) = if let Some(ref jp) = jti_path {
            // (A list that is named and not there must not mean "nobody is refused".)
            if !jp.exists() {
                return fail(ErrorCode::Usage, format!("the list of refused logins {} is not there, so a refused login would pass. Check the path; if nobody was refused yet, make an empty file with this name", jp.display()));
            }
            let mt = std::fs::metadata(jp).and_then(|m| m.modified()).ok();
            (mt, load_jti_denylist_file(jp)?)
        } else {
            (None, JtiRevocationList::new())
        };
        Ok(Self {
            jwks_path,
            jti_path,
            jwks: std::sync::RwLock::new((jwks_mtime, initial_jwks)),
            denylist: std::sync::RwLock::new((jti_mtime, initial_jti)),
        })
    }

    /// Checks `mtime` on JWKS and `jti` denylist files and atomically reloads if updated.
    /// A file that cannot be read now changes nothing of the other one.
    pub fn reload_if_changed(&self) -> Result<bool> {
        let refused = self.reload_denylist()?;
        Ok(self.reload_keys()? || refused)
    }

    fn reload_keys(&self) -> Result<bool> {
        let mut reloaded = false;
        if let Ok(meta) = std::fs::metadata(&self.jwks_path) {
            if let Ok(mt) = meta.modified() {
                let needs = self
                    .jwks
                    .read()
                    .map(|g| g.0 != Some(mt))
                    .unwrap_or(true);
                if needs {
                    let fresh = JwksKeySet::load_file(&self.jwks_path)?;
                    if let Ok(mut w) = self.jwks.write() {
                        *w = (Some(mt), fresh);
                        reloaded = true;
                    }
                }
            }
        }
        Ok(reloaded)
    }

    fn reload_denylist(&self) -> Result<bool> {
        let mut reloaded = false;
        if let Some(ref jp) = self.jti_path {
            if let Ok(meta) = std::fs::metadata(jp) {
                if let Ok(mt) = meta.modified() {
                    let needs = self
                        .denylist
                        .read()
                        .map(|g| g.0 != Some(mt))
                        .unwrap_or(true);
                    if needs {
                        let fresh = load_jti_denylist_file(jp)?;
                        if let Ok(mut w) = self.denylist.write() {
                            *w = (Some(mt), fresh);
                            reloaded = true;
                        }
                    }
                }
            }
        }
        Ok(reloaded)
    }

    pub fn verify_bearer(
        &self,
        token: &str,
        issuer: &str,
        audience: &str,
        required_scope: Option<&str>,
        now_secs: i64,
    ) -> Result<JwtClaims> {
        self.verify_with(token, issuer, audience, required_scope, now_secs, 0)
    }

    fn verify_with(&self, token: &str, issuer: &str, audience: &str, required_scope: Option<&str>, now_secs: i64, skew: i64) -> Result<JwtClaims> {
        let _ = self.reload_denylist();
        let _ = self.reload_keys();
        let jwks_guard = self
            .jwks
            .read()
            .map_err(|_| OrchardError::new(ErrorCode::Fault, "JWKS lock poisoned"))?;
        let jti_guard = self
            .denylist
            .read()
            .map_err(|_| OrchardError::new(ErrorCode::Fault, "JTI lock poisoned"))?;
        verify_jwt(token, &jwks_guard.1, issuer, audience, required_scope, Some(&jti_guard.1), now_secs, skew)
    }
}

/// How a server checks who calls.
#[derive(Clone)]
pub enum Login {
    One(JwtVerifierConfig),
    /// The login of the company: the rule book names issuer and audience, two files hold the keys
    /// of the login service and the refused logins.
    Company { files: Arc<HotReloadAuthState>, issuer: String, audience: String },
}

const CLOCK_SKEW_SECS: i64 = 30;

impl Login {
    pub fn check(&self, token: &str, now_secs: i64) -> Result<JwtClaims> {
        match self {
            Self::One(cfg) => verify_eddsa_jwt(token, cfg, now_secs),
            Self::Company { files, issuer, audience } => files.verify_with(token, issuer, audience, None, now_secs, CLOCK_SKEW_SECS),
        }
    }

    /// What is missing for this call, or None. This server hands out a store as a whole and
    /// takes whole records, without asking which builder calls. So the login of a colleague
    /// opens only the joining; to read or to write the store, the login service must give the
    /// scope for it.
    pub fn missing_scope(&self, claims: &JwtClaims, method: &str, path: &str) -> Option<&'static str> {
        if matches!(self, Self::One(_)) || matches!(path, "/join" | "/status" | "/metrics") {
            return None;
        }
        let holds = |scope: &str| claims.scope.split_whitespace().any(|s| s == scope || s == "orchard:admin");
        if method == "POST" {
            return (!holds("orchard:write")).then_some("orchard:write");
        }
        (!holds("orchard:read") && !holds("orchard:write")).then_some("orchard:read")
    }
}

/// The login of a server, from the rule book of its store and the two files. None: the
/// company has no login set, and gave no key file. Whatever is set by half is refused, so that
/// a server never runs open while its owner believes it asks for the login.
pub fn company_login(issuer: &str, audience: &str, jwks: Option<PathBuf>, denylist: Option<PathBuf>) -> Result<Option<Login>> {
    if issuer.is_empty() && audience.is_empty() && jwks.is_none() {
        return Ok(None);
    }
    if issuer.is_empty() || audience.is_empty() {
        return fail(ErrorCode::Usage, "the login is not set up: the rule book needs both login.issuer and login.audience (orchard rules set, or orchard company setup)");
    }
    let Some(jwks) = jwks else {
        return fail(ErrorCode::Usage, "this store asks for the company login, and the server has no keys to check it with: give the key file of your login service with --jwks FILE (or set ORCHARD_JWKS_FILE)");
    };
    let files = HotReloadAuthState::load(jwks, denylist).map_err(|e| OrchardError::new(ErrorCode::Usage, format!("the login cannot be checked: {}", e.message)))?;
    Ok(Some(Login::Company { files: Arc::new(files), issuer: issuer.to_string(), audience: audience.to_string() }))
}

pub fn load_jti_denylist_file(path: &Path) -> Result<JtiRevocationList> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("cannot read jti denylist: {e}")))?;
    let mut list = JtiRevocationList::new();
    let raw = raw.trim();
    if raw.starts_with('[') || raw.starts_with('{') {
        let doc: serde_json::Value = serde_json::from_str(raw).map_err(|e| OrchardError::new(ErrorCode::Usage, format!("the list of refused logins is not readable: {e}")))?;
        let names = doc.get("revoked").unwrap_or(&doc).as_array().cloned().unwrap_or_default();
        names.iter().filter_map(serde_json::Value::as_str).filter(|t| !t.is_empty()).for_each(|t| list.revoke(t));
        return Ok(list);
    }
    for line in raw.lines() {
        let t = line.trim();
        if !t.is_empty() && !t.starts_with('#') {
            list.revoke(t);
        }
    }
    Ok(list)
}
