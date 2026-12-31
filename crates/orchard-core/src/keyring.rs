use crate::errors::{fail, ErrorCode, OrchardError, Result};
use crate::keys::KeySigner;
use std::process::{Command, Stdio};

pub const KEYRING_SERVICE: &str = "scion-orchard";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyBackend {
    File,
    OsKeyring,
    Auto,
}

impl KeyBackend {
    pub fn from_env() -> Self {
        match std::env::var("ORCHARD_KEY_BACKEND")
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str()
        {
            "keyring" | "os" => Self::OsKeyring,
            "file" | "pem" => Self::File,
            _ => Self::Auto,
        }
    }
}

/// Checks whether a native OS keyring helper is available on this host.
pub fn os_keyring_available() -> bool {
    #[cfg(target_os = "macos")]
    {
        Command::new("security")
            .arg("-h")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
    }
    #[cfg(target_os = "linux")]
    {
        Command::new("secret-tool")
            .arg("--version")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
    }
    #[cfg(target_os = "windows")]
    {
        Command::new("powershell")
            .args(["-NoProfile", "-Command", "exit 0"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        false
    }
}

fn validate_key_label(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return fail(ErrorCode::Usage, "invalid keyring account name");
    }
    Ok(())
}

/// One start of the helper program of the system. Other programs on the computer can read the
/// arguments (and often the environment) of a running program, so what is made here never gets
/// the key: that goes to the input of the helper alone (`helper_input`).
struct HelperRun {
    program: &'static str,
    args: Vec<String>,
    env: Vec<(&'static str, String)>,
}

/// `security -i` reads its commands in lines of at most 4096 bytes.
const MAX_SECURITY_LINE: usize = 4000;

const DPAPI_STORE: &str = r#"
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$raw = [Console]::In.ReadToEnd()
$bytes = [Text.Encoding]::UTF8.GetBytes($raw)
$enc = [Security.Cryptography.ProtectedData]::Protect($bytes, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
$dir = Join-Path $env:LOCALAPPDATA 'scion-orchard-keys'
New-Item -ItemType Directory -Force -Path $dir | Out-Null
[IO.File]::WriteAllBytes((Join-Path $dir "$env:ORCHARD_DPAPI_NAME.dpapi"), $enc)
"#;

/// How the helper of a system (`std::env::consts::OS`) is started. Plain data, so that a test on
/// any computer sees what is started on each of them.
fn helper_run(os: &str, name: &str) -> Result<HelperRun> {
    let words = |list: &[&str]| list.iter().map(ToString::to_string).collect::<Vec<_>>();
    match os {
        "macos" => Ok(HelperRun { program: "security", args: words(&["-i"]), env: vec![] }),
        "linux" => Ok(HelperRun {
            program: "secret-tool",
            args: words(&["store", "--label", &format!("Orchard key {name}"), "service", KEYRING_SERVICE, "account", name]),
            env: vec![],
        }),
        "windows" => Ok(HelperRun {
            program: "powershell",
            args: words(&["-NoProfile", "-Command", DPAPI_STORE]),
            env: vec![("ORCHARD_DPAPI_NAME", name.to_string())],
        }),
        _ => fail(ErrorCode::NotAllowed, "OS keyring not supported on this platform"),
    }
}

/// What the helper of a system reads from its input: the key, and on macOS the command around it.
fn helper_input(os: &str, name: &str, pem: &str) -> Result<String> {
    if os != "macos" {
        return Ok(pem.to_string());
    }
    // In hex the key is one word of one line, with nothing in it to quote.
    let line = format!("add-generic-password -U -s {KEYRING_SERVICE} -a {name} -w {}\n", hex::encode(pem));
    if line.len() > MAX_SECURITY_LINE {
        return fail(ErrorCode::TooBig, "this key is too long for the macOS Keychain helper");
    }
    Ok(line)
}

/// What a helper gives back: the key file text, or its hex (macOS).
fn pem_of_stored(text: &str) -> Result<String> {
    let text = text.trim();
    if text.starts_with("-----BEGIN") {
        return Ok(text.to_string());
    }
    hex::decode(text)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .map(|t| t.trim().to_string())
        .ok_or_else(|| OrchardError::new(ErrorCode::BadSignature, "what the keyring holds is not a key"))
}

/// Stores a signing key's PKCS#8 PEM inside the native OS keyring (macOS Keychain,
/// Linux libsecret `secret-tool`, or Windows DPAPI ProtectedData).
pub fn store_in_os_keyring(name: &str, signer: &KeySigner, passphrase: Option<&str>) -> Result<()> {
    use std::io::Write;
    validate_key_label(name)?;
    let run = helper_run(std::env::consts::OS, name)?;
    let input = helper_input(std::env::consts::OS, name, &signer.to_pkcs8_pem(passphrase)?)?;
    let fault = |e: std::io::Error| OrchardError::new(ErrorCode::Fault, format!("the keyring helper {} failed: {e}", run.program));
    let mut child = Command::new(run.program)
        .args(&run.args)
        .envs(run.env.iter().map(|(k, v)| (*k, v.as_str())))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(fault)?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(input.as_bytes()).map_err(fault)?;
    }
    if !child.wait().map_err(fault)?.success() {
        return fail(ErrorCode::Fault, format!("the keyring helper {} refused to store the key", run.program));
    }
    // `security -i` may end well although its command failed, so the key is read back.
    if std::env::consts::OS == "macos" && load_from_os_keyring(name, passphrase)?.key_id != signer.key_id {
        return fail(ErrorCode::Fault, "the macOS Keychain did not keep the key");
    }
    Ok(())
}

/// Loads a signing key from the native OS keyring (macOS Keychain, Linux `secret-tool`,
/// or Windows DPAPI ProtectedData).
pub fn load_from_os_keyring(name: &str, passphrase: Option<&str>) -> Result<KeySigner> {
    validate_key_label(name)?;
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("security")
            .args(["find-generic-password", "-s", KEYRING_SERVICE, "-a", name, "-w"])
            .output()
            .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("macOS Keychain failed: {e}")))?;
        if !out.status.success() {
            return fail(ErrorCode::Fault, format!("key '{name}' not found in macOS Keychain"));
        }
        let pem = String::from_utf8(out.stdout)
            .map_err(|_| OrchardError::new(ErrorCode::BadSignature, "invalid UTF-8 from Keychain"))?;
        KeySigner::from_pkcs8_pem(&pem_of_stored(&pem)?, passphrase)
    }
    #[cfg(target_os = "linux")]
    {
        let out = Command::new("secret-tool")
            .args(["lookup", "service", KEYRING_SERVICE, "account", name])
            .output()
            .map_err(|e| {
                OrchardError::new(
                    ErrorCode::Fault,
                    format!("Linux secret-tool unavailable: {e}"),
                )
            })?;
        if !out.status.success() || out.stdout.is_empty() {
            return fail(
                ErrorCode::Fault,
                format!("key '{name}' not found in Linux secret-service"),
            );
        }
        let pem = String::from_utf8(out.stdout)
            .map_err(|_| OrchardError::new(ErrorCode::BadSignature, "invalid UTF-8 from secret-tool"))?;
        KeySigner::from_pkcs8_pem(&pem_of_stored(&pem)?, passphrase)
    }
    #[cfg(target_os = "windows")]
    {
        let script = r#"
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Security
$p = Join-Path (Join-Path $env:LOCALAPPDATA 'scion-orchard-keys') "$env:ORCHARD_DPAPI_NAME.dpapi"
if (-not (Test-Path $p)) { exit 2 }
$enc = [IO.File]::ReadAllBytes($p)
$raw = [Security.Cryptography.ProtectedData]::Unprotect($enc, $null, [Security.Cryptography.DataProtectionScope]::CurrentUser)
[Console]::Out.Write([Text.Encoding]::UTF8.GetString($raw))
"#;
        let out = Command::new("powershell")
            .args(["-NoProfile", "-Command", script])
            .env("ORCHARD_DPAPI_NAME", name)
            .output()
            .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("Windows DPAPI failed: {e}")))?;
        if !out.status.success() || out.stdout.is_empty() {
            return fail(
                ErrorCode::Fault,
                format!("key '{name}' not found in Windows DPAPI store"),
            );
        }
        let pem = String::from_utf8(out.stdout)
            .map_err(|_| OrchardError::new(ErrorCode::BadSignature, "invalid UTF-8 from DPAPI"))?;
        KeySigner::from_pkcs8_pem(&pem_of_stored(&pem)?, passphrase)
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (name, passphrase);
        fail(ErrorCode::NotAllowed, "OS keyring not supported on this platform")
    }
}

/// Hardware-key / external signer plug-in hook (e.g., YubiKey / PKCS#11 / ssh-agent wrapper).
/// Invokes an explicit executable binary (no shell interpolation), pipes the message bytes on
/// stdin, and parses a 64-byte raw or 128-hex-char Ed25519 signature from stdout.
pub fn sign_via_external_hook(executable: &str, payload: &[u8]) -> Result<[u8; 64]> {
    use std::io::Write;
    if executable.trim().is_empty()
        || executable.contains('\n')
        || executable.contains('\r')
        || executable.contains('\0')
    {
        return fail(ErrorCode::Usage, "invalid ORCHARD_SIGNER_CMD executable");
    }
    let mut child = Command::new(executable)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            OrchardError::new(
                ErrorCode::Fault,
                format!("external signer '{executable}' failed to spawn: {e}"),
            )
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(payload)
            .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("signer stdin: {e}")))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| OrchardError::new(ErrorCode::Fault, format!("signer wait: {e}")))?;
    if !out.status.success() {
        return fail(ErrorCode::BadSignature, "external hardware signer returned non-zero status");
    }
    if out.stdout.len() == 64 {
        let mut sig = [0u8; 64];
        sig.copy_from_slice(&out.stdout);
        return Ok(sig);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let hex_str = text.trim();
    if hex_str.len() == 128 {
        let raw = hex::decode(hex_str).map_err(|_| OrchardError::new(ErrorCode::BadSignature, "invalid hex from external signer"))?;
        let arr: [u8; 64] = raw
            .try_into()
            .map_err(|_| OrchardError::new(ErrorCode::BadSignature, "external signature must be 64 bytes"))?;
        return Ok(arr);
    }
    fail(
        ErrorCode::BadSignature,
        "external hardware signer must output 64 raw bytes or 128 hex characters",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every form in which the key could be recognised: whole, by line, and each of these in hex.
    fn forms(pem: &str) -> Vec<String> {
        let mut out = vec![pem.to_string()];
        out.extend(pem.lines().filter(|l| !l.starts_with("-----")).map(ToString::to_string));
        let hexed: Vec<String> = out.iter().map(hex::encode).collect();
        out.extend(hexed);
        out
    }

    #[test]
    fn the_key_never_stands_in_the_arguments_of_the_keyring_helper() {
        let signer = KeySigner::generate();
        for passphrase in [None, Some("a long passphrase")] {
            let pem = signer.to_pkcs8_pem(passphrase).unwrap();
            for os in ["macos", "linux", "windows"] {
                let (run, input) = (helper_run(os, "work-key").unwrap(), helper_input(os, "work-key", &pem).unwrap());
                let open = [run.program.to_string()].into_iter().chain(run.args.iter().cloned()).chain(run.env.iter().map(|(k, v)| format!("{k}={v}")));
                for word in open {
                    assert!(!word.contains("PRIVATE KEY"), "{os}: a key file stands in \"{word}\"");
                    for form in forms(&pem) {
                        assert!(!word.contains(&form), "{os}: the key stands in the open");
                    }
                    assert!(passphrase.is_none_or(|p| !word.contains(p)), "{os}: the passphrase stands in the open");
                }
                // And it does reach the helper, whole.
                let sent = input.trim_end().rsplit(' ').next().filter(|_| os == "macos").unwrap_or(&input);
                assert_eq!(pem_of_stored(sent).unwrap(), pem.trim(), "{os}");
            }
        }
    }

    #[test]
    fn the_macos_helper_gets_one_line_and_an_unknown_system_none() {
        let pem = KeySigner::generate().to_pkcs8_pem(None).unwrap();
        let input = helper_input("macos", "work-key", &pem).unwrap();
        assert_eq!(helper_run("macos", "work-key").unwrap().args, ["-i"]);
        assert_eq!(input.matches('\n').count(), 1);
        assert!(input.ends_with('\n'));
        assert_eq!(helper_input("macos", "k", &"x".repeat(5000)).err().unwrap().code, ErrorCode::TooBig);
        assert_eq!(helper_run("plan9", "k").err().unwrap().code, ErrorCode::NotAllowed);
        assert!(pem_of_stored("not a key").is_err());
    }
}
