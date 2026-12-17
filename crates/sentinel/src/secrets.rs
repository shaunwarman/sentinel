//! Secrets come in as files: systemd `LoadCredential=` puts them in
//! `$CREDENTIALS_DIRECTORY`; otherwise `/etc/sentinel/secrets`.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use ed25519_dalek::SigningKey;

pub struct Secrets {
    pub signing: SigningKey,
    pub redact: Vec<u8>,
    pub smtp: Option<String>,
}

pub fn dir(configured: Option<&Path>) -> PathBuf {
    configured
        .map(Path::to_path_buf)
        .or_else(|| std::env::var_os("CREDENTIALS_DIRECTORY").map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("/etc/sentinel/secrets"))
}

/// Credential names (`smtp`) and file names (`smtp`, `signing.key`) both work.
fn read(dir: &Path, names: &[&str]) -> Result<Option<Vec<u8>>> {
    for n in names {
        let p = dir.join(n);
        if p.exists() {
            check_mode(&p)?;
            return Ok(Some(
                fs::read(&p).with_context(|| format!("reading {}", p.display()))?,
            ));
        }
    }
    Ok(None)
}

fn check_mode(p: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::metadata(p)?.permissions().mode();
    if mode & 0o077 != 0 {
        bail!(
            "{} is readable by group or others (mode {:o}); chmod 600 it",
            p.display(),
            mode & 0o777
        );
    }
    Ok(())
}

pub fn load(dir: &Path, need_smtp: bool) -> Result<Secrets> {
    let signing = read(dir, &["signing", "signing.key"])?
        .with_context(|| format!("no signing key in {}", dir.display()))?;
    let signing = sentinel_proto::parse_secret_key(
        std::str::from_utf8(&signing).context("signing key not UTF-8")?,
    )?;
    let mut redact = read(dir, &["redact", "redact.key"])?
        .with_context(|| format!("no redaction key in {}", dir.display()))?;
    while redact.last().is_some_and(|b| b.is_ascii_whitespace()) {
        redact.pop();
    }
    let smtp = match read(dir, &["smtp"])? {
        Some(b) => Some(
            String::from_utf8(b)
                .context("smtp credential not UTF-8")?
                .trim_end()
                .to_string(),
        ),
        None if need_smtp => bail!("no smtp credential in {}", dir.display()),
        None => None,
    };
    Ok(Secrets {
        signing,
        redact,
        smtp,
    })
}

/// Write a new host signing key (and, optionally, a fleet redaction key).
pub fn keygen(out: &Path, host: &str, redact: bool) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    fs::create_dir_all(out)?;
    let write_secret = |name: &str, data: &[u8]| -> Result<()> {
        let p = out.join(name);
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&p)
            .with_context(|| format!("creating {} (refusing to overwrite)", p.display()))?;
        f.write_all(data)?;
        Ok(())
    };
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| anyhow::anyhow!("getrandom: {e}"))?;
    let key = SigningKey::from_bytes(&seed);
    write_secret(
        "signing.key",
        sentinel_proto::format_secret_key(&key).as_bytes(),
    )?;
    let pubtext = sentinel_proto::format_public_key(&key.verifying_key(), host);
    fs::write(out.join(format!("{host}.pub")), &pubtext)?;
    println!(
        "wrote {}/signing.key and {host}.pub (add it to the brain's allowlist)",
        out.display()
    );
    print!("{pubtext}");
    if redact {
        let mut k = [0u8; 32];
        getrandom::getrandom(&mut k).map_err(|e| anyhow::anyhow!("getrandom: {e}"))?;
        write_secret("redact.key", hex::encode(k).as_bytes())?;
        println!(
            "wrote {}/redact.key (fleet-wide: copy the same key to every host)",
            out.display()
        );
    }
    Ok(())
}
