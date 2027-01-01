use std::path::PathBuf;

pub struct Verifier {
    directory: PathBuf,
    pub certificate_sha256: String,
}

impl Drop for Verifier {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.directory.join("image.efi"));
        let _ = std::fs::remove_file(self.directory.join("cert.pem"));
        let _ = std::fs::remove_dir(&self.directory);
    }
}

impl Verifier {
    #[cfg(not(target_os = "linux"))]
    pub fn new(_: &[u8]) -> Result<Self, String> {
        Err("certificate verification requires Linux and sbsigntool".into())
    }

    #[cfg(target_os = "linux")]
    pub fn new(cert: &[u8]) -> Result<Self, String> {
        use std::os::unix::fs::DirBuilderExt;
        use std::time::{SystemTime, UNIX_EPOCH};

        let pem = std::str::from_utf8(cert)
            .map_err(|_| "expected a PEM certificate")?
            .trim();
        if !pem.starts_with("-----BEGIN CERTIFICATE-----")
            || !pem.ends_with("-----END CERTIFICATE-----")
            || pem.matches("-----BEGIN ").count() != 1
            || pem.matches("-----END ").count() != 1
        {
            return Err("supply exactly one public PEM certificate".into());
        }
        if !std::path::Path::new("/usr/bin/sbverify").is_file() {
            return Err("missing /usr/bin/sbverify (sbsigntool)".into());
        }
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|e| e.to_string())?;
        let directory = PathBuf::from(format!(
            "/tmp/bootwarden-{}-{}",
            std::process::id(),
            stamp.as_nanos()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .map_err(|e| e.to_string())?;
        let verifier = Self {
            directory,
            certificate_sha256: crate::pe::hash(cert),
        };
        std::fs::write(verifier.directory.join("cert.pem"), cert).map_err(|e| e.to_string())?;
        if !verifier.run("/usr/bin/openssl", &["x509", "-in", "cert.pem", "-noout"])? {
            return Err("could not parse PEM certificate".into());
        }
        Ok(verifier)
    }

    fn run(&self, tool: &str, args: &[&str]) -> Result<bool, String> {
        use std::process::{Command, Stdio};
        use std::time::{Duration, Instant};
        let mut child = Command::new(tool)
            .args(args)
            .current_dir(&self.directory)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("{tool}: {e}"))?;
        let start = Instant::now();
        loop {
            match child.try_wait() {
                Ok(Some(status)) => {
                    return match status.code() {
                        Some(0) => Ok(true),
                        Some(1) => Ok(false),
                        _ => Err(format!("{tool}: {status}")),
                    }
                }
                Ok(None) if start.elapsed() < Duration::from_secs(15) => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("{tool}: timeout or wait failure"));
                }
            }
        }
    }

    pub fn verify(&self, image: &[u8]) -> Result<bool, String> {
        let path = self.directory.join("image.efi");
        std::fs::write(&path, image).map_err(|e| e.to_string())?;
        let result = self.run("/usr/bin/sbverify", &["--cert", "cert.pem", "image.efi"]);
        std::fs::remove_file(path).map_err(|e| e.to_string())?;
        result
    }
}
