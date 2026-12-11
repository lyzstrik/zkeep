use super::*;
use crate::config::expand_path;
use ssh2::{CheckResult, ErrorCode, KnownHostFileKind, OpenFlags, OpenType, Session, Sftp};
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

pub(super) struct SftpBackend {
    id: String,
    host: String,
    port: u16,
    user: String,
    root: PathBuf,
    key: Option<PathBuf>,
    password_env: Option<String>,
    password_secret: String,
}

impl SftpBackend {
    pub(super) fn new(cfg: &StorageConfig) -> Result<Self> {
        Ok(Self {
            id: cfg.id.clone(),
            host: required(cfg, &cfg.sftp_host, "sftp_host")?,
            port: cfg.sftp_port.unwrap_or(22),
            user: required(cfg, &cfg.sftp_user, "sftp_user")?,
            root: cfg.sftp_path.as_deref().unwrap_or(".").into(),
            key: cfg
                .sftp_key_path
                .as_deref()
                .map(|key| expand_path(key, None)),
            password_env: cfg.sftp_password_env.clone(),
            password_secret: cfg
                .sftp_password_secret
                .clone()
                .unwrap_or_else(|| format!("{}/password", cfg.id)),
        })
    }

    fn error(&self, error: impl ToString) -> ZkeepError {
        storage_error(&self.id, error)
    }

    fn tcp(&self) -> io::Result<TcpStream> {
        use std::net::ToSocketAddrs;
        let mut last_error = io::Error::new(io::ErrorKind::NotFound, "no addresses for SFTP host");
        for addr in (self.host.as_str(), self.port).to_socket_addrs()? {
            match TcpStream::connect_timeout(&addr, Duration::from_secs(3)) {
                Ok(tcp) => return Ok(tcp),
                Err(error) => last_error = error,
            }
        }
        Err(last_error)
    }

    fn connect(&self) -> Result<Sftp> {
        let mut session = Session::new().map_err(|error| self.error(error))?;
        session.set_tcp_stream(self.tcp()?);
        session.set_timeout(30_000);
        session.handshake().map_err(|error| self.error(error))?;

        // Check the server's identity before sending credentials or using the agent.
        let (key, _) = session
            .host_key()
            .ok_or_else(|| self.error("missing SSH host key"))?;
        let mut hosts = session.known_hosts().map_err(|error| self.error(error))?;
        let known_hosts = dirs::home_dir()
            .ok_or_else(|| self.error("no home directory for SSH known_hosts"))?
            .join(".ssh/known_hosts");
        hosts
            .read_file(&known_hosts, KnownHostFileKind::OpenSSH)
            .map_err(|error| self.error(error))?;
        if !matches!(
            hosts.check_port(&self.host, self.port, key),
            CheckResult::Match
        ) {
            return Err(self.error(format!(
                "SSH host key is untrusted for {}:{}",
                self.host, self.port
            )));
        }

        if let Some(key) = &self.key {
            let _ = session.userauth_pubkey_file(&self.user, None, key, None);
        }
        if !session.authenticated() {
            let _ = session.userauth_agent(&self.user);
        }
        if !session.authenticated()
            && let Some(password) = crate::secrets::resolve_secret_with_default_config(
                &self.password_secret,
                self.password_env.as_deref(),
            )?
        {
            let _ = session.userauth_password(&self.user, password.as_str());
        }
        if !session.authenticated() {
            return Err(self.error("SSH authentication failed"));
        }
        session.sftp().map_err(|error| self.error(error))
    }

    fn mkdir_all(&self, sftp: &Sftp, path: &Path) -> Result<()> {
        if path.as_os_str().is_empty() {
            return Ok(());
        }
        match sftp.stat(path) {
            Ok(stat) if stat.is_dir() => Ok(()),
            Ok(_) => Err(self.error(format!("{} is not a directory", path.display()))),
            Err(error) if missing(&error) => {
                if let Some(parent) = path.parent() {
                    self.mkdir_all(sftp, parent)?;
                }
                match sftp.mkdir(path, 0o700) {
                    Err(_) if sftp.stat(path).is_ok_and(|stat| stat.is_dir()) => Ok(()),
                    result => result.map_err(|error| self.error(error)),
                }
            }
            Err(error) => Err(self.error(error)),
        }
    }

    fn write_atomic(&self, sftp: &Sftp, dest: &Path, mut source: impl Read) -> Result<()> {
        let temp = tempfile::Builder::new().prefix(".zkeep.tmp.").tempfile()?;
        let remote_temp = dest.with_file_name(temp.path().file_name().expect("temporary filename"));
        let mut output = sftp
            .open_mode(
                &remote_temp,
                OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUSIVE,
                0o600,
                OpenType::File,
            )
            .map_err(|error| self.error(error))?;
        let result = (|| {
            io::copy(&mut source, &mut output)?;
            output.flush()?;
            output.close().map_err(|error| self.error(error))?;
            sftp.rename(&remote_temp, dest, None)
                .map_err(|error| self.error(error))
        })();
        if result.is_err() {
            drop(output);
            let _ = sftp.unlink(&remote_temp);
        }
        result
    }

    fn digest(&self, sftp: &Sftp, path: &Path) -> Result<Option<String>> {
        match sftp.open(path) {
            Ok(file) => {
                let mut text = String::new();
                file.take(4096).read_to_string(&mut text)?;
                Ok(Some(sidecar_hash(&text)?.to_owned()))
            }
            Err(error) if missing(&error) => Ok(None),
            Err(error) => Err(self.error(error)),
        }
    }
}

fn missing(error: &ssh2::Error) -> bool {
    matches!(error.code(), ErrorCode::SFTP(2 | 10))
}

impl StorageBackend for SftpBackend {
    fn id(&self) -> &str {
        &self.id
    }

    fn kind(&self) -> StorageKind {
        StorageKind::Sftp
    }

    fn endpoint_display(&self) -> String {
        format!(
            "{}@{}:{} {}",
            self.user,
            self.host,
            self.port,
            self.root.display()
        )
    }

    fn is_available(&self) -> bool {
        self.tcp().is_ok()
    }

    fn healthcheck(&self) -> Result<String> {
        let sftp = self.connect()?;
        self.mkdir_all(&sftp, &self.root)?;
        let probe = tempfile::Builder::new()
            .prefix(".zkeep-probe.tmp.")
            .tempfile()?;
        let path = self
            .root
            .join(probe.path().file_name().expect("probe filename"));
        self.write_atomic(&sftp, &path, &b"zkeep"[..])?;
        sftp.unlink(&path).map_err(|error| self.error(error))?;
        Ok("SFTP directory writable".into())
    }

    fn upload(&self, local_file: &Path, remote_key: &str, expected_blake3: &str) -> Result<()> {
        let key = sanitize_remote_key(remote_key)?;
        let (digest, _) = verify_file(local_file, expected_blake3)?;
        let sftp = self.connect()?;
        let dest = self.root.join(&key);
        self.mkdir_all(&sftp, dest.parent().expect("object has a parent directory"))?;
        self.write_atomic(&sftp, &dest, File::open(local_file)?)?;
        self.write_atomic(
            &sftp,
            &self.root.join(format!("{key}.blake3")),
            sidecar_text(&key, &digest).as_bytes(),
        )
    }

    fn download(&self, remote_key: &str, dest_file: &Path) -> Result<()> {
        let key = sanitize_remote_key(remote_key)?;
        let sftp = self.connect()?;
        let mut source = sftp
            .open(self.root.join(&key))
            .map_err(|error| self.error(error))?;
        let mut temp = temp_for(dest_file)?;
        io::copy(&mut source, &mut temp)?;
        if let Some(digest) = self.digest(&sftp, &self.root.join(format!("{key}.blake3")))? {
            verify_file(temp.path(), &digest)?;
        }
        publish(temp, dest_file)
    }

    fn list(&self, prefix: &str) -> Result<Vec<RemoteObject>> {
        let prefix = sanitize_prefix(prefix)?;
        let sftp = self.connect()?;
        let start = if prefix.is_empty() {
            self.root.clone()
        } else {
            self.root.join(prefix)
        };
        let stat = match sftp.lstat(&start) {
            Ok(stat) => stat,
            Err(error) if missing(&error) => return Ok(Vec::new()),
            Err(error) => return Err(self.error(error)),
        };
        let mut entries = vec![(start, stat)];
        let mut objects = Vec::new();
        while let Some((path, stat)) = entries.pop() {
            let relative = path
                .strip_prefix(&self.root)
                .map_err(|error| self.error(error))?;
            let key = relative
                .to_str()
                .ok_or_else(|| self.error("object key is not UTF-8"))?;
            if is_internal(key) {
                continue;
            }
            if !key.is_empty() {
                sanitize_remote_key(key)?;
            }
            if stat.is_dir() {
                entries.extend(sftp.readdir(&path).map_err(|error| self.error(error))?);
            } else if stat.is_file() {
                let modified_at = stat
                    .mtime
                    .and_then(|mtime| i64::try_from(mtime).ok())
                    .and_then(|mtime| chrono::DateTime::from_timestamp(mtime, 0))
                    .map(|time| time.to_rfc3339());
                objects.push(RemoteObject {
                    key: key.to_owned(),
                    size_bytes: stat.size.unwrap_or_default(),
                    modified_at,
                    blake3: self.digest(&sftp, &self.root.join(format!("{key}.blake3")))?,
                });
            }
        }
        objects.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(objects)
    }

    fn delete(&self, remote_key: &str) -> Result<()> {
        let key = sanitize_remote_key(remote_key)?;
        let sftp = self.connect()?;
        for path in [
            self.root.join(&key),
            self.root.join(format!("{key}.blake3")),
        ] {
            match sftp.unlink(&path) {
                Ok(()) => {}
                Err(error) if missing(&error) => {}
                Err(error) => return Err(self.error(error)),
            }
        }
        Ok(())
    }
}
