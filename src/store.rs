//! 会话持久化：%LOCALAPPDATA%\mihome-app\session.json

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Session {
    pub user_id: String,
    pub c_user_id: String,
    pub device_id: String,
    pub ssecurity: String,
    pub service_token: String,
    pub sid: String,
    /// 登录后拿到的全部 cookie（按 name 存，发送时统一拼 Cookie 头）
    #[serde(default)]
    pub cookies: BTreeMap<String, String>,
    #[serde(default)]
    pub saved_at: i64,
    /// 换票用的 location（续期 serviceToken 时复用）
    #[serde(default)]
    pub location: Option<String>,
    /// 换票时的 nonce（续期时复用）
    #[serde(default)]
    pub nonce: Option<String>,
}

pub fn dir() -> PathBuf {
    dir_cached().clone()
}

/// 数据目录：优先 %LOCALAPPDATA%\mihome-app；不可写时退到 %TEMP%\mihome-app，
/// 再退到程序目录。结果缓存，避免每次 IO 都探测一遍。
fn dir_cached() -> &'static PathBuf {
    use std::sync::OnceLock;
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let local = std::env::var("LOCALAPPDATA").map(PathBuf::from).ok();
        let mut candidates: Vec<PathBuf> = Vec::new();
        // 允许外部进程（mihomed / 测试）显式指定数据目录
        if let Ok(d) = std::env::var("MIHOME_DATA_DIR") {
            if !d.is_empty() {
                candidates.push(PathBuf::from(d));
            }
        }
        if let Some(b) = local {
            candidates.push(b.join("mihome-app"));
        }
        candidates.push(std::env::temp_dir().join("mihome-app"));
        if let Ok(exe) = std::env::current_exe() {
            if let Some(p) = exe.parent() {
                candidates.push(p.join("data"));
            }
        }
        for d in &candidates {
            if probe_writable(d) {
                return d.clone();
            }
        }
        candidates
            .into_iter()
            .next()
            .unwrap_or_else(|| std::env::temp_dir().join("mihome-app"))
    })
}

fn probe_writable(d: &std::path::Path) -> bool {
    if std::fs::create_dir_all(d).is_err() {
        return false;
    }
    let probe = d.join(format!(".probe-{}", std::process::id()));
    let ok = std::fs::write(&probe, b"ok").is_ok();
    let _ = std::fs::remove_file(&probe);
    ok
}

pub fn path() -> PathBuf {
    dir().join("session.json")
}

pub fn load() -> Option<Session> {
    let raw = std::fs::read_to_string(path()).ok()?;
    // 兼容两种格式：{ "enc": "dpapi", "data": "<b64>" } 或明文会话 JSON
    if let Ok(env) = serde_json::from_str::<serde_json::Value>(&raw) {
        if env.get("enc").and_then(|v| v.as_str()) == Some("dpapi") {
            use base64::Engine;
            let b64 = env.get("data").and_then(|v| v.as_str())?;
            let bytes = base64::engine::general_purpose::STANDARD.decode(b64).ok()?;
            let plain = crate::dpapi::unprotect(&bytes)?;
            return serde_json::from_slice(&plain).ok();
        }
    }
    let session: Session = serde_json::from_str(&raw).ok()?;
    // Migrate legacy plaintext when the user has requested encryption.
    if crate::settings::Settings::load().encrypt_session {
        if let Err(e) = save(&session) {
            eprintln!("[session] 旧会话保护失败，请重新登录: {e}");
            return None;
        }
    }
    Some(session)
}

pub fn save(s: &Session) -> std::io::Result<()> {
    save_to(&path(), s, crate::settings::Settings::load().encrypt_session, crate::dpapi::protect)
}

fn save_to(path: &std::path::Path, s: &Session, encrypt: bool,
    protect: impl FnOnce(&[u8]) -> Option<Vec<u8>>) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    let plain = serde_json::to_vec_pretty(s).map_err(|_| Error::new(ErrorKind::InvalidData, "会话序列化失败"))?;
    let data = if encrypt {
        let Some(secret) = protect(&plain) else {
            // Preserve a previous encrypted session, but remove a legacy plaintext
            // copy rather than leaving secrets on disk under an enabled policy.
            match std::fs::read(path) {
                Ok(raw) => {
                    let encrypted = serde_json::from_slice::<serde_json::Value>(&raw).ok()
                        .is_some_and(|v| v.get("enc").and_then(|x| x.as_str()) == Some("dpapi")
                            && v.get("data").and_then(|x| x.as_str()).is_some());
                    if !encrypted { std::fs::remove_file(path)?; }
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {},
                Err(e) => return Err(e),
            }
            return Err(Error::new(ErrorKind::Other, "DPAPI 加密失败：未保存明文会话，本次仍可使用，重启可能需要重新登录"));
        };
        use base64::Engine;
        let env = serde_json::json!({ "enc": "dpapi", "v": 1,
            "data": base64::engine::general_purpose::STANDARD.encode(secret) });
        serde_json::to_vec_pretty(&env).map_err(|_| Error::new(ErrorKind::InvalidData, "会话序列化失败"))?
    } else {
        plain // explicit user opt-out only
    };
    if let Some(parent) = path.parent() { std::fs::create_dir_all(parent)?; }
    std::fs::write(path, data)
}

pub fn clear() {
    let _ = std::fs::remove_file(path());
}

/// 稳定的设备 ID（登录前就要用于 UA / cookie，登录后写进会话）
pub fn device_id() -> String {
    let p = dir().join("device_id.txt");
    if let Ok(s) = std::fs::read_to_string(&p) {
        let s = s.trim().to_string();
        if !s.is_empty() {
            return s;
        }
    }
    let mut b = [0u8; 16];
    rand_bytes(&mut b);
    let s: String = b.iter().map(|x| format!("{:02X}", x)).collect();
    let _ = std::fs::create_dir_all(dir());
    let _ = std::fs::write(&p, &s);
    s
}

fn rand_bytes(b: &mut [u8]) {
    use std::time::{SystemTime, UNIX_EPOCH};
    let mut seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0x9E3779B97F4A7C15)
        ^ (std::process::id() as u64) << 32;
    for x in b.iter_mut() {
        // xorshift64*
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        *x = (seed & 0xff) as u8;
    }
}

pub fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod security_tests {
    use super::*;
    #[test]
    fn dpapi_failure_does_not_write_plaintext_and_removes_legacy_plaintext() {
        let dir = std::env::temp_dir().join(format!("mihome-session-security-{}-{}", std::process::id(), now_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("session.json");
        let session = Session { service_token: "synthetic-token".into(), ..Default::default() };
        assert!(save_to(&file, &session, true, |_| None).is_err());
        assert!(!file.exists());
        std::fs::write(&file, serde_json::to_vec(&session).unwrap()).unwrap();
        assert!(save_to(&file, &session, true, |_| None).is_err());
        assert!(!file.exists());
        save_to(&file, &session, true, |_| Some(vec![42])).unwrap();
        let ciphertext = std::fs::read(&file).unwrap();
        assert!(!String::from_utf8_lossy(&ciphertext).contains("synthetic-token"));
        assert!(save_to(&file, &session, true, |_| None).is_err());
        assert_eq!(std::fs::read(&file).unwrap(), ciphertext);
        // The existing explicit encryption-off choice is preserved, not used as a fallback.
        save_to(&file, &session, false, |_| panic!("must not encrypt explicit opt-out")).unwrap();
        assert!(std::fs::read_to_string(&file).unwrap().contains("synthetic-token"));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
