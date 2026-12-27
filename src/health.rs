//! 小米运动健康（miothealth）数据读取。
//!
//! 协议来自小米运动健康 3.59.2 反编译（`zi4` 系列），与 `rea-mihome\pctool\mihalay.py`
//! 中已验证的 Python 实现一一对应：
//!
//! * 换票：`serviceLogin?sid=xiaomiio` 拿账号级 `ssecurity`，
//!   再 `serviceLogin?sid=miothealth` 拿新的 `ssecurity/nonce/location`，
//!   `location` 追加 `clientSign=base64(SHA1("nonce=<nonce>&<ssecurity>"))`
//!   与 `_userIdNeedEncrypt=true` 后才能拿到 `miothealth_serviceToken`。
//! * 业务：`k = SHA256(b64d(ssecurity) ‖ b64d(nonce))`，RC4 丢 1024 字节密钥流，
//!   `signature = base64(SHA1("METHOD&path&k1=v1&...&base64(k)"))`。
//! * 时间窗字段是 snake_case 的 `start_time`/`end_time`（**秒**），翻页游标 `next_key`。

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};
use sha1::{Digest as _, Sha1};
use sha2::Sha256;

const SID: &str = "miothealth";
const BASE: &str = "https://hlth.io.mi.com/app/v1";
const LOGIN_IO: &str = "https://account.xiaomi.com/pass/serviceLogin?sid=xiaomiio&_json=true";
const LOGIN_HL: &str = "https://account.xiaomi.com/pass/serviceLogin?sid=miothealth&_json=true";
const RC4_DROP: usize = 1024;
const UA_IO: &str = "Android-7.1.1-1.0.0-ONEPLUS A3010-136-%s APP/xiaomi.smarthome APPV/62830";
const UA_HL: &str = "Android-10-3.59.2-3596-Redmi K20 Pro-136-%s APP/com.xiaomi.hm.health APPV/3596";

/// RC4（密钥流可先丢弃若干字节，`o0l` 构造时固定丢 1024）。
struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    fn new(key: &[u8], drop: usize) -> Self {
        let mut s = [0u8; 256];
        for (i, v) in s.iter_mut().enumerate() {
            *v = i as u8;
        }
        let mut j = 0usize;
        for i in 0..256 {
            j = (j + s[i] as usize + key[i % key.len()] as usize) & 0xff;
            s.swap(i, j);
        }
        let mut rc = Rc4 { s, i: 0, j: 0 };
        if drop > 0 {
            let zeros = vec![0u8; drop];
            let _ = rc.apply(&zeros);
        }
        rc
    }

    fn apply(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        for &b in data {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.s[self.i as usize]);
            self.s.swap(self.i as usize, self.j as usize);
            let k = self.s[(self.s[self.i as usize] as usize + self.s[self.j as usize] as usize) & 0xff];
            out.push(b ^ k);
        }
        out
    }
}

fn b64d(s: &str) -> Vec<u8> {
    use base64::engine::general_purpose::STANDARD_NO_PAD;
    let t: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    B64.decode(&t)
        .or_else(|_| STANDARD_NO_PAD.decode(t.trim_end_matches('=')))
        .unwrap_or_default()
}

fn sha1_b64(msg: &[u8]) -> String {
    let mut h = Sha1::new();
    h.update(msg);
    B64.encode(h.finalize())
}

fn zi4_key(nonce: &str, security: &str) -> (Vec<u8>, String) {
    let mut h = Sha256::new();
    h.update(b64d(security));
    h.update(b64d(nonce));
    let raw = h.finalize().to_vec();
    let s = B64.encode(&raw);
    (raw, s)
}

fn zi4_sign(method: &str, path: &str, map: &BTreeMap<String, String>, key: &str) -> String {
    let mut parts = vec![method.to_uppercase(), path.to_string()];
    for (k, v) in map {
        parts.push(format!("{}={}", k, v));
    }
    parts.push(key.to_string());
    sha1_b64(parts.join("&").as_bytes())
}

/// 生成 zi4 加密查询参数（GET 用 query、POST 用 form）。
pub fn zi4_params(
    method: &str,
    path: &str,
    entries: &BTreeMap<String, String>,
    nonce: &str,
    security: &str,
) -> BTreeMap<String, String> {
    let (raw, kstr) = zi4_key(nonce, security);
    let mut tree = entries.clone();
    let hash = zi4_sign(method, path, &tree, &kstr);
    tree.insert("rc4_hash__".into(), hash);
    let mut rc = Rc4::new(&raw, RC4_DROP);
    let mut enc: BTreeMap<String, String> = BTreeMap::new();
    for (k, v) in &tree {
        enc.insert(k.clone(), B64.encode(rc.apply(v.as_bytes())));
    }
    let sig = zi4_sign(method, path, &enc, &kstr);
    enc.insert("signature".into(), sig);
    enc.insert("_nonce".into(), nonce.to_string());
    enc
}

pub fn zi4_decrypt(body: &str, nonce: &str, security: &str) -> String {
    let (raw, _) = zi4_key(nonce, security);
    let mut rc = Rc4::new(&raw, RC4_DROP);
    let plain = rc.apply(&b64d(body.trim()));
    String::from_utf8_lossy(&plain).to_string()
}

/// `clientSign = base64(SHA1("nonce=<nonce>&<ssecurity>"))`
pub fn sts_client_sign(nonce: &str, ssecurity: &str) -> String {
    sha1_b64(format!("nonce={}&{}", nonce, ssecurity).as_bytes())
}

fn gen_nonce() -> String {
    use rand::RngCore;
    let mut r = rand::thread_rng();
    let mut raw = vec![0u8; 8];
    r.fill_bytes(&mut raw);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64;
    let m = (now / 60000) as u64;
    // 最小字节数的大端整数
    let bytes = m.to_be_bytes();
    let mut i = 0;
    while i < 7 && bytes[i] == 0 {
        i += 1;
    }
    raw.extend_from_slice(&bytes[i..]);
    B64.encode(&raw)
}

fn now_secs() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64
}

/// 秒级时间戳 → 本地日期（UTC+8）字符串
pub(crate) fn day_of(ts: i64) -> String {
    let days = (ts + 8 * 3600).div_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!("{:04}-{:02}-{:02}", y, m, d)
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub struct Health {
    client: reqwest::Client,
    cookies: BTreeMap<String, String>,
    pub ssecurity: String,
    pub service_token: String,
    pub user_id: String,
    pub device_id: String,
    pub log: Vec<String>,
}

impl Health {
    pub fn new() -> Self {
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(20))
            .connect_timeout(std::time::Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("build health HTTP client without redirects");
        Health {
            client,
            cookies: BTreeMap::new(),
            ssecurity: String::new(),
            service_token: String::new(),
            user_id: String::new(),
            device_id: String::new(),
            log: Vec::new(),
        }
    }

    /// 用 app 当前会话的 cookie 初始化（deviceId / passToken / userId 等）
    pub fn with_cookies(cookies: &BTreeMap<String, String>) -> Self {
        let mut h = Health::new();
        h.cookies = cookies.clone();
        h.user_id = cookies.get("userId").cloned().unwrap_or_default();
        h.device_id = cookies
            .get("deviceId")
            .cloned()
            .unwrap_or_else(|| String::new());
        h
    }

    fn note(&mut self, m: impl Into<String>) {
        self.log.push(m.into());
        if self.log.len() > 40 {
            self.log.remove(0);
        }
    }

    fn cookie_header(&self) -> String {
        self.cookies
            .iter()
            .map(|(k, v)| format!("{}={}", k, v))
            .collect::<Vec<_>>()
            .join("; ")
    }

    fn absorb(&mut self, res: &reqwest::Response) {
        let list: Vec<String> = res
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .map(|s| s.to_string())
            .collect();
        for sc in list {
            let head = sc.split(';').next().unwrap_or("");
            let mut kv = head.splitn(2, '=');
            let (k, v) = match (kv.next(), kv.next()) {
                (Some(k), Some(v)) => (k.trim(), v.trim()),
                _ => continue,
            };
            if v.is_empty() || v == "EXPIRED" || v == "delete" {
                self.cookies.remove(k);
            } else {
                self.cookies.insert(k.to_string(), v.to_string());
            }
        }
    }

    async fn get(&mut self, url: &str, ua: &str, form: bool) -> Result<(u16, String), String> {
        // 手动跟随跳转：/sts 的 Set-Cookie 可能落在中间 3xx 响应上
        let mut cur = crate::auth::trusted_credential_url(url)?;
        let mut last_status = 0u16;
        let mut last_body = String::new();
        for _ in 0..6 {
            self.note(format!("GET {}", cur.host_str().unwrap_or_default()));
            let mut req = self
                .client
                .get(cur.clone())
                .header("User-Agent", ua)
                .header("Cookie", self.cookie_header())
                .header("Accept", "*/*");
            if form {
                req = req.header("Content-Type", "application/x-www-form-urlencoded");
            }
            let res = req.send().await.map_err(|e| format!("请求失败: {}", e.without_url()))?;
            let status = res.status().as_u16();
            let loc = res
                .headers()
                .get("location")
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string());
            self.absorb(&res);
            let body = res.text().await.map_err(|e| format!("读取响应失败: {}", e.without_url()))?;
            last_status = status;
            last_body = body;
            if (300..400).contains(&status) {
                if let Some(l) = loc {
                    cur = crate::auth::trusted_redirect(&cur, &l)?;
                    continue;
                }
            }
            break;
        }
        Ok((last_status, last_body))
    }

    fn parse_json(body: &str) -> Result<Value, String> {
        let b = body.strip_prefix("&&&START&&&").unwrap_or(body);
        serde_json::from_str(b).map_err(|e| format!("响应不是 JSON: {e}"))
    }

    /// 换 miothealth 的 serviceToken（复用 app 已登录的会话）
    pub async fn login(&mut self) -> Result<(), String> {
        if self.device_id.is_empty() {
            self.device_id = "00000000000000000000000000000000".into();
        }
        self.cookies
            .entry("deviceId".into())
            .or_insert_with(|| self.device_id.clone());
        self.cookies.entry("sdkVersion".into()).or_insert("3.8.6".into());
        self.cookies.entry("pass_ua".into()).or_insert("web".into());
        self.cookies.entry("uLocale".into()).or_insert("zh_CN".into());

        let ua_io = UA_IO.replace("%s", &self.device_id);
        let ua_hl = UA_HL.replace("%s", &self.device_id);

        // 1) 账号级 ssecurity
        let (st, body) = self.get(LOGIN_IO, &ua_io, false).await?;
        let r = Self::parse_json(&body).map_err(|e| format!("serviceLogin(xiaomiio) {e}"))?;
        self.note(format!("xiaomiio code={:?}", r.get("code").and_then(|v| v.as_i64())));
        if let Some(s) = r.get("ssecurity").and_then(|v| v.as_str()) {
            if !s.is_empty() {
                self.ssecurity = s.to_string();
            }
        }
        if let Some(loc) = r.get("location").and_then(|v| v.as_str()) {
            if loc.starts_with("http") {
                crate::auth::trusted_credential_url(loc)?;
                let _ = self.get(loc, &ua_io, false).await;
            }
        }
        let _ = st;

        // 2) miothealth 的 serviceToken
        self.cookies.remove("serviceToken");
        self.cookies.remove("yetAnotherServiceToken");
        let (st, body) = self.get(LOGIN_HL, &ua_hl, false).await?;
        let r = Self::parse_json(&body).map_err(|e| format!("serviceLogin(miothealth) {e}"))?;
        let code = r.get("code").and_then(|v| v.as_i64()).unwrap_or(-1);
        let loc = r.get("location").and_then(|v| v.as_str()).unwrap_or("").to_string();
        if let Some(s) = r.get("ssecurity").and_then(|v| v.as_str()) {
            if !s.is_empty() {
                self.ssecurity = s.to_string();
            }
        }
        self.note(format!("miothealth code={code} loc={}", !loc.is_empty()));
        if code == 0 && !loc.is_empty() {
            crate::auth::trusted_credential_url(&loc)?;
            // nonce 可能是数字（1611027559497458688），也可能是字符串
            let nonce_val = r.get("nonce").cloned().unwrap_or(Value::Null);
            let nonce = match &nonce_val {
                Value::String(s) => s.clone(),
                Value::Number(n) => n.to_string(),
                _ => String::new(),
            };
            if !nonce.is_empty() && !self.ssecurity.is_empty() {
                let sep = if loc.contains('?') { '&' } else { '?' };
                let url = format!(
                    "{}{}clientSign={}&_userIdNeedEncrypt=true",
                    loc,
                    sep,
                    urlencoding::encode(&sts_client_sign(&nonce, &self.ssecurity))
                );
                let _ = self.get(&url, &ua_hl, true).await;
            }
        }
        self.service_token = self
            .cookies
            .get(&format!("{}_serviceToken", SID))
            .cloned()
            .or_else(|| self.cookies.get("serviceToken").cloned())
            .unwrap_or_default();
        if self.ssecurity.is_empty() {
            return Err(format!("会话已过期，需要重新登录（HTTP {st}）"));
        }
        if self.service_token.is_empty() {
            return Err("换 miothealth serviceToken 失败，可能需要验证码".into());
        }
        self.note("miothealth 登录成功");
        Ok(())
    }

    fn biz_cookies(&self) -> String {
        // CloudInterceptor/CookieFetcher 只带 cUserId + serviceToken（多带会 auth err）
        let mut m: BTreeMap<String, String> = BTreeMap::new();
        m.insert("cUserId".into(), self.cookies.get("cUserId").cloned().unwrap_or_default());
        m.insert("serviceToken".into(), self.service_token.clone());
        m.insert("deviceId".into(), self.device_id.clone());
        m.insert("locale".into(), "zh_CN".into());
        m.insert("sdkVersion".into(), "3.8.6".into());
        m.insert("pass_ua".into(), "web".into());
        m.insert("uLocale".into(), "zh_CN".into());
        m.iter().map(|(k, v)| format!("{}={}", k, v)).collect::<Vec<_>>().join("; ")
    }

    async fn api(&mut self, path: &str, payload: Value, method: &str) -> Result<Value, String> {
        let data = serde_json::to_string(&payload).map_err(|e| e.to_string())?;
        let nonce = gen_nonce();
        let full = format!("/app/v1{}", path);
        let mut entries = BTreeMap::new();
        entries.insert("data".to_string(), data);
        let params = zi4_params(method, &full, &entries, &nonce, &self.ssecurity);
        let ua = UA_HL.replace("%s", &self.device_id);
        let cookie = self.biz_cookies();
        let url = if method == "GET" {
            let q: String = params
                .iter()
                .map(|(k, v)| format!("{}={}", k, urlencoding::encode(v)))
                .collect::<Vec<_>>()
                .join("&");
            format!("{}{}?{}", BASE, path, q)
        } else {
            format!("{}{}", BASE, path)
        };
        let req = if method == "GET" {
            self.client.get(&url)
        } else {
            let body: String = params
                .iter()
                .map(|(k, v)| format!("{}={}", k, urlencoding::encode(v)))
                .collect::<Vec<_>>()
                .join("&");
            self.client
                .post(&url)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .body(body)
        };
        if std::env::var("MIH_HEALTH_DEBUG").is_ok() {
            eprintln!("[health] request method={} · token present={}", method, !self.service_token.is_empty());
        }
        let res = req
            .header("User-Agent", ua)
            .header("Cookie", cookie)
            .header("x-xiaomi-protocal-flag-cli", "PROTOCAL-HTTP2")
            .send()
            .await
            .map_err(|e| format!("健康接口请求失败: {}", e.without_url()))?;
        let status = res.status().as_u16();
        let body = res.text().await.map_err(|e| e.without_url().to_string())?;
        if status != 200 {
            return Err(format!("HTTP {status}"));
        }
        let plain = zi4_decrypt(&body, &nonce, &self.ssecurity);
        Self::parse_json(&plain).map_err(|e| format!("解密后{e}"))
    }

    async fn by_time(&mut self, key: &str, start: i64, end: i64, next: Option<&str>) -> Result<Value, String> {
        let mut body = json!({ "key": key, "start_time": start, "end_time": end, "reverse": true });
        if let Some(n) = next {
            body["next_key"] = json!(n);
        }
        self.api("/data/get_fitness_data_by_time", body, "GET").await
    }

    /// 拉最近 `days` 天：步数（日合计）、心率（日均）、睡眠（每晚小时数）、体重（最近几条）
    pub async fn summary(&mut self, days: u32) -> Result<Value, String> {
        self.login().await?;
        let end = now_secs();
        let start = end - (days as i64) * 86400;
        let mut steps: BTreeMap<String, f64> = BTreeMap::new();
        let mut heart: BTreeMap<String, (f64, f64)> = BTreeMap::new();
        let mut sleep: BTreeMap<String, f64> = BTreeMap::new();
        let mut weight: Vec<(String, f64)> = Vec::new();
        let mut last_seen: BTreeMap<String, serde_json::Value> = BTreeMap::new();

        for key in ["steps", "heart_rate", "sleep", "weight"] {
            let mut next: Option<String> = None;
            for _ in 0..6 {
                let r = match self.by_time(key, start, end, next.as_deref()).await {
                    Ok(v) => v,
                    Err(e) => return Err(format!("{key}: {e}")),
                };
                if r.get("code").and_then(|v| v.as_i64()).unwrap_or(-1) != 0 {
                    return Err(format!(
                        "{key}: code={:?}",
                        r.get("code").and_then(|v| v.as_i64())
                    ));
                }
                let res = r.get("result").cloned().unwrap_or(json!({}));
                let list = res
                    .get("data_list")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();
                if list.is_empty() {
                    break;
                }
                let mut oldest = end;
                for item in &list {
                    let ts = item.get("time").and_then(|v| v.as_i64()).unwrap_or(0);
                    oldest = oldest.min(ts);
                    let val: Value = match item.get("value") {
                        Some(Value::String(s)) => serde_json::from_str(s).unwrap_or(json!({})),
                        Some(v) => v.clone(),
                        None => json!({}),
                    };
                    last_seen.insert(key.to_string(), val.clone());
                    let d = day_of(if ts > 0 { ts } else { now_secs() });
                    match key {
                        "steps" => {
                            let n = val.get("steps").and_then(|v| v.as_f64()).unwrap_or(0.0);
                            *steps.entry(d).or_insert(0.0) += n;
                        }
                        "heart_rate" => {
                            if let Some(bpm) = val.get("bpm").and_then(|v| v.as_f64()) {
                                let e = heart.entry(d).or_insert((0.0, 0.0));
                                e.0 += bpm;
                                e.1 += 1.0;
                            }
                        }
                        "sleep" => {
                            let dur = val.get("duration").and_then(|v| v.as_f64()).unwrap_or(0.0);
                            if dur > 0.0 {
                                // 归到“起床日”，避免跨夜拆成两天
                                let wake = val
                                    .get("wake_up_time")
                                    .and_then(|v| v.as_i64())
                                    .unwrap_or(ts);
                                let wd = day_of(wake);
                                let cur = sleep.get(&wd).cloned().unwrap_or(0.0);
                                sleep.insert(wd, cur.max(dur / 60.0));
                            }
                        }
                        "weight" => {
                            if let Some(w) = val.get("weight").and_then(|v| v.as_f64()) {
                                weight.push((d, w));
                            }
                        }
                        _ => {}
                    }
                }
                if oldest <= start {
                    break;
                }
                match res.get("has_more").and_then(|v| v.as_bool()) {
                    Some(true) => {}
                    _ => break,
                }
                next = res
                    .get("next_key")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.to_string());
                if next.is_none() {
                    break;
                }
            }
        }

        let series = |m: &BTreeMap<String, f64>| -> Vec<Value> {
            m.iter().map(|(d, v)| json!({"d": d, "v": v})).collect()
        };
        let heart_series: Vec<Value> = heart
            .iter()
            .map(|(d, (sum, n))| json!({"d": d, "v": if *n > 0.0 { sum / n } else { 0.0 }}))
            .collect();
        let last = |k: &str| last_seen.get(k).cloned().unwrap_or(Value::Null);

        let today = day_of(now_secs());
        let today_steps = steps.get(&today).copied().unwrap_or(0.0);
        let last_night = sleep
            .iter()
            .rev()
            .next()
            .map(|(_, v)| *v)
            .unwrap_or(0.0);

        Ok(json!({
            "user": self.user_id,
            "days": days,
            "updated": now_secs(),
            "steps": series(&steps),
            "heart": heart_series,
            "sleep": series(&sleep),
            "weight": weight.iter().map(|(d, v)| json!({"d": d, "v": v})).collect::<Vec<_>>(),
            "latest": {
                "steps": last("steps"),
                "heart": last("heart_rate"),
                "sleep": last("sleep"),
                "weight": last("weight"),
            },
            "today_steps": today_steps,
            "last_sleep_hours": last_night,
        }))
    }
}

#[cfg(test)]
mod security_tests {
    use super::*;

    #[tokio::test]
    async fn rejects_untrusted_cookie_destination_before_request() {
        let mut h = Health::new();
        h.cookies.insert("serviceToken".into(), "synthetic-token".into());
        let err = h.get("http://127.0.0.1:9/", "test", false).await.unwrap_err();
        assert_eq!(err, "拒绝向不受信任的地址发送凭据");
        assert!(h.log.is_empty());
    }
}
