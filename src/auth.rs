//! 米家（小米账号）登录协议层。
//!
//! 三条链路都复用同一套「小米账号 → /sts 换 serviceToken」的协议：
//!   1. 扫码登录：GET /longPolling/loginUrl 取二维码 + lp 长轮询；
//!   2. 账号密码登录：serviceLogin → serviceLoginAuth2 →（可选短信验证码）→ location；
//!   3. 换票：GET <location>?clientSign=<b64(SHA1("nonce=<nonce>&<ssecurity>"))>&_userIdNeedEncrypt=true。
//!
//! 云 API（设备列表等）用 HMAC-SHA256 签名：signature = b64(HMAC(b64d(signedNonce), msg))，
//! msg = path & signedNonce & nonce & 排序后的 k=v。

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hmac::{Hmac, Mac};
use md5::Digest as _;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use reqwest::cookie::CookieStore;
use sha1::Sha1;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use crate::store::{self, Session};
use crate::App;

const SID: &str = "xiaomiio";
const CALLBACK: &str = "https://sts.api.io.mi.com/sts";
const LOGIN_HOST: &str = "https://account.xiaomi.com";
const API_HOST_CN: &str = "https://api.io.mi.com/app";

// ---------------------------------------------------------------- 状态

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct OtpPending {
    pub method: String,
    pub flag: String,
    pub context: String,
    pub sid: String,
    pub notification_url: String,
    pub user: String,
}

pub struct AppState {
    pub client: reqwest::Client,
    pub jar: Arc<reqwest::cookie::Jar>,
    pub session: Option<Session>,
    pub pending_otp: Option<OtpPending>,
    pub pending_qr: Option<String>,
    /// 最近事件（设置页「活动日志」用，环形保留 80 条）
    pub log: std::collections::VecDeque<Value>,
}

impl AppState {
    pub fn load() -> Self {
        let jar = Arc::new(reqwest::cookie::Jar::default());
        let client = reqwest::Client::builder()
            .cookie_provider(jar.clone())
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(20))
            .build()
            .expect("build reqwest client");
        Self {
            client,
            jar,
            session: store::load(),
            pending_otp: None,
            pending_qr: None,
            log: std::collections::VecDeque::new(),
        }
    }

    pub fn snapshot(&self) -> Value {
        json!({
            "logged_in": self.session.is_some(),
            "user_id": self.session.as_ref().map(|s| s.user_id.clone()).unwrap_or_default(),
            "saved_at": self.session.as_ref().map(|s| s.saved_at).unwrap_or(0),
            "device_id": self
                .session
                .as_ref()
                .map(|s| s.device_id.clone())
                .filter(|d| !d.is_empty())
                .unwrap_or_else(store::device_id),
            "session_file": store::path().to_string_lossy(),
        })
    }
}

// ---------------------------------------------------------------- 小工具

fn b64d(s: &str) -> Vec<u8> {
    B64.decode(s.trim()).unwrap_or_default()
}

fn md5_upper(s: &str) -> String {
    let d = md5::Md5::digest(s.as_bytes());
    d.iter().map(|b| format!("{:02X}", b)).collect()
}

fn strip_start(b: &str) -> &str {
    b.strip_prefix("&&&START&&&").unwrap_or(b)
}

fn parse_json(b: &str) -> Result<Value, String> {
    serde_json::from_str(strip_start(b)).map_err(|e| format!("响应不是 JSON（第 {} 行，第 {} 列）", e.line(), e.column()))
}

fn ua_mihome(device_id: &str, user_id: &str) -> String {
    format!(
        "Mobile/15E148 iOS/26.3.1 MiHome/11.3.203 iPhone/iPhone17,2 DeviceId/{} UserId/{} \
         APP/com.xiaomi.mihome APPV/11.3.203 Platform/iPhone Region/CN L/zh_CN",
        device_id, user_id
    )
}

fn ua_otp(device_id: &str, user_id: &str) -> String {
    format!(
        "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) \
         Mobile/15E148 iOS/26.3.1 MiHome/11.3.203 iPhone/iPhone17,2 DeviceId/{} UserId/{} \
         APP/com.xiaomi.mihome APPV/11.3.203 Platform/iPhone Region/CN \
         /xiaomi/miuibrowser/4.3/smartHome/ios/iPhone17,2/11.3.203 L/zh_CN",
        device_id, user_id
    )
}

/// 换票用：clientSign = base64(SHA1("nonce=<nonce>&<ssecurity>"))
fn sts_client_sign(nonce: &str, security: &str) -> String {
    let msg = format!("nonce={}&{}", nonce, security);
    B64.encode(Sha1::digest(msg.as_bytes()))
}

fn gen_nonce() -> String {
    let mut rnd = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut rnd);
    let part2 = (store::now_ms() / 60000) as u64;
    let mut len = 1usize;
    while len < 8 && (part2 >> (len * 8)) != 0 {
        len += 1;
    }
    let mut out = vec![0u8; 8 + len];
    out[..8].copy_from_slice(&rnd);
    for i in 0..len {
        out[8 + len - 1 - i] = ((part2 >> (i * 8)) & 0xff) as u8;
    }
    B64.encode(out)
}

fn with_query(url: &str, kv: &[(&str, &str)]) -> String {
    let mut s = String::from(url);
    let mut sep = if url.contains('?') { '&' } else { '?' };
    for (k, v) in kv {
        s.push(sep);
        s.push_str(k);
        s.push('=');
        s.push_str(&urlencoding::encode(v));
        sep = '&';
    }
    s
}

/// 从 cookie jar 里按域名收集 cookie（name → value）
fn jar_cookies(jar: &reqwest::cookie::Jar, urls: &[&str]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for u in urls {
        if let Ok(url) = reqwest::Url::parse(u) {
            if let Some(hv) = jar.cookies(&url) {
                if let Ok(text) = hv.to_str() {
                    for part in text.split(';') {
                        let part = part.trim();
                        if let Some((k, v)) = part.split_once('=') {
                            out.insert(k.to_string(), v.to_string());
                        }
                    }
                }
            }
        }
    }
    out
}

fn pick_service_token(cookies: &BTreeMap<String, String>, sid: &str) -> Option<String> {
    cookies
        .get(&format!("{}_serviceToken", sid))
        .or_else(|| cookies.get("serviceToken"))
        .filter(|t| !t.is_empty())
        .cloned()
}

fn num_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(f) = n.as_f64() {
                if f.fract() == 0.0 {
                    format!("{:.0}", f)
                } else {
                    f.to_string()
                }
            } else {
                n.to_string()
            }
        }
        _ => String::new(),
    }
}

/// 把登录响应里的 ssecurity / nonce / userId / passToken 收进上下文
struct Context {
    ssecurity: String,
    nonce: String,
    user_id: String,
    c_user_id: String,
}

impl Context {
    fn apply(&mut self, v: &Value) {
        if let Some(s) = v.get("ssecurity").and_then(|x| x.as_str()) {
            if !s.is_empty() {
                self.ssecurity = s.to_string();
            }
        }
        if let Some(n) = v.get("nonce") {
            let n = num_to_string(n);
            if !n.is_empty() {
                self.nonce = n;
            }
        }
        if let Some(u) = v.get("userId") {
            let u = num_to_string(u);
            if !u.is_empty() {
                self.user_id = u;
            }
        }
        if let Some(c) = v.get("cUserId") {
            let c = num_to_string(c);
            if !c.is_empty() {
                self.c_user_id = c;
            }
        }
    }
}

// ---------------------------------------------------------------- HTTP 基础

// Only Xiaomi account/IoT/health API endpoints may receive credentials. Do not
// accept a URL merely because its text contains a Xiaomi hostname.
pub(crate) fn trusted_credential_url(raw: &str) -> Result<reqwest::Url, String> {
    let denied = || "拒绝向不受信任的地址发送凭据".to_string();
    let url = reqwest::Url::parse(raw).map_err(|_| denied())?;
    let host = url.host_str().unwrap_or_default();
    let trusted = ["account.xiaomi.com", "account.mi.com", "api.io.mi.com", "hlth.io.mi.com"]
        .iter().any(|domain| host == *domain || host.ends_with(&format!(".{domain}")))
        || host == "sts-hlth.io.mi.com";
    if url.scheme() != "https" || url.port_or_known_default() != Some(443)
        || !url.username().is_empty() || url.password().is_some() || !trusted
    {
        return Err(denied());
    }
    Ok(url)
}

pub(crate) fn trusted_redirect(base: &reqwest::Url, location: &str) -> Result<reqwest::Url, String> {
    let next = base.join(location).map_err(|_| "拒绝向不受信任的地址发送凭据".to_string())?;
    trusted_credential_url(next.as_str())
}


async fn get(
    client: &reqwest::Client,
    url: &str,
    ua: &str,
    timeout: u64,
) -> Result<reqwest::Response, String> {
    client
        .get(trusted_credential_url(url)?)
        .header("User-Agent", ua)
        .timeout(Duration::from_secs(timeout))
        .send()
        .await
        .map_err(|e| format!("网络错误: {}", e.without_url()))
}

async fn post_form(
    client: &reqwest::Client,
    url: &str,
    ua: &str,
    form: &[(String, String)],
    extra: &[(&str, &str)],
) -> Result<reqwest::Response, String> {
    let body = form
        .iter()
        .map(|(k, v)| format!("{}={}", urlencoding::encode(k), urlencoding::encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let mut rb = client
        .post(trusted_credential_url(url)?)
        .header("User-Agent", ua)
        .header("Content-Type", "application/x-www-form-urlencoded")
        .timeout(Duration::from_secs(30))
        .body(body);
    for (k, v) in extra {
        rb = rb.header(*k, *v);
    }
    rb.send().await.map_err(|e| format!("网络错误: {}", e.without_url()))
}

// ---------------------------------------------------------------- 登录步骤

async fn step1(client: &reqwest::Client, ctx: &mut Context, device_id: &str) -> Result<Value, String> {
    let url = format!("{}/pass/serviceLogin?sid={}&_json=true", LOGIN_HOST, SID);
    let r = client
        .get(&url)
        .header("User-Agent", ua_mihome(device_id, &ctx.user_id))
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    // nonce 偶尔只在 extension-pragma 头里
    let hdr_nonce = r
        .headers()
        .get("extension-pragma")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .and_then(|v| v.get("nonce").map(num_to_string))
        .unwrap_or_default();
    let body = r.text().await.map_err(|e| e.without_url().to_string())?;
    let v = parse_json(&body)?;
    ctx.apply(&v);
    if ctx.nonce.is_empty() && !hdr_nonce.is_empty() {
        ctx.nonce = hdr_nonce;
    }
    Ok(v)
}

async fn step2_password(
    client: &reqwest::Client,
    ctx: &mut Context,
    device_id: &str,
    user: &str,
    password: &str,
    sign: Option<&str>,
) -> Result<Value, String> {
    let url = format!("{}/pass/serviceLoginAuth2", LOGIN_HOST);
    let qs = format!("?sid={}&_json=true", SID);
    let mut form: Vec<(String, String)> = vec![
        ("sid".into(), SID.into()),
        ("hash".into(), md5_upper(password)),
        ("callback".into(), CALLBACK.into()),
        ("qs".into(), qs),
        ("user".into(), user.into()),
        ("_json".into(), "true".into()),
    ];
    if let Some(s) = sign {
        if !s.is_empty() {
            form.push(("_sign".into(), s.to_string()));
        }
    }
    let r = post_form(client, &url, &ua_mihome(device_id, user), &form, &[]).await?;
    let hdr_nonce = r
        .headers()
        .get("extension-pragma")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .and_then(|v| v.get("nonce").map(num_to_string))
        .unwrap_or_default();
    let body = r.text().await.map_err(|e| e.without_url().to_string())?;
    let v = parse_json(&body)?;
    ctx.apply(&v);
    if ctx.nonce.is_empty() && !hdr_nonce.is_empty() {
        ctx.nonce = hdr_nonce;
    }
    Ok(v)
}

/// 换票：GET <location>?clientSign=…&_userIdNeedEncrypt=true
async fn finish_login_raw(
    client: &reqwest::Client,
    jar: &reqwest::cookie::Jar,
    ctx: &mut Context,
    location: &str,
    device_id: &str,
) -> Result<Session, String> {
    trusted_credential_url(location)?;
    let url = if ctx.ssecurity.is_empty() || ctx.nonce.is_empty() {
        location.to_string()
    } else {
        with_query(
            location,
            &[
                ("clientSign", &sts_client_sign(&ctx.nonce, &ctx.ssecurity)),
                ("_userIdNeedEncrypt", "true"),
            ],
        )
    };
    let r = client
        .get(trusted_credential_url(&url)?)
        .header("User-Agent", ua_mihome(device_id, &ctx.user_id))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .timeout(Duration::from_secs(30))
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    let status = r.status();
    let setc: Vec<String> = r
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap_or("?").to_string())
        .collect();
    let _ = r.text().await;
    if std::env::var("MIH_DEBUG").is_ok() {
        eprintln!("[sts] HTTP {} · {} cookies received", status.as_u16(), setc.len());
    }

    let origin = {
        let u = reqwest::Url::parse(location).map_err(|e| e.to_string())?;
        format!("{}://{}", u.scheme(), u.host_str().unwrap_or(""))
    };
    let mut cookies = jar_cookies(jar, &[&origin, LOGIN_HOST, API_HOST_CN]);
    // 响应 Set-Cookie 里的 serviceToken 才是这一次换到的票；jar 里可能还躺着旧票（会被它盖掉）
    let prefix = format!("{}_serviceToken=", SID);
    let resp_token: Option<String> = setc.iter().rev().find_map(|c| {
        let first = c.split(';').next().unwrap_or("");
        first
            .strip_prefix("serviceToken=")
            .or_else(|| first.strip_prefix(&prefix))
            .map(|v| v.to_string())
    });
    let mut token = resp_token.or_else(|| pick_service_token(&cookies, SID));

    if token.is_none() {
        // 兜底 1：不带 clientSign 直接再取一次 location（cookie 登录时服务端不需要签名）
        if let Ok(r3) = client
            .get(trusted_credential_url(location)?)
            .header("User-Agent", ua_mihome(device_id, &ctx.user_id))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .timeout(Duration::from_secs(30))
            .send()
            .await
        {
            let _ = r3.text().await;
            cookies = jar_cookies(jar, &[&origin, LOGIN_HOST, API_HOST_CN]);
            token = pick_service_token(&cookies, SID);
        }
    }
    if token.is_none() {
        // 兜底 2：POST 一次
        let r2 = client
            .post(trusted_credential_url(&url)?)
            .header("User-Agent", ua_mihome(device_id, &ctx.user_id))
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("x-xiaomi-protocal-flag-cli", "PROTOCAL-HTTP2")
            .timeout(Duration::from_secs(30))
            .body("")
            .send()
            .await
            .map_err(|e| e.without_url().to_string())?;
        let _ = r2.text().await;
        cookies = jar_cookies(jar, &[&origin, LOGIN_HOST, API_HOST_CN]);
        token = pick_service_token(&cookies, SID);
    }

    if std::env::var("MIH_DEBUG").is_ok() {
        eprintln!("[jar] {} cookies · token present={}", cookies.len(), token.is_some());
    }
    let token = token.ok_or_else(|| {
        format!(
            "拿不到 serviceToken（HTTP {}，sid={}）",
            status.as_u16(),
            SID
        )
    })?;

    if ctx.ssecurity.is_empty() {
        return Err("登录响应里没有 ssecurity，无法完成换票".into());
    }

    cookies.insert("serviceToken".to_string(), token.clone());
    Ok(Session {
        user_id: if ctx.user_id.is_empty() {
            cookies.get("userId").cloned().unwrap_or_default()
        } else {
            ctx.user_id.clone()
        },
        c_user_id: ctx.c_user_id.clone(),
        device_id: device_id.to_string(),
        ssecurity: ctx.ssecurity.clone(),
        service_token: token,
        sid: SID.to_string(),
        cookies,
        saved_at: store::now_ms(),
        location: Some(location.to_string()),
        nonce: Some(ctx.nonce.clone()),
    })
}

/// 把一次成功登录的会话落到本机：回填上次账号，并在 `remember_session` 开启时写入
/// `session.json`（由 `store::save` 按 `encrypt_session` 决定是否 DPAPI 加密）。
fn persist_session(session: &Session) {
    // 记住上一次登录的账号，下次打开自动回填
    {
        let mut cfg = crate::settings::Settings::load();
        if !session.user_id.is_empty() && cfg.last_user != session.user_id {
            cfg.last_user = session.user_id.clone();
            let _ = cfg.save();
        }
    }
    // 「不记住会话」时只留在内存里；否则落盘（可能经 DPAPI 加密）
    if crate::settings::Settings::load().remember_session {
        match store::save(&session) {
            Ok(()) => {}
            Err(e) => {
                // 保存失败不应该让这次登录作废，本次仍可用，只是重启后要重新登录
                eprintln!("[session] 保存失败: {e} (dir={})", store::dir().display());
            }
        }
    }
}

/// 换票并立即落盘（扫码/密码/验证码/恢复等普通登录路径共用）。
async fn finish_login(
    client: &reqwest::Client,
    jar: &reqwest::cookie::Jar,
    ctx: &mut Context,
    location: &str,
    device_id: &str,
) -> Result<Session, String> {
    let session = finish_login_raw(client, jar, ctx, location, device_id).await?;
    persist_session(&session);
    Ok(session)
}

/// 已经有 passToken cookie 的场景（扫码确认后 / 上次会话未过期）
async fn login_via_cookies_raw(
    client: &reqwest::Client,
    jar: &reqwest::cookie::Jar,
    ctx: &mut Context,
    device_id: &str,
) -> Result<Session, String> {
    let v = step1(client, ctx, device_id).await?;
    if std::env::var("MIH_DEBUG").is_ok() {
        eprintln!("[step1] code={:?} · security present={} · nonce present={}", v.get("code").and_then(|c| c.as_i64()), !ctx.ssecurity.is_empty(), !ctx.nonce.is_empty());
    }
    let code = v.get("code").and_then(|c| c.as_i64()).unwrap_or(-1);
    let location = v.get("location").and_then(|l| l.as_str()).unwrap_or_default();
    if code != 0 || location.is_empty() {
        return Err(format!(
            "当前 cookie 未登录（code={}）",
            code
        ));
    }
    finish_login_raw(client, jar, ctx, location, device_id).await
}

async fn login_via_cookies(
    client: &reqwest::Client,
    jar: &reqwest::cookie::Jar,
    ctx: &mut Context,
    device_id: &str,
) -> Result<Session, String> {
    let session = login_via_cookies_raw(client, jar, ctx, device_id).await?;
    persist_session(&session);
    Ok(session)
}

// ---------------------------------------------------------------- 二次验证

async fn otp_start(
    client: &reqwest::Client,
    ntf: &str,
    device_id: &str,
    user_id: &str,
) -> Result<OtpPending, String> {
    let mut sid = SID.to_string();
    let mut context = String::new();
    if let Some((_, q)) = ntf.split_once('?') {
        for kv in q.split('&') {
            if let Some((k, v)) = kv.split_once('=') {
                match k {
                    "sid" => sid = v.to_string(),
                    "context" => context = v.to_string(),
                    _ => {}
                }
            }
        }
    }
    let ua = ua_otp(device_id, user_id);
    // 1) 打开验证会话
    let r0 = get(client, ntf, &ua, 30).await?;
    let _ = r0.text().await;
    // 2) 查询验证方式
    let list_url = format!(
        "{}/identity/list?sid={}&supportedMask=0&_locale=zh_CN&context={}",
        LOGIN_HOST, sid, context
    );
    let r1 = get(client, &list_url, &ua, 30).await?;
    let body = r1.text().await.map_err(|e| e.without_url().to_string())?;
    let flag = parse_json(&body)
        .ok()
        .and_then(|v| v.get("flag").and_then(|f| f.as_i64()))
        .unwrap_or(4);
    let method = if flag == 8 { "Email" } else { "Phone" };
    // 3) 触发下发
    let verify_url = format!(
        "{}/identity/auth/verify{}?_flag={}&_json=true",
        LOGIN_HOST, method, flag
    );
    let r2 = get(client, &verify_url, &ua, 30).await?;
    let _ = r2.text().await;
    // 4) 手机：真正发短信
    if method == "Phone" {
        let r3 = post_form(
            client,
            &format!("{}/identity/auth/sendPhoneTicket", LOGIN_HOST),
            &ua,
            &[
                ("retry".into(), "0".into()),
                ("icode".into(), String::new()),
                ("_json".into(), "true".into()),
            ],
            &[],
        )
        .await?;
        let _ = r3.text().await;
    }
    Ok(OtpPending {
        method: method.to_string(),
        flag: flag.to_string(),
        context,
        sid,
        notification_url: ntf.to_string(),
        user: user_id.to_string(),
    })
}

async fn otp_verify(
    client: &reqwest::Client,
    jar: &reqwest::cookie::Jar,
    ctx: &mut Context,
    device_id: &str,
    pending: &OtpPending,
    code: &str,
) -> Result<Session, String> {
    let ua = ua_otp(device_id, &pending.user);
    let url = format!(
        "{}/identity/auth/verify{}?_dc={}",
        LOGIN_HOST,
        pending.method,
        store::now_ms()
    );
    let form = vec![
        ("_flag".to_string(), pending.flag.clone()),
        ("ticket".to_string(), code.trim().to_string()),
        ("trust".to_string(), "false".to_string()),
        ("_json".to_string(), "true".to_string()),
    ];
    let r = post_form(client, &url, &ua, &form, &[]).await?;
    let body = r.text().await.map_err(|e| e.without_url().to_string())?;
    let v = parse_json(&body)?;
    let mut location = v.get("location").and_then(|l| l.as_str()).unwrap_or_default().to_string();
    if location.is_empty() {
        return Err(format!(
            "验证码校验未通过（code={:?}）",
            v.get("code").and_then(|c| c.as_i64())
        ));
    }
    location = trusted_redirect(&trusted_credential_url(LOGIN_HOST)?, &location)?.to_string();
    // 跟随 location（不自动跟随重定向，手动取 Location 头）
    let r2 = get(client, &location, &ua, 30).await?;
    let next = r2
        .headers()
        .get("location")
        .and_then(|l| l.to_str().ok())
        .map(|s| s.to_string());
    let _ = r2.text().await;
    if let Some(n) = next {
        let abs = trusted_redirect(&trusted_credential_url(&location)?, &n)?.to_string();
        // confirmUrl 参数
        let mut confirm = None;
        if let Some((_, q)) = abs.split_once('?') {
            for kv in q.split('&') {
                if let Some(rest) = kv.strip_prefix("confirmUrl=") {
                    confirm = Some(urlencoding::decode(rest).unwrap_or_default().into_owned());
                }
            }
        }
        if let Some(c) = confirm {
            let rc = get(client, &c, &ua, 30).await?;
            let _ = rc.text().await;
        }
    }
    // 重新 serviceLogin 完成登录
    let v = step1(client, ctx, device_id).await?;
    let loc = v.get("location").and_then(|l| l.as_str()).unwrap_or_default().to_string();
    if loc.is_empty() {
        return Err("二次验证后仍未登录成功".into());
    }
    finish_login(client, jar, ctx, &loc, device_id).await
}

// ---------------------------------------------------------------- 云 API

fn api_signature(
    path: &str,
    signed_nonce: &str,
    nonce: &str,
    params: &BTreeMap<String, String>,
) -> String {
    let mut parts = vec![path.to_string(), signed_nonce.to_string(), nonce.to_string()];
    for (k, v) in params {
        parts.push(format!("{}={}", k, v));
    }
    let msg = parts.join("&");
    let key = b64d(signed_nonce);
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).expect("hmac key");
    mac.update(msg.as_bytes());
    B64.encode(mac.finalize().into_bytes())
}

fn cookie_header(s: &Session) -> String {
    let mut pairs: Vec<String> = vec![
        format!("userId={}", s.user_id),
        format!("serviceToken={}", s.service_token),
        format!("yetAnotherServiceToken={}", s.service_token),
        "locale=zh_CN".into(),
        "timezone=GMT+08:00".into(),
        "is_daylight=0".into(),
        "dst_offset=0".into(),
        "channel=MI_APP_STORE".into(),
        format!("deviceId={}", s.device_id),
    ];
    if !s.c_user_id.is_empty() {
        pairs.push(format!("cUserId={}", s.c_user_id));
    }
    pairs.dedup();
    pairs.join("; ")
}

async fn api_call(client: &reqwest::Client, s: &Session, path: &str, data: Value) -> Result<Value, String> {
    let nonce = gen_nonce();
    let signed_nonce = B64.encode(Sha256::digest([b64d(&s.ssecurity), b64d(&nonce)].concat()));
    let data_str = serde_json::to_string(&data).unwrap_or_default();
    let mut params = BTreeMap::new();
    params.insert("data".to_string(), data_str.clone());
    let sig = api_signature(path, &signed_nonce, &nonce, &params);

    let url = format!("{}{}", API_HOST_CN, path);
    let form = vec![
        ("signature".to_string(), sig),
        ("_nonce".to_string(), nonce),
        ("data".to_string(), data_str),
    ];
    let r = post_form(
        client,
        &url,
        &ua_mihome(&s.device_id, &s.user_id),
        &form,
        &[
            ("x-xiaomi-protocal-flag-cli", "PROTOCAL-HTTP2"),
            ("Cookie", &cookie_header(s)),
        ],
    )
    .await?;
    let status = r.status();
    let body = r.text().await.map_err(|e| e.without_url().to_string())?;
    if status.as_u16() == 403 {
        return Err("403：serviceToken 无效或已过期".into());
    }
    if !status.is_success() {
        return Err(format!("HTTP {}", status.as_u16()));
    }
    parse_json(&body)
}

// ---------------------------------------------------------------- 内部辅助

fn lock(app: &App) -> std::sync::MutexGuard<'_, AppState> {
    app.0.lock().expect("state lock")
}

/// 记一条最近事件（环形保留 80 条），供设置页「活动日志」展示。
fn note(st: &mut AppState, kind: &str, msg: impl AsRef<str>) {
    st.log.push_back(json!({
        "ts": store::now_ms(),
        "kind": kind,
        "msg": msg.as_ref(),
    }));
    while st.log.len() > 80 {
        st.log.pop_front();
    }
}

fn new_ctx(session_user: &str) -> Context {
    Context {
        ssecurity: String::new(),
        nonce: String::new(),
        user_id: session_user.to_string(),
        c_user_id: String::new(),
    }
}

fn device_id_of(st: &AppState) -> String {
    st.session
        .as_ref()
        .map(|s| s.device_id.clone())
        .filter(|d| !d.is_empty())
        .unwrap_or_else(store::device_id)
}
// ---------------------------------------------------------------- 业务实现（纯 Rust，可无界面自测）

pub fn do_session(app: &App) -> Value {
    lock(app).snapshot()
}

pub fn do_logout(app: &App) {
    let mut st = lock(app);
    st.session = None;
    st.pending_otp = None;
    st.pending_qr = None;
    store::clear();
}

/// 扫码第一步：拿二维码图片 URL 与长轮询地址
pub async fn do_qr_start(app: &App) -> Result<Value, String> {
    let (client, device_id) = {
        let st = lock(app);
        (st.client.clone(), device_id_of(&st))
    };
    let callback = urlencoding::encode(CALLBACK);
    let url = format!(
        "{}/longPolling/loginUrl?sid={}&callback={}&_qrsize=180&_json=true",
        LOGIN_HOST, SID, callback
    );
    let r = get(&client, &url, &ua_mihome(&device_id, ""), 30).await?;
    let body = r.text().await.map_err(|e| e.without_url().to_string())?;
    let v = parse_json(&body)?;
    if v.get("code").and_then(|c| c.as_i64()) != Some(0) {
        return Err(format!("二维码获取失败（code={:?}）", v.get("code").and_then(|c| c.as_i64())));
    }
    let lp = v
        .get("lp")
        .or_else(|| v.get("loginUrl"))
        .and_then(|x| x.as_str())
        .unwrap_or_default()
        .to_string();
    let qr = v.get("qr").and_then(|x| x.as_str()).unwrap_or_default().to_string();
    if lp.is_empty() || qr.is_empty() {
        return Err("二维码响应缺字段".into());
    }
    trusted_credential_url(&lp)?;
    trusted_credential_url(&qr)?;
    lock(app).pending_qr = Some(lp.clone());
    // 直接把二维码图片取回来转成 data URL：避免 WebView 对远端图片的
    // referrer/CSP 限制，也避免二维码地址被浏览器缓存成旧图。
    let mut qr_image = String::new();
    if let Ok(resp) = client
        .get(trusted_credential_url(&qr)?)
        .header(reqwest::header::USER_AGENT, ua_mihome(&device_id, ""))
        .timeout(Duration::from_secs(20))
        .send()
        .await
    {
        if resp.status().is_success() {
            if let Ok(bytes) = resp.bytes().await {
                if bytes.len() > 256 {
                    use base64::engine::general_purpose::STANDARD as B64E;
                    qr_image = format!("data:image/png;base64,{}", B64E.encode(bytes));
                }
            }
        }
    }
    Ok(json!({
        "qr": qr,
        "qr_image": qr_image,
        "lp": lp,
        "timeout": v.get("timeout").cloned().unwrap_or(json!(300)),
        "state": "waiting",
    }))
}

/// 扫码第二步：长轮询；扫码确认后自动换票并保存会话。
///
/// 兼容旧调用方：固定使用 `AppState.pending_qr` 槽位。GPUI 版通过
/// [`do_qr_poll_cancellable`] 传入自己的 `lp` 与取消判断，避免切页签 / 重新获取
/// 二维码后，在途的旧轮询仍把账号写进会话。
pub async fn do_qr_poll(app: &App) -> Result<Value, String> {
    let lp = {
        let st = lock(app);
        st.pending_qr.clone().ok_or("请先获取二维码")?
    };
    do_qr_poll_cancellable(app, &lp, || false).await
}

/// 可取消的扫码轮询：`lp` 为本次二维码自己的长轮询地址；`cancelled()` 为真时
/// 不再发起换票、不修改 `AppState.session`，也不会把会话写入磁盘。
///
/// 返回 `{"state":"cancelled"}` 表示取消，调用方直接丢弃本次二维码即可。
pub async fn do_qr_poll_cancellable<F>(app: &App, lp: &str, cancelled: F) -> Result<Value, String>
where
    F: Fn() -> bool,
{
    if cancelled() {
        return Ok(json!({"state": "cancelled"}));
    }
    let (client, jar, device_id) = {
        let st = lock(app);
        (st.client.clone(), st.jar.clone(), device_id_of(&st))
    };
    trusted_credential_url(lp)?;
    let r = match get(&client, lp, &ua_mihome(&device_id, ""), 40).await {
        Ok(r) => r,
        Err(_) => return Ok(json!({"state": "waiting"})),
    };
    if cancelled() {
        return Ok(json!({"state": "cancelled"}));
    }
    if r.status().as_u16() == 408 || !r.status().is_success() {
        return Ok(json!({"state": "waiting"}));
    }
    let body = r.text().await.unwrap_or_default();
    if cancelled() {
        return Ok(json!({"state": "cancelled"}));
    }
    if body.trim().is_empty() {
        return Ok(json!({"state": "waiting"}));
    }
    let v = match parse_json(&body) {
        Ok(v) => v,
        Err(_) => return Ok(json!({"state": "waiting"})),
    };
    let code = v.get("code").and_then(|c| c.as_i64()).unwrap_or(-1);
    if code != 0 {
        let msg = v.get("message").and_then(|m| m.as_str()).unwrap_or("");
        if msg.contains("expire") || code == 70016 {
            return Ok(json!({"state": "expired"}));
        }
        return Ok(json!({"state": "waiting"}));
    }

    let mut ctx = new_ctx(&v.get("userId").map(num_to_string).unwrap_or_default());
    if let Some(sec) = v.get("ssecurity").and_then(|s| s.as_str()) {
        ctx.ssecurity = sec.to_string();
    }
    let loc = v.get("location").and_then(|l| l.as_str()).unwrap_or_default().to_string();
    if cancelled() {
        return Ok(json!({"state": "cancelled"}));
    }
    // 先走「不落盘、不改 AppState」的版本；确认没被取消后再一次性提交并持久化。
    let result = if !loc.is_empty() && !ctx.ssecurity.is_empty() {
        finish_login_raw(&client, &jar, &mut ctx, &loc, &device_id).await
    } else {
        login_via_cookies_raw(&client, &jar, &mut ctx, &device_id).await
    };
    match result {
        Ok(sess) => {
            if cancelled() {
                return Ok(json!({"state": "cancelled"}));
            }
            let mut st = lock(app);
            // 取消判断放在持有 AppState 锁之后再做一次；取消方也会先置位再等锁，
            // 因此已取消的二维码不会在这里留下会话。
            if cancelled() {
                return Ok(json!({"state": "cancelled"}));
            }
            st.session = Some(sess.clone());
            if st.pending_qr.as_deref() == Some(lp) {
                st.pending_qr = None;
            }
            note(&mut st, "login", format!("扫码登录成功：{}", sess.user_id));
            persist_session(&sess);
            Ok(json!({"state": "done", "user_id": sess.user_id}))
        }
        Err(e) => Err(e),
    }
}

/// 账号密码登录；需要验证码时返回 need_code
pub async fn do_pwd_login(app: &App, user: &str, password: &str) -> Result<Value, String> {
    let (client, jar, device_id) = {
        let st = lock(app);
        (st.client.clone(), st.jar.clone(), device_id_of(&st))
    };
    let mut ctx = new_ctx(user);
    let v1 = step1(&client, &mut ctx, &device_id).await?;
    let code = v1.get("code").and_then(|c| c.as_i64()).unwrap_or(-1);
    let loc = v1.get("location").and_then(|l| l.as_str()).unwrap_or_default().to_string();

    if code == 0 && loc.starts_with("http") {
        let sess = finish_login(&client, &jar, &mut ctx, &loc, &device_id).await?;
        {
            let mut st = lock(app);
            st.session = Some(sess.clone());
            note(&mut st, "login", format!("密码登录成功：{}", sess.user_id));
        }
        return Ok(json!({"state": "done", "user_id": sess.user_id}));
    }

    let sign = v1.get("_sign").and_then(|s| s.as_str()).map(|s| s.to_string());
    let v2 = step2_password(&client, &mut ctx, &device_id, user, password, sign.as_deref()).await?;

    let loc2 = v2.get("location").and_then(|l| l.as_str()).unwrap_or_default().to_string();
    let nurl = v2
        .get("notificationUrl")
        .and_then(|l| l.as_str())
        .unwrap_or_default()
        .to_string();

    if loc2.starts_with("http") && !ctx.ssecurity.is_empty() {
        let sess = finish_login(&client, &jar, &mut ctx, &loc2, &device_id).await?;
        {
            let mut st = lock(app);
            st.session = Some(sess.clone());
            note(&mut st, "login", format!("密码登录成功：{}", sess.user_id));
        }
        return Ok(json!({"state": "done", "user_id": sess.user_id}));
    }

    if !nurl.is_empty() {
        let pending = otp_start(&client, &nurl, &device_id, user).await?;
        let method = pending.method.clone();
        {
            let mut st = lock(app);
            st.pending_otp = Some(pending);
            note(&mut st, "otp", format!("验证码已下发（{}）", method));
        }
        return Ok(json!({
            "state": "need_code",
            "method": method,
            "message": if method == "Email" { "验证码已发送到邮箱" } else { "验证码已发送到手机短信" },
        }));
    }

    Err(format!(
        "登录未完成（code={:?}）",
        v2.get("code").and_then(|c| c.as_i64())
    ))
}

pub async fn do_submit_code(app: &App, code: &str) -> Result<Value, String> {
    let (client, jar, device_id, pending) = {
        let st = lock(app);
        let p = st.pending_otp.clone().ok_or("没有待验证的登录")?;
        (st.client.clone(), st.jar.clone(), device_id_of(&st), p)
    };
    let mut ctx = new_ctx(&pending.user);
    let sess = otp_verify(&client, &jar, &mut ctx, &device_id, &pending, code).await?;
    {
        let mut st = lock(app);
        st.session = Some(sess.clone());
        st.pending_otp = None;
    }
    Ok(json!({"state": "done", "user_id": sess.user_id}))
}

/// 单独换票（调试用）
pub async fn do_sts(app: &App, location: &str) -> Result<Value, String> {
    let (client, jar, device_id, user) = {
        let st = lock(app);
        let u = st.session.as_ref().map(|s| s.user_id.clone()).unwrap_or_default();
        (st.client.clone(), st.jar.clone(), device_id_of(&st), u)
    };
    let mut ctx = new_ctx(&user);
    let sess = finish_login(&client, &jar, &mut ctx, location, &device_id).await?;
    Ok(json!({"ok": true, "user_id": sess.user_id}))
}

/// 设备列表（验证会话可用性）
pub async fn do_devices(app: &App) -> Result<Value, String> {
    let (client, sess) = {
        let st = lock(app);
        let s = st.session.clone().ok_or("未登录")?;
        (st.client.clone(), s)
    };
    let data = json!({"getVirtualModel": true, "getHuamiDevices": 0, "limit": 200});
    let v = api_call(&client, &sess, "/home/device_list", data).await?;
    let code = v.get("code").and_then(|c| c.as_i64()).unwrap_or(0);
    let message = v
        .get("message")
        .and_then(|m| m.as_str())
        .unwrap_or("ok")
        .to_string();
    if code != 0 {
        let hint = match code {
            2 | 3 | 4 => "（serviceToken 可能已失效，退出后重新登录即可）",
            _ => "",
        };
        return Err(format!("接口返回 code={} {} {}", code, message, hint));
    }
    let raw = v
        .get("result")
        .and_then(|r| r.get("list"))
        .cloned()
        .unwrap_or(json!([]));
    let list = raw.as_array().cloned().unwrap_or_default();
    let mut items: Vec<Value> = list
        .iter()
        .map(|d| {
            let did = match d.get("did") {
                Some(Value::String(s)) => s.clone(),
                Some(o) => o.to_string(),
                None => String::new(),
            };
            json!({
                "did": did,
                "name": d.get("name").and_then(|x| x.as_str()).unwrap_or(""),
                "model": d.get("model").and_then(|x| x.as_str()).unwrap_or(""),
                "online": d.get("isOnline").and_then(|x| x.as_bool()).unwrap_or(false),
                "home": d.get("home_name").and_then(|x| x.as_str()).unwrap_or(""),
                "room": d.get("room_name").and_then(|x| x.as_str()).unwrap_or(""),
                "mac": d.get("mac").and_then(|x| x.as_str()).unwrap_or(""),
                "pd_id": match d.get("pd_id") {
                    Some(Value::String(s)) => s.clone(),
                    Some(o) => o.to_string(),
                    None => String::new(),
                },
                // 固件版本藏在 extra.fw_version 里（充电站等设备的页面要显示）
                "firmware": d
                    .get("extra")
                    .and_then(|e| e.get("fw_version"))
                    .and_then(|x| x.as_str())
                    .unwrap_or(""),
                "localip": d.get("localip").and_then(|x| x.as_str()).unwrap_or(""),
                "ssid": d.get("ssid").and_then(|x| x.as_str()).unwrap_or(""),
            })
        })
        .collect();
    items.sort_by(|a, b| {
        let oa = a.get("online").and_then(|x| x.as_bool()).unwrap_or(false);
        let ob = b.get("online").and_then(|x| x.as_bool()).unwrap_or(false);
        let na = a.get("name").and_then(|x| x.as_str()).unwrap_or("");
        let nb = b.get("name").and_then(|x| x.as_str()).unwrap_or("");
        ob.cmp(&oa).then_with(|| na.cmp(nb))
    });
    let online = items
        .iter()
        .filter(|d| d.get("online").and_then(|x| x.as_bool()).unwrap_or(false))
        .count();
    {
        let mut st = lock(app);
        note(
            &mut st,
            "device",
            format!("读取设备列表：{} 台，在线 {}", items.len(), online),
        );
    }
    Ok(json!({
        "code": code,
        "message": message,
        "total": items.len(),
        "online": online,
        "devices": items,
    }))
}

/// 常见可控属性的探测表：(siid, piid, 名称, 类型)
const PROBE_PROPS: &[(u32, u32, &str, &str)] = &[
    (2, 1, "开关", "bool"),
    (2, 2, "亮度", "num"),
    (2, 3, "色温", "num"),
    (3, 1, "开关（第二路）", "bool"),
    (3, 2, "亮度（第二路）", "num"),
];

/// 读取设备可控属性：`/miotspec/prop/get`，只返回 code==0 的项。
/// 按前端给的 (siid,piid) 批量取值（spec 驱动），返回 {keys: {"2.1": value}, items: [...]}。
pub async fn do_prop_get(app: &App, did: &str, items: Vec<Value>) -> Result<Value, String> {
    if did.trim().is_empty() {
        return Err("设备 did 为空".into());
    }
    let (client, sess) = {
        let st = lock(app);
        let s = st.session.clone().ok_or("未登录")?;
        (st.client.clone(), s)
    };
    let mut params = Vec::new();
    for it in items.iter().take(40) {
        let siid = it.get("siid").and_then(|x| x.as_u64()).unwrap_or(0);
        let piid = it.get("piid").and_then(|x| x.as_u64()).unwrap_or(0);
        if siid > 0 && piid > 0 {
            params.push(json!({"did": did, "siid": siid, "piid": piid}));
        }
    }
    if params.is_empty() {
        return Err("没有要读取的属性".into());
    }
    let v = api_call(&client, &sess, "/miotspec/prop/get", json!({"params": params})).await?;
    let code = v.get("code").and_then(|c| c.as_i64()).unwrap_or(0);
    if code != 0 {
        let msg = v.get("message").and_then(|m| m.as_str()).unwrap_or("");
        return Err(format!("接口返回 code={} {}", code, msg));
    }
    let list = v.get("result").and_then(|r| r.as_array()).cloned().unwrap_or_default();
    let mut out = Vec::new();
    let mut map = serde_json::Map::new();
    for item in &list {
        let siid = item.get("siid").and_then(|x| x.as_u64()).unwrap_or(0);
        let piid = item.get("piid").and_then(|x| x.as_u64()).unwrap_or(0);
        let ok = item.get("code").and_then(|x| x.as_i64()).unwrap_or(-1) == 0;
        let value = item.get("value").cloned().unwrap_or(Value::Null);
        if ok {
            map.insert(format!("{}.{}", siid, piid), value.clone());
        }
        out.push(json!({"siid": siid, "piid": piid, "code": item.get("code").cloned().unwrap_or(json!(0)), "value": value}));
    }
    Ok(json!({"ok": true, "did": did, "keys": Value::Object(map), "items": out}))
}

/// 云端历史：读取设备上报给米家云的属性 / 事件数据（`/user/get_user_device_data`）。
///
/// - `did`：设备 ID；`key`：设备上报时使用的键（不同固件不同，由调用方探测/配置）；
/// - `typ`：`prop`（属性）或 `event`（事件）；
/// - `time_start` / `time_end`：Unix 秒；`limit`：最多返回条数（上限 1000）。
///
/// 返回原始 `result` 数组（每项一般含 `time` / `value` / `key` / `type`），
/// 由上层负责解析与单位换算。
pub async fn do_user_device_data(
    app: &App,
    did: &str,
    key: &str,
    typ: &str,
    time_start: i64,
    time_end: i64,
    limit: u32,
) -> Result<Value, String> {
    if did.trim().is_empty() {
        return Err("设备 did 为空".into());
    }
    if key.trim().is_empty() {
        return Err("历史数据的 key 为空".into());
    }
    let (client, sess) = {
        let st = lock(app);
        let s = st.session.clone().ok_or("未登录")?;
        (st.client.clone(), s)
    };
    let data = json!({
        "did": did,
        "uid": sess.user_id,
        "key": key,
        "type": if typ.is_empty() { "prop" } else { typ },
        "time_start": time_start,
        "time_end": time_end,
        "limit": limit.clamp(1, 1000),
    });
    let v = api_call(&client, &sess, "/user/get_user_device_data", data).await?;
    let code = v.get("code").and_then(|c| c.as_i64()).unwrap_or(0);
    if code != 0 {
        let msg = v.get("message").and_then(|m| m.as_str()).unwrap_or("").to_string();
        return Err(format!("接口返回 code={} {}", code, msg));
    }
    Ok(v)
}

pub async fn do_props(app: &App, did: &str) -> Result<Value, String> {
    if did.trim().is_empty() {
        return Err("设备 did 为空".into());
    }
    let (client, sess) = {
        let st = lock(app);
        let s = st.session.clone().ok_or("未登录")?;
        (st.client.clone(), s)
    };
    let params: Vec<Value> = PROBE_PROPS
        .iter()
        .map(|(siid, piid, _, _)| json!({"did": did, "siid": siid, "piid": piid}))
        .collect();
    let v = api_call(&client, &sess, "/miotspec/prop/get", json!({"params": params})).await?;
    let code = v.get("code").and_then(|c| c.as_i64()).unwrap_or(0);
    if code != 0 {
        let msg = v.get("message").and_then(|m| m.as_str()).unwrap_or("").to_string();
        return Err(format!("接口返回 code={} {}", code, msg));
    }
    let list = v
        .get("result")
        .and_then(|r| r.as_array())
        .cloned()
        .unwrap_or_default();
    let mut out = Vec::new();
    for item in &list {
        let siid = item.get("siid").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
        let piid = item.get("piid").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
        let c = item.get("code").and_then(|x| x.as_i64()).unwrap_or(-1);
        if c != 0 {
            continue;
        }
        let meta = PROBE_PROPS.iter().find(|(s, p, _, _)| *s == siid && *p == piid);
        let (label, kind) = match meta {
            Some((_, _, l, k)) => (l.to_string(), k.to_string()),
            None => (format!("{}.{}", siid, piid), "num".to_string()),
        };
        out.push(json!({
            "siid": siid,
            "piid": piid,
            "label": label,
            "kind": kind,
            "value": item.get("value").cloned().unwrap_or(Value::Null),
        }));
    }
    Ok(json!({"ok": true, "did": did, "props": out}))
}

/// 写单个属性：`/miotspec/prop/set`。
pub async fn do_set_prop(
    app: &App,
    did: &str,
    siid: u32,
    piid: u32,
    value: Value,
) -> Result<Value, String> {
    let (client, sess) = {
        let st = lock(app);
        let s = st.session.clone().ok_or("未登录")?;
        (st.client.clone(), s)
    };
    let body = json!({"params": [{"did": did, "siid": siid, "piid": piid, "value": value}]});
    let v = api_call(&client, &sess, "/miotspec/prop/set", body).await?;
    let code = v.get("code").and_then(|c| c.as_i64()).unwrap_or(0);
    if code != 0 {
        let msg = v.get("message").and_then(|m| m.as_str()).unwrap_or("").to_string();
        return Err(format!("接口返回 code={} {}", code, msg));
    }
    note(
        &mut lock(app),
        "device",
        format!("写入属性 {}.{} = {}", siid, piid, value),
    );
    Ok(json!({"ok": true}))
}

/// 会话续期：用已保存的 location + nonce 重新换票，刷新 serviceToken。
pub async fn do_renew(app: &App) -> Result<Value, String> {
    let (client, jar, sess) = {
        let st = lock(app);
        let s = st.session.clone().ok_or("未登录")?;
        (st.client.clone(), st.jar.clone(), s)
    };
    let location = sess
        .location
        .clone()
        .filter(|l| l.starts_with("http"))
        .ok_or("这个会话里没有 location，无法续期，请退出后重新登录")?;
    if sess.ssecurity.is_empty() {
        return Err("这个会话里没有 ssecurity，无法续期".into());
    }
    seed_jar(&jar, &sess.cookies);
    let mut ctx = Context {
        ssecurity: sess.ssecurity.clone(),
        nonce: sess.nonce.clone().unwrap_or_default(),
        user_id: sess.user_id.clone(),
        c_user_id: sess.c_user_id.clone(),
    };
    let device_id = if sess.device_id.is_empty() {
        store::device_id()
    } else {
        sess.device_id.clone()
    };
    match finish_login(&client, &jar, &mut ctx, &location, &device_id).await {
        Ok(s2) => {
            let mut st = lock(app);
            st.session = Some(s2.clone());
            note(&mut st, "renew", "serviceToken 已续期");
            Ok(json!({"ok": true, "user_id": s2.user_id, "saved_at": s2.saved_at}))
        }
        Err(e) => {
            note(&mut lock(app), "renew", format!("续期失败：{}", e));
            Err(format!("续期失败：{}", e))
        }
    }
}

/// 把会话里的 cookie 重新注入 jar（进程重启后 jar 是空的）。
/// 用已保存的凭证静默恢复登录：先试 passToken（serviceLogin），再试 location + nonce 换票。
/// 用一次最小请求验证 (ssecurity, serviceToken) 是否成对可用。
async fn verify_session(client: &reqwest::Client, s: &Session) -> Result<(), String> {
    let v = api_call(
        client,
        s,
        "/home/device_list",
        json!({"getVirtualModel": true, "limit": 1}),
    )
    .await?;
    match v.get("code").and_then(|c| c.as_i64()) {
        Some(0) => Ok(()),
        Some(c) => Err(format!("code={c}")),
        None => Err("响应缺少 code".into()),
    }
}

pub async fn do_restore(app: &App) -> Result<Value, String> {
    let (client, jar, sess) = {
        let st = lock(app);
        let s = st.session.clone().ok_or("本机没有保存的登录凭证")?;
        (st.client.clone(), st.jar.clone(), s)
    };
    seed_jar(&jar, &sess.cookies);
    let device_id = if sess.device_id.is_empty() {
        store::device_id()
    } else {
        sess.device_id.clone()
    };
    // 1) 优先用 passToken cookie 重新走一遍登录（拿到的 ssecurity 与 token 才是一对）
    let mut ctx = Context {
        ssecurity: String::new(),
        nonce: String::new(),
        user_id: sess.user_id.clone(),
        c_user_id: sess.c_user_id.clone(),
    };
    let mut first_err: Option<String>;
    if let Ok(s2) = login_via_cookies(&client, &jar, &mut ctx, &device_id).await {
        match verify_session(&client, &s2).await {
            Ok(()) => return finish_restore(app, s2),
            Err(e) => first_err = Some(format!("cookie 登录拿到的新票据不可用（{e}）")),
        }
    } else {
        first_err = Some("passToken 已失效".into());
    }
    // 2) 退回：用上次的 location + nonce 续票，但同样必须验签通过
    if let Some(loc) = sess.location.clone().filter(|l| l.starts_with("http")) {
        let mut ctx2 = Context {
            ssecurity: sess.ssecurity.clone(),
            nonce: sess.nonce.clone().unwrap_or_default(),
            user_id: sess.user_id.clone(),
            c_user_id: sess.c_user_id.clone(),
        };
        match finish_login(&client, &jar, &mut ctx2, &loc, &device_id).await {
            Ok(s2) => match verify_session(&client, &s2).await {
                Ok(()) => return finish_restore(app, s2),
                Err(e) => first_err = Some(format!("续票后仍不可用（{e}），请重新登录")),
            },
            Err(e) => first_err = Some(format!("续票失败（{e}）")),
        }
    }
    let first_err = first_err.unwrap_or_default();
    // 票据对不上（invalid signature / auth err）说明这对 (ssecurity, serviceToken) 已经废了，
    // 清掉本地凭证，避免每次启动都拿坏票去请求。
    if first_err.contains("invalid signature") || first_err.contains("auth") {
        let _ = store::clear();
    }
    note(
        &mut lock(app),
        "restore",
        format!("自动恢复失败：{first_err}"),
    );
    Err("登录凭证已过期或签名失效，请重新扫码 / 账号密码登录".to_string())
}

fn finish_restore(app: &App, s: Session) -> Result<Value, String> {
    // 恢复时换到的 serviceToken 可能已经刷新，必须回写，否则下次启动还在用旧票据
    let save_err = if crate::settings::Settings::load().remember_session {
        store::save(&s).err().map(|e| e.to_string())
    } else {
        None
    };
    let mut st = lock(app);
    st.session = Some(s.clone());
    note(
        &mut st,
        "restore",
        match &save_err {
            Some(e) => format!("已用保存的凭证恢复登录（回写失败：{e}）"),
            None => "已用保存的凭证恢复登录".to_string(),
        },
    );
    Ok(json!({"ok": true, "user_id": s.user_id, "saved_at": s.saved_at, "save_error": save_err}))
}

fn seed_jar(jar: &reqwest::cookie::Jar, cookies: &std::collections::BTreeMap<String, String>) {

    for host in [
        "https://account.xiaomi.com",
        "https://sts.api.io.mi.com",
        "https://api.io.mi.com/app",
    ] {
        if let Ok(u) = reqwest::Url::parse(host) {
            for (k, v) in cookies {
                if k == "serviceToken" || k == "yetAnotherServiceToken" {
                    continue; // 旧票会盖掉这次新换到的票
                }
                jar.add_cookie_str(&format!("{}={}", k, v), &u);
            }
        }
    }
}

// ---------------------------------------------------------------- 验证码重发

/// 重发短信 / 邮箱验证码：沿用待验证上下文的 `notification_url`，成功后替换
/// `pending_otp`。
pub async fn do_resend_otp(app: &App) -> Result<Value, String> {
    let (client, device_id, pending) = {
        let st = lock(app);
        let p = st.pending_otp.clone().ok_or("没有待验证的登录")?;
        (st.client.clone(), device_id_of(&st), p)
    };
    let p2 = otp_start(&client, &pending.notification_url, &device_id, &pending.user).await?;
    let method = p2.method.clone();
    {
        let mut st = lock(app);
        st.pending_otp = Some(p2);
        note(&mut st, "otp", "已重新发送验证码");
    }
    Ok(json!({"ok": true, "method": method}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offline_app() -> App {
        App(std::sync::Mutex::new(AppState {
            client: reqwest::Client::new(),
            jar: Arc::new(reqwest::cookie::Jar::default()),
            session: None,
            pending_otp: None,
            pending_qr: None,
            log: std::collections::VecDeque::new(),
        }))
    }

    #[test]
    fn invalid_json_does_not_disclose_response() {
        let err = parse_json("secret-test-cookie-123").unwrap_err();
        assert!(!err.contains("secret-test-cookie-123"));
    }

    #[test]
    fn credential_destinations_require_https_and_exact_domain_boundaries() {
        for url in ["https://account.xiaomi.com/pass/serviceLogin", "https://lp.account.xiaomi.com/longPolling/login", "https://sts.api.io.mi.com/sts", "https://sts-hlth.io.mi.com/healthapp/sts", "https://hlth.io.mi.com/app/v1"] {
            assert!(trusted_credential_url(url).is_ok(), "expected trusted: {url}");
        }
        for url in ["https://account.xiaomi.com.evil.invalid/", "https://evil.invalid/?next=account.xiaomi.com", "https://account.xiaomi.com@evil.invalid/", "https://evil@account.xiaomi.com/", "http://account.xiaomi.com/", "https://account.xiaomi.com:8443/", "https://evilaccount.xiaomi.com/", "https://127.0.0.1/", "file:///tmp/session.json"] {
            assert!(trusted_credential_url(url).is_err(), "expected denied: {url}");
        }
    }

    #[test]
    fn every_redirect_is_resolved_then_validated() {
        let base = trusted_credential_url("https://account.xiaomi.com/pass/serviceLogin").unwrap();
        assert_eq!(trusted_redirect(&base, "/identity/list").unwrap().host_str(), Some("account.xiaomi.com"));
        assert!(trusted_redirect(&base, "https://sts-hlth.io.mi.com/healthapp/sts").is_ok());
        for location in ["//evil.invalid/", "https://evil.invalid/", "http://account.xiaomi.com/", "https://account.xiaomi.com.evil.invalid/"] {
            assert!(trusted_redirect(&base, location).is_err());
        }
    }

    #[test]
    fn cancelled_qr_poll_is_a_noop() {
        let app = offline_app();
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let v = rt
            .block_on(do_qr_poll_cancellable(&app, "https://example.invalid/lp", || true))
            .expect("cancelled poll should not fail");
        assert_eq!(v.get("state").and_then(|x| x.as_str()), Some("cancelled"));
        // 已取消的二维码不能留下会话，也不会发起任何请求（否则会走网络失败而不是返回 cancelled）。
        assert!(lock(&app).session.is_none());
    }
}
