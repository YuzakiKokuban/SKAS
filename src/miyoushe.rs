// Copyright 2026 YuzakiKokuban
// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use reqwest::blocking::{Client, RequestBuilder};
use reqwest::header::HeaderValue;
use serde_json::{Value, json};

use crate::utils::md5_hex;

const ROLE_URL: &str = "https://api-takumi.mihoyo.com/binding/api/getUserGameRolesByCookie";
// Protocol references (not an official API contract):
// https://github.com/Veersion/dsh-mys-checkin/blob/main/lib/config.js
// https://github.com/Veersion/dsh-mys-checkin/blob/main/lib/ds.js
// https://github.com/Petitopia/Planet-Plugin/blob/main/dist/lib/mysapi/api.js
// https://github.com/Petitopia/Planet-Plugin/blob/main/dist/lib/mysapi.js
const DS1_SALT: &str = "d9200c846b10886e8c874fc33c8f308b";
const DS2_SALT: &str = "xV8v4Qu54lUKrEYFZkJhB8cuOh9Asafs";

#[derive(Clone, Copy)]
pub struct Game {
    id: &'static str,
    name: &'static str,
    biz: &'static str,
    act_id: &'static str,
    signgame: &'static str,
    host: &'static str,
    ds2: bool,
}

const GAMES: [Game; 4] = [
    Game {
        id: "genshin",
        name: "原神",
        biz: "hk4e_cn",
        act_id: "e202311201442471",
        signgame: "hk4e",
        host: "https://api-takumi.mihoyo.com",
        ds2: false,
    },
    Game {
        id: "starrail",
        name: "崩坏：星穹铁道",
        biz: "hkrpg_cn",
        act_id: "e202304121516551",
        signgame: "hkrpg",
        host: "https://api-takumi.mihoyo.com",
        ds2: false,
    },
    Game {
        id: "zzz",
        name: "绝区零",
        biz: "nap_cn",
        act_id: "e202406242138391",
        signgame: "zzz",
        host: "https://act-nap-api.mihoyo.com",
        ds2: false,
    },
    Game {
        id: "planet",
        name: "星布谷地",
        biz: "hyg_cn",
        act_id: "e202611241658231",
        signgame: "hyg",
        host: "https://api-takumi.mihoyo.com",
        ds2: true,
    },
];

impl Game {
    fn url(&self, action: &str) -> String {
        if self.id == "planet" {
            format!("{}/event/luna/{action}", self.host)
        } else {
            format!("{}/event/luna/{}/{action}", self.host, self.signgame)
        }
    }
}

pub fn parse_cookies(raw: &str) -> Vec<String> {
    raw.split(['#', '\n'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

pub fn parse_games(raw: &str) -> Result<Vec<Game>> {
    let mut games = Vec::new();
    for id in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let game = GAMES
            .iter()
            .find(|game| game.id == id)
            .context("MIYOUSHE_GAMES accepts genshin,starrail,zzz,planet only")?;
        if !games.iter().any(|entry: &Game| entry.id == id) {
            games.push(*game);
        }
    }
    if games.is_empty() {
        bail!("MIYOUSHE_GAMES must select at least one game");
    }
    Ok(games)
}

pub struct MiyousheClient {
    http: Client,
    credentials: BTreeMap<String, String>,
    cookie: HeaderValue,
    device_id: String,
    device_fp: Option<HeaderValue>,
}

impl MiyousheClient {
    pub fn new(raw: &str) -> Result<Self> {
        if raw.bytes().any(|byte| byte.is_ascii_control()) {
            bail!("invalid Miyoushe Cookie header");
        }
        let fields: BTreeMap<_, _> = raw
            .split(';')
            .filter_map(|part| {
                let (key, value) = part.trim().split_once('=')?;
                Some((key.trim().to_owned(), value.trim().to_owned()))
            })
            .collect();
        let device_id = fields
            .get("x-rpc-device_id")
            .cloned()
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let device_fp = fields
            .get("x-rpc-device_fp")
            .map(|value| HeaderValue::from_str(value))
            .transpose()
            .context("invalid Miyoushe device fingerprint")?;
        let mut cookie = HeaderValue::from_str(&credential_cookie(&fields))
            .context("invalid Miyoushe Cookie header")?;
        cookie.set_sensitive(true);
        let mut builder = Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none());
        if let Some(path) = std::env::var_os("SSL_CERT_FILE").filter(|p| !p.is_empty()) {
            let pem = std::fs::read(path).context("could not read SSL_CERT_FILE")?;
            let certificates = reqwest::Certificate::from_pem_bundle(&pem)
                .context("invalid SSL_CERT_FILE certificate bundle")?;
            if certificates.is_empty() {
                bail!("SSL_CERT_FILE contains no certificates");
            }
            for certificate in certificates {
                builder = builder.add_root_certificate(certificate);
            }
        }
        Ok(Self {
            http: builder
                .build()
                .context("failed to build Miyoushe HTTP client")?,
            cookie,
            credentials: fields,
            device_id,
            device_fp,
        })
    }

    fn request(&self, game: &Game, builder: RequestBuilder) -> Result<Value> {
        let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let mut request = builder
            .build()
            .context("failed to build Miyoushe request")?;
        let body = request
            .body()
            .and_then(|body| body.as_bytes())
            .unwrap_or_default();
        let nonce = if game.ds2 {
            rand::random_range(100000..1000000_u32).to_string()
        } else {
            uuid::Uuid::new_v4().simple().to_string()[..6].to_owned()
        };
        let ds = sign_ds(
            game.ds2,
            timestamp,
            &nonce,
            body,
            request.url().query().unwrap_or_default(),
        );
        let headers = request.headers_mut();
        headers.insert("Cookie", self.cookie.clone());
        headers.insert("DS", HeaderValue::from_str(&ds)?);
        let version = if game.ds2 { "2.118.1" } else { "2.109.0" };
        headers.insert("x-rpc-app_version", HeaderValue::from_static(version));
        headers.insert(
            "x-rpc-client_type",
            HeaderValue::from_static(if game.ds2 { "2" } else { "5" }),
        );
        headers.insert("x-rpc-platform", HeaderValue::from_static("android"));
        headers.insert("x-rpc-channel", HeaderValue::from_static("mihoyo"));
        headers.insert("x-rpc-signgame", HeaderValue::from_static(game.signgame));
        headers.insert("x-rpc-device_id", HeaderValue::from_str(&self.device_id)?);
        if let Some(fp) = &self.device_fp {
            headers.insert("x-rpc-device_fp", fp.clone());
        }
        headers.insert(
            "X-Requested-With",
            HeaderValue::from_static("com.mihoyo.hyperion"),
        );
        headers.insert("Origin", HeaderValue::from_static("https://act.mihoyo.com"));
        headers.insert(
            "Referer",
            HeaderValue::from_static("https://act.mihoyo.com/"),
        );
        headers.insert("User-Agent", HeaderValue::from_str(&format!(
            "Mozilla/5.0 (Linux; Android 12) AppleWebKit/537.36 Chrome/103.0.5060.129 Mobile Safari/537.36 miHoYoBBS/{version}"))?);
        self.http
            .execute(request)
            .context("Miyoushe request failed")?
            .error_for_status()
            .context("Miyoushe HTTP error")?
            .json()
            .context("invalid Miyoushe JSON response")
    }

    fn roles(&self, game: &Game) -> Result<Vec<Value>> {
        let response = self.request(
            game,
            self.http.get(ROLE_URL).query(&[("game_biz", game.biz)]),
        )?;
        check_response(&response)?;
        response
            .pointer("/data/list")
            .and_then(Value::as_array)
            .cloned()
            .context("missing role list")
    }

    fn sign_role(&self, game: &Game, role: &Value) -> Result<&'static str> {
        let uid = role
            .get("game_uid")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .context("missing role UID")?;
        let region = role
            .get("region")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .context("missing role region")?;
        let params = [
            ("act_id", game.act_id),
            ("region", region),
            ("uid", uid),
            ("lang", "zh-cn"),
        ];
        let info = self.request(game, self.http.get(game.url("info")).query(&params))?;
        check_response(&info)?;
        match info.pointer("/data/is_sign").and_then(Value::as_bool) {
            Some(true) => return Ok("INFO - 今日已签到"),
            Some(false) => {}
            None => bail!("missing sign status"),
        }
        let response = self.request(
            game,
            self.http.post(game.url("sign")).json(
                &json!({"act_id": game.act_id, "region": region, "uid": uid, "lang": "zh-cn"}),
            ),
        )?;
        sign_outcome(&response)
    }

    pub fn run_sign(&mut self, games: &[Game]) -> (bool, Vec<String>) {
        let mut success = true;
        let mut logs = Vec::new();
        match crate::miyoushe_auth::refresh(
            &self.http,
            &mut self.credentials,
            &self.device_id,
            self.device_fp.as_ref().and_then(|fp| fp.to_str().ok()),
        ) {
            Ok(true) => match HeaderValue::from_str(&credential_cookie(&self.credentials)) {
                Ok(mut cookie) => {
                    cookie.set_sensitive(true);
                    self.cookie = cookie;
                    logs.push("INFO - 已通过 SToken V2 换取签到凭据".into());
                }
                Err(_) => return (false, vec!["FAIL - V2 换票返回无效 Cookie".into()]),
            },
            Ok(false) => {}
            Err(error) => logs.push(format!("WARN - {error}，继续验证原有 Cookie")),
        }
        let mut role_count = 0;
        for game in games {
            match self.roles(game) {
                Ok(roles) => {
                    if roles.is_empty() {
                        logs.push(format!("[{}] SKIP - 未绑定角色", game.name));
                    }
                    for role in roles {
                        role_count += 1;
                        let nickname = role
                            .get("nickname")
                            .and_then(Value::as_str)
                            .unwrap_or("角色");
                        let outcome = match self.sign_role(game, &role) {
                            Ok(message) => message.to_owned(),
                            Err(error) => {
                                success = false;
                                format!("FAIL - {error}")
                            }
                        };
                        logs.push(format!("[{}] {nickname}: {outcome}", game.name));
                    }
                }
                Err(error) => {
                    success = false;
                    logs.push(format!("[{}] FAIL - {error}", game.name));
                }
            }
        }
        if success && role_count == 0 {
            success = false;
            logs.push("FAIL - 所选游戏未找到角色，请检查国服 Cookie 和游戏配置".into());
        }
        (success, logs)
    }
}

fn credential_cookie(fields: &BTreeMap<String, String>) -> String {
    let mut cookies = fields.clone();
    for (old, new) in [("ltoken", "ltoken_v2"), ("cookie_token", "cookie_token_v2")] {
        if let Some(value) = fields.get(old).filter(|value| value.starts_with("v2_")) {
            cookies.entry(new.into()).or_insert_with(|| value.clone());
        }
    }
    if let Some(uid) = fields.get("ltuid").or_else(|| fields.get("ltuid_v2")) {
        for name in ["ltuid", "ltuid_v2", "account_id", "account_id_v2"] {
            cookies.entry(name.into()).or_insert_with(|| uid.clone());
        }
    }
    if let Some(mid) = fields.get("mid").or_else(|| fields.get("ltmid_v2")) {
        for name in ["mid", "ltmid_v2", "account_mid_v2"] {
            cookies.entry(name.into()).or_insert_with(|| mid.clone());
        }
    }
    cookies
        .iter()
        .filter(|(key, _)| !key.starts_with("x-rpc-") && !key.starts_with("stoken"))
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("; ")
}

fn sign_ds(ds2: bool, timestamp: u64, nonce: &str, body: &[u8], query: &str) -> String {
    let salt = if ds2 { DS2_SALT } else { DS1_SALT };
    let mut input = format!("salt={salt}&t={timestamp}&r={nonce}").into_bytes();
    if ds2 {
        input.extend_from_slice(b"&b=");
        input.extend_from_slice(body);
        input.extend_from_slice(b"&q=");
        input.extend_from_slice(query.as_bytes());
    }
    format!("{timestamp},{nonce},{}", md5_hex(input))
}

fn requires_captcha(response: &Value) -> bool {
    matches!(
        response.get("retcode").and_then(Value::as_i64),
        Some(1034 | -999)
    ) || response.pointer("/data/success").and_then(Value::as_i64) == Some(1)
        || response
            .pointer("/data/risk_code")
            .is_some_and(|value| match value {
                Value::Number(number) => number.as_i64() != Some(0),
                Value::String(text) => !text.is_empty() && text != "0",
                Value::Null => false,
                _ => true,
            })
        || ["/data/gt", "/data/challenge"].iter().any(|path| {
            response
                .pointer(path)
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
        })
}

fn check_response(response: &Value) -> Result<()> {
    if requires_captcha(response) {
        bail!("触发验证码，请在米游社手动验证并补签");
    }
    match response.get("retcode").and_then(Value::as_i64) {
        Some(0) => Ok(()),
        Some(-100 | -111 | 10001 | 10010) => bail!("登录已失效，请更新 MIYOUSHE_COOKIE"),
        Some(code) => bail!("米游社接口失败 (retcode={code})"),
        None => bail!("米游社响应缺少 retcode"),
    }
}

fn sign_outcome(response: &Value) -> Result<&'static str> {
    if !requires_captcha(response) && response.get("retcode").and_then(Value::as_i64) == Some(-5003)
    {
        return Ok("INFO - 今日已签到");
    }
    check_response(response)?;
    Ok("SUCCESS - 签到成功")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selected_games_are_only_star_rail_and_planet() {
        let games = parse_games("starrail,planet").unwrap();
        assert_eq!(
            games.iter().map(|g| g.biz).collect::<Vec<_>>(),
            ["hkrpg_cn", "hyg_cn"]
        );
        assert_eq!(
            games[1].url("sign"),
            "https://api-takumi.mihoyo.com/event/luna/sign"
        );
        assert!(parse_games("typo").is_err());
        assert!(parse_games("").is_err());
        assert_eq!(parse_games("planet,planet").unwrap().len(), 1);
    }

    #[test]
    fn cookies_preserve_equals_and_extract_device() {
        let client = MiyousheClient::new("ltuid=123;ltoken=v2_fake=.CAE=;mid=test-mid;stoken=secret;x-rpc-device_id=test-device;x-rpc-device_fp=test-fp").unwrap();
        let cookie = client.cookie.to_str().unwrap();
        assert!(client.cookie.is_sensitive());
        assert!(cookie.contains("ltoken_v2=v2_fake=.CAE="));
        assert!(cookie.contains("ltmid_v2=test-mid"));
        assert!(!cookie.contains("stoken"));
        assert!(!cookie.contains("x-rpc-"));
        assert_eq!(client.device_id, "test-device");
        assert_eq!(client.device_fp.unwrap(), "test-fp");
        assert!(MiyousheClient::new("foo=bar\r\nInjected: yes").is_err());
        assert_eq!(
            parse_cookies("a=b;c=d,e#f=g\r\nh=i"),
            ["a=b;c=d,e", "f=g", "h=i"]
        );
    }

    #[test]
    fn risk_control_is_not_success() {
        assert!(sign_outcome(&json!({"retcode":0,"data":{}})).is_ok());
        assert!(
            sign_outcome(&json!({"retcode":-5003}))
                .unwrap()
                .starts_with("INFO")
        );
        for response in [
            json!({"retcode":0,"data":{"success":1}}),
            json!({"retcode":0,"data":{"risk_code":1034}}),
            json!({"retcode":0,"data":{"risk_code":"1"}}),
            json!({"retcode":0,"data":{"gt":"captcha"}}),
            json!({"retcode":1034}),
            json!({"retcode":-100}),
            json!({}),
        ] {
            assert!(sign_outcome(&response).is_err());
        }
    }

    #[test]
    fn ds2_covers_body_and_query() {
        let base = sign_ds(true, 123, "123456", b"{}", "uid=1");
        assert_ne!(base, sign_ds(true, 123, "123456", b"{}", "uid=2"));
        assert_ne!(base, sign_ds(true, 123, "123456", b"[]", "uid=1"));
    }
}
