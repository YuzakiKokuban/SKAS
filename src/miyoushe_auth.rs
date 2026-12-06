// Copyright 2026 YuzakiKokuban
// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use reqwest::blocking::Client;
use serde_json::{Value, json};

use crate::utils::md5_hex;

// V2 exchange protocol and passport DS salt:
// https://github.com/Womsxd/MihoyoBBSTools/blob/master/login.py
// https://github.com/Womsxd/MihoyoBBSTools/blob/master/setting.py
const EXCHANGE_URL: &str = "https://passport-api.mihoyo.com/account/ma-cn-session/app/exchange";
const PASSPORT_SALT: &str = "JwYDpKvLj6MrMqqYU6jTKF17KNO2PXoS";

pub fn refresh(
    http: &Client,
    fields: &mut BTreeMap<String, String>,
    device_id: &str,
    device_fp: Option<&str>,
) -> Result<bool> {
    if !fields
        .get("stoken")
        .is_some_and(|token| token.starts_with("v2_"))
    {
        return Ok(false);
    }
    refresh_at(http, fields, device_id, device_fp, EXCHANGE_URL)?;
    Ok(true)
}

fn refresh_at(
    http: &Client,
    fields: &mut BTreeMap<String, String>,
    device_id: &str,
    device_fp: Option<&str>,
    url: &str,
) -> Result<()> {
    let stoken = fields.get("stoken").context("V2 换票缺少 stoken")?;
    let mid = fields
        .get("mid")
        .or_else(|| fields.get("ltmid_v2"))
        .filter(|value| !value.is_empty())
        .context("V2 换票缺少 mid")?;
    let uid = fields
        .get("stuid")
        .or_else(|| fields.get("ltuid"))
        .or_else(|| fields.get("ltuid_v2"))
        .filter(|value| !value.is_empty())
        .context("V2 换票缺少账号 UID")?;
    let mut next = fields.clone();
    for (target, key) in [(2, "ltoken"), (4, "cookie_token")] {
        let body = json!({
            "dst_token_type": target,
            "src_token": {"token": stoken, "token_type": 1},
            "mid": mid,
        })
        .to_string();
        let timestamp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
        let nonce = uuid::Uuid::new_v4().simple().to_string()[..6].to_owned();
        let digest = md5_hex(format!(
            "salt={PASSPORT_SALT}&t={timestamp}&r={nonce}&b={body}&q="
        ));
        let mut request = http
            .post(url)
            .header("Content-Type", "application/json")
            .header("DS", format!("{timestamp},{nonce},{digest}"))
            .header("x-rpc-app_id", "bll8iq97cem8")
            .header("x-rpc-client_type", "2")
            .header("x-rpc-app_version", "2.117.0")
            .header("x-rpc-game_biz", "bbs_cn")
            .header("x-rpc-sys_version", "12")
            .header("x-rpc-sdk_version", "2.44.0")
            .header("x-rpc-account_version", "2.44.0")
            .header(
                "x-rpc-lifecycle_id",
                uuid::Uuid::new_v4().simple().to_string(),
            )
            .header("x-rpc-device_id", device_id)
            .header("x-rpc-device_name", "Xiaomi MI 6")
            .header("x-rpc-device_model", "Mi 6")
            .header("User-Agent", "okhttp/4.9.3")
            .body(body);
        if let Some(fp) = device_fp {
            request = request.header("x-rpc-device_fp", fp);
        }
        let response: Value = request
            .send()
            .context("V2 换票请求失败")?
            .error_for_status()
            .context("V2 换票 HTTP 错误")?
            .json()
            .context("V2 换票响应不是 JSON")?;
        let token = exchange_token(&response)?;
        next.insert(key.into(), token.into());
        next.insert(format!("{key}_v2"), token.into());
    }
    for key in ["ltuid", "ltuid_v2", "account_id", "account_id_v2"] {
        next.insert(key.into(), uid.clone());
    }
    for key in ["mid", "ltmid_v2", "account_mid_v2"] {
        next.insert(key.into(), mid.clone());
    }
    *fields = next;
    Ok(())
}

fn exchange_token(response: &Value) -> Result<&str> {
    match response.get("retcode").and_then(Value::as_i64) {
        Some(0) => {}
        Some(code) => bail!("V2 换票失败 (retcode={code})"),
        None => bail!("V2 换票响应缺少 retcode"),
    }
    response
        .pointer("/data/token/token")
        .and_then(Value::as_str)
        .filter(|token| !token.is_empty())
        .context("V2 换票响应缺少 token")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn v2_exchange_signs_requests_and_replaces_both_cookie_aliases() {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/exchange", server.local_addr().unwrap());
        let worker = std::thread::spawn(move || {
            for target in [2, 4] {
                let (mut stream, _) = server.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut bytes = Vec::new();
                let (head, body) = loop {
                    let mut buf = [0; 2048];
                    let count = stream.read(&mut buf).unwrap();
                    assert_ne!(count, 0);
                    bytes.extend_from_slice(&buf[..count]);
                    if let Some(end) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8(bytes[..end].to_vec()).unwrap();
                        let length: usize = head
                            .lines()
                            .find_map(|line| {
                                let (key, value) = line.split_once(':')?;
                                key.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse().unwrap())
                            })
                            .unwrap();
                        if bytes.len() >= end + 4 + length {
                            break (head, bytes[end + 4..end + 4 + length].to_vec());
                        }
                    }
                };
                let header = |name: &str| {
                    head.lines()
                        .find_map(|line| {
                            let (key, value) = line.split_once(':')?;
                            key.eq_ignore_ascii_case(name).then(|| value.trim())
                        })
                        .unwrap()
                };
                assert_eq!(header("x-rpc-device_id"), "test-device");
                assert_eq!(header("x-rpc-device_fp"), "test-fp");
                assert_eq!(header("x-rpc-app_id"), "bll8iq97cem8");
                assert!(!head.to_lowercase().contains("cookie:"));
                let payload: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(payload["dst_token_type"], target);
                assert_eq!(payload["src_token"]["token"], "v2_test-stoken");
                assert_eq!(payload["src_token"]["token_type"], 1);
                assert_eq!(payload["mid"], "test-mid");
                let ds: Vec<_> = header("ds").split(',').collect();
                let body = String::from_utf8(body).unwrap();
                assert_eq!(
                    ds[2],
                    crate::utils::md5_hex(format!(
                        "salt=JwYDpKvLj6MrMqqYU6jTKF17KNO2PXoS&t={}&r={}&b={body}&q=",
                        ds[0], ds[1]
                    ))
                );
                let body = format!(
                    r#"{{"retcode":0,"data":{{"token":{{"token":"v2_fresh-{target}"}}}}}}"#
                );
                write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            }
        });
        let mut fields = std::collections::BTreeMap::from([
            ("stoken".into(), "v2_test-stoken".into()),
            ("mid".into(), "test-mid".into()),
            ("ltuid".into(), "123".into()),
            ("ltoken".into(), "stale".into()),
        ]);
        refresh_at(
            &reqwest::blocking::Client::new(),
            &mut fields,
            "test-device",
            Some("test-fp"),
            &url,
        )
        .unwrap();
        worker.join().unwrap();
        assert_eq!(fields["ltoken"], "v2_fresh-2");
        assert_eq!(fields["ltoken_v2"], "v2_fresh-2");
        assert_eq!(fields["cookie_token"], "v2_fresh-4");
        assert_eq!(fields["cookie_token_v2"], "v2_fresh-4");
        assert_eq!(fields["ltuid_v2"], "123");
        assert_eq!(fields["account_mid_v2"], "test-mid");
    }

    #[test]
    fn exchange_errors_preserve_code_without_exposing_response_secrets() {
        let response =
            serde_json::json!({"retcode": -3260, "message": "secret-token", "data": null});
        let error = exchange_token(&response).unwrap_err().to_string();
        assert!(error.contains("-3260"));
        assert!(!error.contains("secret-token"));
        assert!(exchange_token(&serde_json::json!({"retcode":0,"data":{}})).is_err());
        assert!(
            exchange_token(&serde_json::json!({"retcode":0,"data":{"token":{"token":""}}}))
                .is_err()
        );
    }
}
