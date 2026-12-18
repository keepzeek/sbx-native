use axum::{extract::State, http::StatusCode, routing::get, Router};
use base64::{engine::general_purpose, Engine as _};
use libloading::Library;
use rand::rngs::OsRng;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::env;
use std::ffi::CString;
use std::fs;
use std::os::raw::{c_char, c_int};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use x25519_dalek::{PublicKey, StaticSecret};

#[derive(Clone)]
struct Config {
    file_path: PathBuf,
    sub_path: String,
    uuid: String,
    port: u16,
    argo_port: u16,
    argo_domain: String,
    argo_auth: String,
    disable_argo: bool,
    cfip: String,
    cfport: u16,
    name: String,
    s5_port: Option<u16>,
    hy2_port: Option<u16>,
    tuic_port: Option<u16>,
    anytls_port: Option<u16>,
    reality_port: Option<u16>,
    nezha_server: String,
    nezha_port: String,
    nezha_key: String,
    chat_id: String,
    bot_token: String,
    upload_url: String,
    project_url: String,
    auto_access: bool,
    yt_warpout: bool,
    show_log: bool,
}

impl Config {
    fn from_env() -> Self {
        let get_str = |k: &str, d: &str| {
            env::var(k)
                .unwrap_or_else(|_| d.to_string())
                .trim()
                .to_string()
        };
        let get_bool = |k: &str, d: bool| match env::var(k) {
            Ok(v) => matches!(v.trim().to_lowercase().as_str(), "1" | "true" | "yes"),
            Err(_) => d,
        };
        let get_opt_port = |k: &str| {
            env::var(k)
                .ok()
                .and_then(|v| v.trim().parse::<u16>().ok())
                .filter(|&p| p > 0)
        };
        let show_log = match env::var("DSHOW_LOG") {
            Ok(v) => !matches!(v.trim().to_lowercase().as_str(), "0" | "false" | "no"),
            Err(_) => true,
        };

        Self {
            file_path: PathBuf::from(get_str("FILE_PATH", ".cache")),
            sub_path: get_str("SUB_PATH", "sub").trim_matches('/').to_string(),
            uuid: get_str("UUID", "995f243c-3d83-4228-9c6c-06fdeac1967b"),
            port: get_str("PORT", "3000").parse().unwrap_or(3000),
            argo_port: get_str("ARGO_PORT", "25675").parse().unwrap_or(8001),
            argo_domain: get_str("ARGO_DOMAIN", ""),
            argo_auth: get_str("ARGO_AUTH", ""),
            disable_argo: get_bool("DISABLE_ARGO", false),
            cfip: get_str("CFIP", "saas.sin.fan"),
            cfport: get_str("CFPORT", "443").parse().unwrap_or(443),
            name: get_str("NAME", ""),
            s5_port: get_opt_port("S5_PORT"),
            hy2_port: get_opt_port("HY2_PORT").or(Some(25675)),
            tuic_port: get_opt_port("TUIC_PORT"),
            anytls_port: get_opt_port("ANYTLS_PORT"),
            reality_port: get_opt_port("REALITY_PORT"),
            nezha_server: get_str("NEZHA_SERVER", ""),
            nezha_port: get_str("NEZHA_PORT", ""),
            nezha_key: get_str("NEZHA_KEY", ""),
            chat_id: get_str("CHAT_ID", ""),
            bot_token: get_str("BOT_TOKEN", ""),
            upload_url: get_str("UPLOAD_URL", ""),
            project_url: get_str("PROJECT_URL", ""),
            auto_access: get_bool("AUTO_ACCESS", false),
            yt_warpout: get_bool("YT_WARPOUT", false),
            show_log,
        }
    }
}

fn log_msg(show: bool, msg: &str) {
    if show {
        println!("{}", msg);
    }
}

fn base_download_url() -> &'static str {
    match env::consts::ARCH {
        "aarch64" => "https://arm64.ssss.nyc.mn",
        _ => "https://amd64.ssss.nyc.mn",
    }
}

async fn download_so(
    client: &reqwest::Client,
    dir: &Path,
    filename: &str,
    show_log: bool,
) -> Result<PathBuf, String> {
    let dest = dir.join(filename);
    if dest.exists() && fs::metadata(&dest).map(|m| m.len() > 0).unwrap_or(false) {
        return Ok(dest);
    }
    let url = format!("{}/{}", base_download_url(), filename);
    log_msg(show_log, &format!("Downloading {} from {}...", filename, url));
    let bytes = client
        .get(&url)
        .send()
        .await
        .map_err(|e| e.to_string())?
        .error_for_status()
        .map_err(|e| e.to_string())?
        .bytes()
        .await
        .map_err(|e| e.to_string())?;
    fs::write(&dest, &bytes).map_err(|e| e.to_string())?;
    Ok(dest)
}

fn load_or_gen_keypair(dir: &Path) -> (String, String) {
    let kp_path = dir.join("keypair.properties");
    if let Ok(content) = fs::read_to_string(&kp_path) {
        let mut priv_k = String::new();
        let mut pub_k = String::new();
        for line in content.lines() {
            if let Some(v) = line.strip_prefix("PrivateKey:") {
                priv_k = v.trim().to_string();
            } else if let Some(v) = line.strip_prefix("PublicKey:") {
                pub_k = v.trim().to_string();
            }
        }
        if !priv_k.is_empty() && !pub_k.is_empty() {
            return (priv_k, pub_k);
        }
    }

    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    let priv_b64 = general_purpose::URL_SAFE_NO_PAD.encode(secret.to_bytes());
    let pub_b64 = general_purpose::URL_SAFE_NO_PAD.encode(public.to_bytes());
    let _ = fs::write(
        &kp_path,
        format!("PrivateKey: {}\nPublicKey: {}\n", priv_b64, pub_b64),
    );
    (priv_b64, pub_b64)
}

fn ensure_tls_cert(dir: &Path) -> (PathBuf, PathBuf) {
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("private.key");
    if cert_path.exists() && key_path.exists() {
        return (cert_path, key_path);
    }
    let status = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-keyout",
            key_path.to_str().unwrap_or("private.key"),
            "-out",
            cert_path.to_str().unwrap_or("cert.pem"),
            "-days",
            "3650",
            "-nodes",
            "-subj",
            "/CN=bing.com",
        ])
        .status();
    if !matches!(status, Ok(s) if s.success()) {
        eprintln!(
            "Warning: openssl failed or unavailable, please provide cert.pem and private.key manually."
        );
    }
    (cert_path, key_path)
}

fn build_singbox_config(
    cfg: &Config,
    priv_key: &str,
    cert_path: &Path,
    key_path: &Path,
) -> Value {
    let mut inbounds: Vec<Value> = Vec::new();

    if !cfg.disable_argo {
        inbounds.push(json!({
            "type": "vmess",
            "tag": "vmess-ws",
            "listen": "127.0.0.1",
            "listen_port": cfg.argo_port,
            "users": [{ "uuid": cfg.uuid, "alterId": 0 }],
            "transport": {
                "type": "ws",
                "path": "/vmess-argo",
                "max_early_data": 2048,
                "early_data_header_name": "Sec-WebSocket-Protocol"
            }
        }));
    }

    if let Some(p) = cfg.s5_port {
        inbounds.push(json!({
            "type": "socks",
            "tag": "socks-in",
            "listen": "::",
            "listen_port": p
        }));
    }

    if let Some(p) = cfg.reality_port {
        inbounds.push(json!({
            "type": "vless",
            "tag": "vless-reality",
            "listen": "::",
            "listen_port": p,
            "users": [{ "uuid": cfg.uuid, "flow": "xtls-rprx-vision" }],
            "tls": {
                "enabled": true,
                "server_name": "www.apple.com",
                "reality": {
                    "enabled": true,
                    "handshake": { "server": "www.apple.com", "server_port": 443 },
                    "private_key": priv_key,
                    "short_id": [""]
                }
            }
        }));
    }

    if let Some(p) = cfg.hy2_port {
        inbounds.push(json!({
            "type": "hysteria2",
            "tag": "hy2-in",
            "listen": "::",
            "listen_port": p,
            "users": [{ "password": cfg.uuid }],
            "tls": {
                "enabled": true,
                "certificate_path": cert_path.to_string_lossy(),
                "key_path": key_path.to_string_lossy()
            }
        }));
    }

    if let Some(p) = cfg.tuic_port {
        inbounds.push(json!({
            "type": "tuic",
            "tag": "tuic-in",
            "listen": "::",
            "listen_port": p,
            "users": [{ "uuid": cfg.uuid, "password": cfg.uuid }],
            "congestion_control": "bbr",
            "tls": {
                "enabled": true,
                "alpn": ["h3"],
                "certificate_path": cert_path.to_string_lossy(),
                "key_path": key_path.to_string_lossy()
            }
        }));
    }

    if let Some(p) = cfg.anytls_port {
        inbounds.push(json!({
            "type": "anytls",
            "tag": "anytls-in",
            "listen": "::",
            "listen_port": p,
            "users": [{ "password": cfg.uuid }],
            "tls": {
                "enabled": true,
                "certificate_path": cert_path.to_string_lossy(),
                "key_path": key_path.to_string_lossy()
            }
        }));
    }

    let outbounds = vec![json!({ "type": "direct", "tag": "direct" })];

    json!({
        "log": { "level": if cfg.show_log { "info" } else { "disabled" } },
        "inbounds": inbounds,
        "outbounds": outbounds
    })
}

fn spawn_native_start(so_path: PathBuf, fn_name: &'static str, arg: String, show_log: bool) {
    thread::spawn(move || unsafe {
        match Library::new(&so_path) {
            Ok(lib) => {
                type StartFn = unsafe extern "C" fn(*const c_char) -> c_int;
                match lib.get::<StartFn>(fn_name.as_bytes()) {
                    Ok(func) => {
                        let c_arg = CString::new(arg).unwrap_or_default();
                        log_msg(
                            show_log,
                            &format!("Starting native {} from {:?}", fn_name, so_path),
                        );
                        let _ = func(c_arg.as_ptr());
                    }
                    Err(e) => eprintln!("Symbol {} not found in {:?}: {}", fn_name, so_path, e),
                }
            }
            Err(e) => eprintln!("Failed to load {:?}: {}", so_path, e),
        }
    });
}

fn extract_argo_domain(cfg: &Config) -> String {
    if !cfg.argo_domain.is_empty() && !cfg.argo_auth.is_empty() {
        return cfg.argo_domain.clone();
    }
    let boot_log = cfg.file_path.join("boot.log");
    let re = regex::Regex::new(r"https://([a-zA-Z0-9-]+\.trycloudflare\.com)").unwrap();
    for _ in 0..30 {
        if let Ok(content) = fs::read_to_string(&boot_log) {
            if let Some(cap) = re.captures(&content) {
                return cap[1].to_string();
            }
        }
        thread::sleep(Duration::from_secs(1));
    }
    String::new()
}

fn generate_sub(cfg: &Config, host_ip: &str, argo_domain: &str, pub_key: &str) -> String {
    let prefix = if cfg.name.is_empty() {
        "sbx".to_string()
    } else {
        cfg.name.clone()
    };
    let mut links = Vec::new();

    if !cfg.disable_argo && !argo_domain.is_empty() {
        let vmess_json = json!({
            "v": "2",
            "ps": format!("{}-VMess-Argo", prefix),
            "add": cfg.cfip,
            "port": cfg.cfport.to_string(),
            "id": cfg.uuid,
            "aid": "0",
            "scy": "none",
            "net": "ws",
            "type": "none",
            "host": argo_domain,
            "path": "/vmess-argo?ed=2048",
            "tls": "tls",
            "sni": argo_domain
        });
        let b64 = general_purpose::STANDARD.encode(vmess_json.to_string());
        links.push(format!("vmess://{}", b64));
    }

    if let Some(p) = cfg.reality_port {
        links.push(format!(
            "vless://{}@{}:{}?encryption=none&flow=xtls-rprx-vision&security=reality&sni=www.apple.com&fp=chrome&pbk={}&type=tcp#{}-Reality",
            cfg.uuid, host_ip, p, pub_key, prefix
        ));
    }

    if let Some(p) = cfg.hy2_port {
        links.push(format!(
            "hysteria2://{}@{}:{}?sni=bing.com&insecure=1#{}-HY2",
            cfg.uuid, host_ip, p, prefix
        ));
    }

    if let Some(p) = cfg.tuic_port {
        links.push(format!(
            "tuic://{}:{}@{}:{}?congestion_control=bbr&alpn=h3&sni=bing.com&allow_insecure=1#{}-TUIC",
            cfg.uuid, cfg.uuid, host_ip, p, prefix
        ));
    }

    let list_txt = links.join("\n");
    let _ = fs::write(cfg.file_path.join("list.txt"), &list_txt);
    let sub_b64 = general_purpose::STANDARD.encode(list_txt.as_bytes());
    let _ = fs::write(cfg.file_path.join("sub.txt"), &sub_b64);
    sub_b64
}

async fn upload_sub(client: &reqwest::Client, cfg: &Config, sub_b64: &str, host_ip: &str) {
    if cfg.upload_url.is_empty() {
        return;
    }

    let payload = json!({
        "name": if cfg.name.is_empty() { "sbx" } else { cfg.name.as_str() },
        "ip": host_ip,
        "sub": sub_b64,
    });

    let res = client
        .post(&cfg.upload_url)
        .timeout(Duration::from_secs(15))
        .json(&payload)
        .send()
        .await;

    match res {
        Ok(resp) if resp.status().is_success() => {
            log_msg(
                cfg.show_log,
                &format!("Uploaded subscription to {}", cfg.upload_url),
            );
        }
        Ok(resp) => {
            eprintln!(
                "Warning: upload_url returned status {} for {}",
                resp.status(),
                cfg.upload_url
            );
        }
        Err(e) => {
            eprintln!("Warning: failed to upload subscription: {}", e);
        }
    }
}

fn spawn_keepalive_task(client: reqwest::Client, cfg: Config) {
    if !cfg.auto_access || cfg.project_url.is_empty() {
        return;
    }

    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(Duration::from_secs(300));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            ticker.tick().await;
            match client
                .get(&cfg.project_url)
                .timeout(Duration::from_secs(15))
                .send()
                .await
            {
                Ok(resp) => {
                    log_msg(
                        cfg.show_log,
                        &format!("AUTO_ACCESS ping {} -> {}", cfg.project_url, resp.status()),
                    );
                }
                Err(e) => {
                    eprintln!("AUTO_ACCESS ping failed ({}): {}", cfg.project_url, e);
                }
            }
        }
    });
}

async fn get_sub(State(sub_path): State<Arc<PathBuf>>) -> (StatusCode, String) {
    match fs::read_to_string(sub_path.as_ref()) {
        Ok(content) => (StatusCode::OK, content),
        Err(_) => (StatusCode::NOT_FOUND, "subscription not ready".to_string()),
    }
}

async fn fetch_host_ip(client: &reqwest::Client) -> String {
    match client.get("https://api.ipify.org").send().await {
        Ok(resp) => resp.text().await.unwrap_or_else(|_| "127.0.0.1".to_string()),
        Err(_) => "127.0.0.1".to_string(),
    }
}

#[tokio::main]
async fn main() {
    let cfg = Config::from_env();
    let _ = fs::create_dir_all(&cfg.file_path);
    let _ = cfg.yt_warpout;

    let client = reqwest::Client::new();
    let host_ip = fetch_host_ip(&client).await.trim().to_string();

    let (priv_key, pub_key) = load_or_gen_keypair(&cfg.file_path);
    let (cert_path, key_path) = ensure_tls_cert(&cfg.file_path);

    let sb_cfg = build_singbox_config(&cfg, &priv_key, &cert_path, &key_path);
    let sb_cfg_path = cfg.file_path.join("config.json");
    let _ = fs::write(&sb_cfg_path, serde_json::to_string_pretty(&sb_cfg).unwrap());

    if let Ok(sbx_so) = download_so(&client, &cfg.file_path, "sbx.so", cfg.show_log).await {
        spawn_native_start(
            sbx_so,
            "StartSingBox",
            sb_cfg_path.to_string_lossy().to_string(),
            cfg.show_log,
        );
    }

    let mut argo_domain = String::new();
    if !cfg.disable_argo {
        if let Ok(bot_so) = download_so(&client, &cfg.file_path, "bot.so", cfg.show_log).await {
            let boot_log = cfg.file_path.join("boot.log");
            let bot_arg = if !cfg.argo_auth.is_empty() && !cfg.argo_auth.contains("TunnelSecret") {
                format!(
                    "tunnel --no-autoupdate --edge-ip-version auto run --token {}",
                    cfg.argo_auth
                )
            } else {
                format!(
                    "tunnel --no-autoupdate --edge-ip-version auto --logfile {} --url http://localhost:{}",
                    boot_log.to_string_lossy(),
                    cfg.argo_port
                )
            };
            spawn_native_start(bot_so, "StartCloudflared", bot_arg, cfg.show_log);
            argo_domain = extract_argo_domain(&cfg);
        }
    }

    if !cfg.nezha_server.is_empty() && !cfg.nezha_key.is_empty() {
        let is_v1 = cfg.nezha_port.is_empty();
        let so_name = if is_v1 { "v1.so" } else { "agent.so" };
        if let Ok(nz_so) = download_so(&client, &cfg.file_path, so_name, cfg.show_log).await {
            let arg = if is_v1 {
                let yaml = format!(
                    "client_secret: {}\nserver: {}\ntls: true\n",
                    cfg.nezha_key, cfg.nezha_server
                );
                let yaml_path = cfg.file_path.join("config.yaml");
                let _ = fs::write(&yaml_path, yaml);
                yaml_path.to_string_lossy().to_string()
            } else {
                format!(
                    "-s {}:{} -p {}",
                    cfg.nezha_server, cfg.nezha_port, cfg.nezha_key
                )
            };
            spawn_native_start(nz_so, "StartNezhaAgent", arg, cfg.show_log);
        }
    }

    let sub_b64 = generate_sub(&cfg, &host_ip, &argo_domain, &pub_key);
    log_msg(
        cfg.show_log,
        &format!(
            "Subscription URL: http://{}:{}/{}",
            host_ip, cfg.port, cfg.sub_path
        ),
    );
    upload_sub(&client, &cfg, &sub_b64, &host_ip).await;

    spawn_keepalive_task(client.clone(), cfg.clone());

    if !cfg.bot_token.is_empty() && !cfg.chat_id.is_empty() {
        let mut body = HashMap::new();
        body.insert("chat_id", cfg.chat_id.clone());
        body.insert(
            "text",
            format!(
                "Rust Sbx Native Started\nSub: http://{}:{}/{}",
                host_ip, cfg.port, cfg.sub_path
            ),
        );
        let tg_url = format!("https://api.telegram.org/bot{}/sendMessage", cfg.bot_token);
        let _ = client.post(tg_url).json(&body).send().await;
    }

    let sub_file = Arc::new(cfg.file_path.join("sub.txt"));
    let route_path = format!("/{}", cfg.sub_path);
    let app = Router::new()
        .route("/", get(|| async { "Hello World!" }))
        .route(&route_path, get(get_sub))
        .with_state(sub_file);

    let addr = format!("0.0.0.0:{}", cfg.port);
    log_msg(cfg.show_log, &format!("Listening on {}", addr));
    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}
