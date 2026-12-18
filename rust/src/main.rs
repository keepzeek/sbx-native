use axum::{routing::get, Router};
use serde::Serialize;
use std::{
    env,
    path::{Path, PathBuf},
    process::Stdio,
};
use tokio::{fs, process::Command};

#[derive(Serialize)]
struct Config {
    log: serde_json::Value,
    inbounds: Vec<serde_json::Value>,
    outbounds: Vec<serde_json::Value>,
}

#[tokio::main]
async fn main() {
    let work_dir = PathBuf::from(env::var("FILE_PATH").unwrap_or_else(|_| "./data".into()));
    let port: u16 = env::var("PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(8080);
    let sub_path = env::var("SUB_PATH").unwrap_or_else(|_| "sub".into());

    fs::create_dir_all(&work_dir).await.expect("创建工作目录失败");

    // 1. 生成配置
    let config_path = work_dir.join("config.json");
    write_config(&config_path).await;

    // 2. 按需准备外部 sing-box 二进制
    let bin_path = work_dir.join(if cfg!(target_arch = "aarch64") {
        "sing-box-arm64"
    } else {
        "sing-box-amd64"
    });
    if let Ok(url) = env::var("SINGBOX_DOWNLOAD_URL") {
        if !bin_path.exists() {
            download_binary(&url, &bin_path).await;
        }
    }

    // 3. 启动外部 sing-box 子进程（若存在）
    let mut child = if bin_path.exists() {
        Some(spawn_singbox(&bin_path, &config_path).await)
    } else {
        eprintln!("未找到外部 sing-box 二进制（{}），仅启动订阅与保活服务", bin_path.display());
        None
    };

    // 4. 启动订阅 HTTP 服务
    let route = format!("/{sub_path}");
    let app = Router::new().route(&route, get(|| async { "c3ViLXBsYWNlaG9sZGVy" }));
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port))
        .await
        .expect("绑定端口失败");

    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });

    // 5. 等待退出信号并清理子进程
    tokio::signal::ctrl_c().await.ok();
    if let Some(mut proc) = child.take() {
        let _ = proc.kill().await;
    }
}

async fn write_config(path: &Path) {
    let cfg = Config {
        log: serde_json::json!({ "level": "info" }),
        inbounds: vec![],
        outbounds: vec![serde_json::json!({ "type": "direct", "tag": "direct" })],
    };
    let content = serde_json::to_string_pretty(&cfg).unwrap();
    fs::write(path, content).await.expect("写入 config.json 失败");
}

async fn download_binary(url: &str, dest: &Path) {
    let resp = reqwest::get(url)
        .await
        .and_then(|r| r.error_for_status())
        .expect("下载 sing-box 失败");
    let bytes = resp.bytes().await.expect("读取二进制内容失败");
    fs::write(dest, &bytes).await.expect("保存 sing-box 失败");

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(dest).await.unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(dest, perms).await.unwrap();
    }
}

async fn spawn_singbox(bin_path: &Path, config_path: &Path) -> tokio::process::Child {
    Command::new(bin_path)
        .args(["run", "-c"])
        .arg(config_path)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("启动 sing-box 子进程失败")
}
