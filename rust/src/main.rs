use libloading::{Library, Symbol};
use std::ffi::{c_char, c_int, CString};
use std::path::PathBuf;

type StartFn = unsafe extern "C" fn(*const c_char) -> c_int;
type StopFn = unsafe extern "C" fn();

#[tokio::main]
async fn main() {
    let arch = if cfg!(target_arch = "aarch64") {
        "arm64"
    } else {
        "amd64"
    };

    let exe_dir = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let lib_path: PathBuf = exe_dir.join(format!("libsingbox-{arch}.so"));
    let config_path = std::env::var("CONFIG_PATH").unwrap_or_else(|_| "config.json".to_string());

    unsafe {
        let lib = Library::new(&lib_path).expect("加载 libsingbox.so 失败");
        let start_sing_box: Symbol<StartFn> = lib.get(b"StartSingBox").expect("找不到 StartSingBox");
        let stop_sing_box: Symbol<StopFn> = lib.get(b"StopSingBox").expect("找不到 StopSingBox");

        let c_config = CString::new(config_path).unwrap();
        let code = start_sing_box(c_config.as_ptr());
        if code != 0 {
            eprintln!("sing-box 启动失败，错误码: {code}");
            std::process::exit(1);
        }
        println!("sing-box 已启动");

        tokio::signal::ctrl_c().await.ok();
        stop_sing_box();
        println!("sing-box 已停止");
    }
}
