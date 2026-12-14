use crate::models::ControlInfo;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone)]
pub struct Paths {
    pub bin_root: PathBuf,
    pub root: PathBuf,
    pub runtime_dir: PathBuf,
    pub data_dir: PathBuf,
    pub rules_dir: PathBuf,
    pub ui_dir: PathBuf,
    pub state_file: PathBuf,
    pub bin_singbox: PathBuf,
    pub bin_xray: PathBuf,
    pub singbox_cfg: PathBuf,
    pub xray_cfg: PathBuf,
    pub pending_meta: PathBuf,
    pub control_file: PathBuf,
    pub singbox_log: PathBuf,
    pub xray_log: PathBuf,
    pub runner_log: PathBuf,
    pub tray_log: PathBuf,
    pub default_input: PathBuf,
}

impl Paths {
    pub fn is_portable(&self) -> bool {
        self.root == self.bin_root
    }

    pub fn from_data_root(data_root: &Path) -> Result<Self, String> {
        let root = std::path::absolute(data_root)
            .map_err(|e| format!("Некорректный каталог данных: {e}"))?;
        let runtime_dir = root.join("runtime");
        let data_dir = root.join("data");
        let rules_dir = root.join("rules");
        fs::create_dir_all(&runtime_dir)
            .map_err(|e| format!("Не удалось создать папку служебных данных: {e}"))?;
        fs::create_dir_all(&data_dir)
            .map_err(|e| format!("Не удалось создать папку настроек: {e}"))?;
        fs::create_dir_all(&rules_dir)
            .map_err(|e| format!("Не удалось создать папку правил: {e}"))?;

        let exe_suffix = if cfg!(windows) { ".exe" } else { "" };

        Ok(Self {
            ui_dir: root.join("ui"),
            bin_singbox: root.join("bin").join(format!("sing-box{exe_suffix}")),
            bin_xray: root.join("bin").join(format!("xray{exe_suffix}")),
            singbox_cfg: runtime_dir.join("sing-box.json"),
            xray_cfg: runtime_dir.join("xray.json"),
            pending_meta: runtime_dir.join("pending-meta.json"),
            control_file: runtime_dir.join("control.json"),
            singbox_log: runtime_dir.join("sing-box.log"),
            xray_log: runtime_dir.join("xray.log"),
            runner_log: runtime_dir.join("runner.log"),
            tray_log: runtime_dir.join("tray.log"),
            default_input: root.join("templates").join("sample-nodes.txt"),
            state_file: data_dir.join("state.json"),
            bin_root: root.clone(),
            runtime_dir,
            data_dir,
            rules_dir,
            root,
        })
    }
}

#[cfg(windows)]
pub fn read_control_file_checked(paths: &Paths) -> Option<ControlInfo> {
    crate::runner::read_active_control(paths)
}

#[cfg(not(windows))]
pub fn read_control_file_checked(paths: &Paths) -> Option<ControlInfo> {
    let raw = fs::read_to_string(&paths.control_file).ok()?;
    let ctrl: ControlInfo = serde_json::from_str(&raw).ok()?;
    if ctrl.clash_port == 0 {
        return None;
    }
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], ctrl.clash_port));
    if std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(250)).is_ok() {
        Some(ctrl)
    } else {
        // Never delete control.json here: on Android `/proc/<pid>` is hidden across
        // `:vpn` and main UI processes (`hidepid=2`), and during the brief startup
        // window before `clash_port` binds, deleting `control.json` would race with
        // `:vpn` startup and `ScannerManager`. Explicit cleanup happens in
        // `NotifyTunnelStopped` and `AmbiVpnService.stopTunnelLocked`.
        None
    }
}
