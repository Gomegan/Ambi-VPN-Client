mod service;

use clap::{Parser, Subcommand};
use rf_vpn_core::models::{AppMode, TunStack};
use rf_vpn_core::runner::{
    generate_and_validate, print_status, run_runner_loop, start_orchestrated, stop_active,
    validate_configs, Paths,
};
use rf_vpn_core::scanner::ScannerManager;
use rf_vpn_core::store::load_state;
use rf_vpn_core::win_net::detach_console;
use std::path::PathBuf;
use std::process::Command;

#[derive(Parser)]
#[command(
    name = "rf-vpn-runner",
    version,
    about = "CLI и фоновый супервизор туннелей sing-box + xray для rf-vpn"
)]
struct Cli {
    /// Переопределить корневую папку данных (data/, runtime/, rules/) для портативного или UAC-запуска
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Сгенерировать конфиги sing-box и xray и проверить их через check / -test
    Generate {
        #[arg(long)]
        input: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = AppMode::Tun)]
        mode: AppMode,
        #[arg(long, value_enum, default_value_t = TunStack::Gvisor)]
        stack: TunStack,
        #[arg(long, default_value = "77.88.8.8")]
        dns: String,
    },
    /// Проверить уже сгенерированные конфиги через sing-box check и xray run -test
    TestConfigs,
    /// Запустить VPN (System Proxy без UAC или TUN с автоматическим UAC-раннером)
    Start {
        #[arg(long, value_enum, default_value_t = AppMode::Proxy)]
        mode: AppMode,
        #[arg(long, value_enum, default_value_t = TunStack::Gvisor)]
        stack: TunStack,
        #[arg(long)]
        input: Option<PathBuf>,
        #[arg(long, default_value = "77.88.8.8")]
        dns: String,
        #[arg(long, default_value_t = false)]
        no_browser: bool,
    },
    /// Внутренний режим раннера (вызывается с UAC для TUN или в фоне для Proxy)
    Runner {
        #[arg(long, value_enum, default_value_t = AppMode::Tun)]
        mode: AppMode,
        #[arg(long, value_enum, default_value_t = TunStack::Gvisor)]
        stack: TunStack,
        #[arg(long)]
        input: Option<PathBuf>,
        #[arg(long, default_value = "77.88.8.8")]
        dns: String,
        #[arg(long, default_value_t = false)]
        skip_gen: bool,
        #[arg(long, default_value_t = false)]
        no_sysproxy: bool,
        #[arg(long, default_value_t = false)]
        scan_only: bool,
        #[arg(long)]
        resolve_conflicts_file: Option<PathBuf>,
        #[arg(long)]
        owner_pid: Option<u32>,
    },
    /// Запустить 2-фазный сканер скорости / анти-ТСПУ / ИИ из консоли
    Scan,
    /// Штатно остановить запущенный VPN (в том числе повышенный TUN-раннер через IPC)
    Stop,
    /// Показать текущий статус адаптера, системного прокси и раннера
    Status,
    /// Запуск в режиме системной службы Windows (AmbiService)
    Service,
    /// Устранить конфликтующие службы/процессы с повышением прав перед запуском TUN
    ResolveConflicts {
        #[arg(long)]
        plan_file: PathBuf,
    },
    /// Запустить аварийный сброс сети reset-network.ps1 (с запросом UAC)
    Reset,
    /// Сгенерировать пару ключей Ed25519 для подписи SHA256SUMS.txt
    UpdateKeygen {
        #[arg(long)]
        out_secret: PathBuf,
        #[arg(long)]
        out_public: Option<PathBuf>,
    },
    /// Подписать файл контрольных сумм SHA256SUMS.txt приватным ключом Ed25519
    UpdateSign {
        #[arg(long)]
        key_file: Option<PathBuf>,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Проверить цифровую подпись Ed25519 файла SHA256SUMS.txt
    UpdateVerify {
        #[arg(long)]
        pubkey_hex: Option<String>,
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        sig: PathBuf,
    },
}

fn read_conflict_plan_checked(plan_path: &std::path::Path) -> Option<rf_vpn_core::conflicts::ConflictResolvePlan> {
    if rf_vpn_core::win_util::check_ancestors_and_self_no_reparse(plan_path).is_err() {
        return None;
    }
    let bytes = rf_vpn_core::win_util::read_file_no_reparse_bounded(plan_path, 32 * 1024).ok()?;
    let _ = std::fs::remove_file(plan_path);
    let text = String::from_utf8(bytes).ok()?;
    serde_json::from_str::<rf_vpn_core::conflicts::ConflictResolvePlan>(
        text.trim_start_matches('\u{feff}'),
    )
    .ok()
}

fn main() {
    rf_vpn_core::win_util::set_default_dll_directories_system32();
    let cli = Cli::parse();
    if matches!(cli.command, Commands::Service) {
        if let Err(e) = service::run_windows_service() {
            eprintln!("Ошибка AmbiService: {e}");
            std::process::exit(1);
        }
        return;
    }
    if let Commands::UpdateKeygen {
        out_secret,
        out_public,
    } = cli.command
    {
        let (sk, pk) = rf_vpn_core::updater::generate_ed25519_keypair_hex();
        if let Some(parent) = out_secret.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        {
            use std::io::Write as _;
            let mut f = match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&out_secret)
            {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("Не удалось создать секретный ключ (файл уже существует или недоступен): {e}");
                    std::process::exit(1);
                }
            };
            if let Err(e) = f.write_all(format!("{sk}\n").as_bytes()).and_then(|_| f.flush()) {
                eprintln!("Не удалось записать секретный ключ: {e}");
                std::process::exit(1);
            }
        }
        if let Err(e) = rf_vpn_core::win_util::apply_private_key_acl(&out_secret) {
            eprintln!("Не удалось ограничить права доступа на секретный ключ: {e}");
            let _ = std::fs::remove_file(&out_secret);
            std::process::exit(1);
        }
        if let Some(pub_path) = out_public {
            if let Some(parent) = pub_path.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Err(e) = std::fs::write(&pub_path, format!("{pk}\n")) {
                eprintln!("Не удалось записать публичный ключ: {e}");
                std::process::exit(1);
            }
        }
        println!("{pk}");
        return;
    }
    if let Commands::UpdateSign {
        key_file,
        input,
        output,
    } = cli.command
    {
        let secret_hex = if let Some(kf) = key_file {
            match std::fs::read_to_string(&kf) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Не удалось прочитать файл ключа {}: {e}", kf.display());
                    std::process::exit(1);
                }
            }
        } else {
            match std::env::var("AMBI_UPDATE_SIGNING_KEY") {
                Ok(s) if !s.trim().is_empty() => s,
                _ => {
                    eprintln!("Укажите --key-file или переменную окружения AMBI_UPDATE_SIGNING_KEY");
                    std::process::exit(1);
                }
            }
        };
        let payload = match std::fs::read(&input) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("Не удалось прочитать {}: {e}", input.display());
                std::process::exit(1);
            }
        };
        match rf_vpn_core::updater::sign_ed25519_bytes(&payload, &secret_hex) {
            Ok(sig) => {
                if let Err(e) = std::fs::write(&output, format!("{sig}\n")) {
                    eprintln!("Не удалось записать подпись {}: {e}", output.display());
                    std::process::exit(1);
                }
                println!("Подпись сохранена: {}", output.display());
            }
            Err(e) => {
                eprintln!("Ошибка подписи: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if let Commands::UpdateVerify {
        pubkey_hex,
        input,
        sig,
    } = cli.command
    {
        let pubkey = match pubkey_hex
            .filter(|s| !s.trim().is_empty())
            .or_else(|| std::env::var("AMBI_UPDATE_PUBKEY_HEX").ok())
            .filter(|s| !s.trim().is_empty())
        {
            Some(p) => p,
            None => {
                eprintln!("Укажите --pubkey-hex или переменную окружения AMBI_UPDATE_PUBKEY_HEX");
                std::process::exit(1);
            }
        };
        let payload = match std::fs::read(&input) {
            Ok(b) => b,
            Err(e) => {
                eprintln!("Не удалось прочитать {}: {e}", input.display());
                std::process::exit(1);
            }
        };
        let sig_txt = match std::fs::read_to_string(&sig) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("Не удалось прочитать подпись {}: {e}", sig.display());
                std::process::exit(1);
            }
        };
        match rf_vpn_core::updater::verify_ed25519_signature(&payload, &sig_txt, &pubkey) {
            Ok(()) => {
                println!("Подпись Ed25519 подтверждена: {}", input.display());
            }
            Err(e) => {
                eprintln!("Ошибка проверки подписи: {e}");
                std::process::exit(1);
            }
        }
        return;
    }

    let paths = match Paths::resolve_with_data_dir(cli.data_dir.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Ошибка инициализации путей: {e}");
            std::process::exit(1);
        }
    };

    let res = match cli.command {
        Commands::Generate {
            input,
            mode,
            stack,
            dns,
        } => generate_and_validate(&paths, input.as_deref(), mode, stack, &dns).map(|m| {
            println!(
                "Успешно сгенерировано и проверено! Узлов: {}, xray-мост: {}, режим: {:?}",
                m.node_count, m.has_xray_bridge, mode
            );
            println!("  -> {}", paths.singbox_cfg.display());
            if m.has_xray_bridge {
                println!("  -> {}", paths.xray_cfg.display());
            }
        }),
        Commands::TestConfigs => {
            let has_xray = paths.xray_cfg.exists();
            validate_configs(&paths, has_xray).map(|_| {
                println!("sing-box check и xray run -test прошли успешно!");
            })
        }
        Commands::Start {
            mode,
            stack,
            input,
            dns,
            no_browser,
        } => start_orchestrated(&paths, input.as_deref(), mode, stack, &dns, !no_browser),
        Commands::Runner {
            mode,
            stack,
            input,
            dns,
            skip_gen,
            no_sysproxy,
            scan_only,
            resolve_conflicts_file,
            owner_pid,
        } => {
            detach_console();
            if let Some(plan_path) = resolve_conflicts_file.as_deref() {
                if let Some(plan) = read_conflict_plan_checked(plan_path) {
                    let res = rf_vpn_core::conflicts::resolve_conflicts_system(
                        &plan,
                        &paths.bin_root,
                    );
                    rf_vpn_core::runner::append_runner_log(
                        &paths,
                        &format!(
                            "[INFO] Устранение конфликтов перед TUN: службы={:?}, процессы={:?}, warnings={:?}",
                            res.stopped_services, res.stopped_processes, res.warnings
                        ),
                    );
                }
            }
            run_runner_loop(
                &paths,
                input.as_deref(),
                mode,
                stack,
                &dns,
                false,
                skip_gen,
                !no_sysproxy,
                scan_only,
                owner_pid,
            )
        }
        Commands::Scan => {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("tokio runtime");
            let st = load_state(&paths);
            let scanner = ScannerManager::new();
            scanner
                .start_scan(rt.handle(), paths.clone(), st)
                .map(|_| {
                    loop {
                        std::thread::sleep(std::time::Duration::from_millis(500));
                        let snap = scanner.get_snapshot();
                        if !snap.running {
                            println!("Статус скана: {} ({})", snap.phase, snap.message);
                            for (tag, m) in snap.results {
                                println!(
                                    "  {tag}: {} | TTFB={:?}ms | 128KB={:?} | Country={:?} | Gemini={:?} | OpenAI={:?} | Speed={:?}Mbps",
                                    m.status_text,
                                    m.ttfb_ms,
                                    m.anti_tspu_ok,
                                    m.country,
                                    m.gemini_status,
                                    m.openai_status,
                                    m.phase2_mbps
                                );
                            }
                            break;
                        }
                    }
                })
        }
        Commands::Stop => stop_active(&paths),
        Commands::Status => {
            print_status(&paths);
            Ok(())
        }
        Commands::Service => Ok(()),
        Commands::ResolveConflicts { plan_file } => {
            detach_console();
            if let Some(plan) = read_conflict_plan_checked(&plan_file) {
                let res = rf_vpn_core::conflicts::resolve_conflicts_system(
                    &plan,
                    &paths.bin_root,
                );
                rf_vpn_core::runner::append_runner_log(
                    &paths,
                    &format!(
                        "[INFO] Устранение конфликтов перед TUN: службы={:?}, процессы={:?}, warnings={:?}",
                        res.stopped_services, res.stopped_processes, res.warnings
                    ),
                );
            }
            Ok(())
        }
        Commands::Reset => {
            let script = paths.bin_root.join("reset-network.ps1");
            if !script.is_file() {
                Err(format!("Не найден скрипт сброса сети: {}", script.display()))
            } else {
                let mut cmd = Command::new(rf_vpn_core::win_util::powershell_exe_path());
                cmd.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
                    .arg(&script)
                    .arg("-UserRuntimeDir")
                    .arg(&paths.runtime_dir);
                #[cfg(windows)]
                {
                    use std::os::windows::process::CommandExt;
                    cmd.creation_flags(0x08000000);
                }
                cmd.status()
                    .map_err(|e| format!("Не удалось запустить reset-network.ps1: {e}"))
                    .and_then(|s| {
                        if s.success() {
                            Ok(())
                        } else {
                            Err(format!("reset-network.ps1 завершился с кодом {s}"))
                        }
                    })
            }
        }
        Commands::UpdateKeygen { .. } | Commands::UpdateSign { .. } | Commands::UpdateVerify { .. } => Ok(()),
    };

    if let Err(e) = res {
        eprintln!("Ошибка: {e}");
        std::process::exit(1);
    }
}
