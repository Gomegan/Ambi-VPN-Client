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
}

fn main() {
    let cli = Cli::parse();
    if matches!(cli.command, Commands::Service) {
        if let Err(e) = service::run_windows_service() {
            eprintln!("Ошибка AmbiService: {e}");
            std::process::exit(1);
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
                if let Ok(raw_plan) = std::fs::read_to_string(plan_path) {
                    let _ = std::fs::remove_file(plan_path);
                    if let Ok(plan) =
                        serde_json::from_str::<rf_vpn_core::conflicts::ConflictResolvePlan>(
                            raw_plan.trim_start_matches('\u{feff}'),
                        )
                    {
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
            if let Ok(raw_plan) = std::fs::read_to_string(&plan_file) {
                let _ = std::fs::remove_file(&plan_file);
                if let Ok(plan) =
                    serde_json::from_str::<rf_vpn_core::conflicts::ConflictResolvePlan>(
                        raw_plan.trim_start_matches('\u{feff}'),
                    )
                {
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
            Ok(())
        }
        Commands::Reset => {
            let bin_script = paths.bin_root.join("reset-network.ps1");
            let script = if bin_script.is_file() {
                bin_script
            } else {
                paths.root.join("reset-network.ps1")
            };
            let mut cmd = Command::new("powershell.exe");
            cmd.args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
                .arg(&script);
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
    };

    if let Err(e) = res {
        eprintln!("Ошибка: {e}");
        std::process::exit(1);
    }
}
