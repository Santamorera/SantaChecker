mod scanners;

use std::io::Write;
use std::panic;

use scanners::clipboard_scanner::ClipboardScanner;
use scanners::dns_scanner::DnsScanner;
use scanners::dll_scanner::DllScanner;
use scanners::eventlog_scanner::EventLogScanner;
use scanners::file_scanner::FileScanner;
use scanners::browser_scanner::BrowserScanner;
use scanners::minecraft_scanner::MinecraftScanner;
use scanners::mod_analyzer::ModAnalyzer;
use scanners::network_scanner::NetworkScanner;
use scanners::prefetch_scanner::PrefetchScanner;
use scanners::process_scanner::ProcessScanner;
use scanners::recent_scanner::RecentScanner;
use scanners::registry_scanner::RegistryScanner;
use scanners::signatures::CheatDatabase;
use scanners::strings_scanner::StringsScanner;
use scanners::system_scanner::SystemScanner;

#[derive(Clone, Debug)]
struct ScanResult {
    category: String,
    cheat_name: String,
    evidence: String,
    severity: String,
    confidence: u8,
}

#[derive(Clone, Debug)]
struct ScanReport {
    results: Vec<ScanResult>,
}

impl ScanReport {
    fn new() -> Self {
        Self { results: Vec::new() }
    }

    fn all_results_filtered(&self) -> Vec<&ScanResult> {
        self.results.iter().filter(|r| r.confidence >= 40).collect()
    }
}

fn main() {
    println!("══════════════════════════════════════════════════════════════════");
    println!("  SantaChecker v2.0 — HideLand AntiCheat Scanner");
    println!("══════════════════════════════════════════════════════════════════");
    println!();

    let core_ok = santa_core::api::santa_api::santa_core_init();
    if !core_ok {
        eprintln!("[SantaCore] Ядро не инициализировано. Завершение...");
        std::process::exit(1);
    }

    santa_core::api::santa_api::santa_core_print_banner();

    let app_root = get_app_root();
    let integrity = santa_core::api::santa_api::santa_core_check_integrity(&app_root);

    if !integrity.all_passed {
        eprintln!(
            "[SantaCore] Проверка целостности НЕ пройдена: {} файлов скомпрометировано.",
            integrity.failed_files
        );
        std::process::exit(1);
    }

    let hwid = match santa_core::api::santa_api::santa_core_get_hwid() {
        Ok(h) => h,
        Err(e) => {
            eprintln!("[SantaCore] Ошибка HWID: {}", e);
            std::process::exit(1);
        }
    };
    println!("[SantaCore] HWID: {}", hwid);

    let db = CheatDatabase::new();
    println!("[SantaCore] Загружено {} сигнатур читов.", db.len());
    println!();
    println!("══════════════════════════════════════════════════════════════════");
    println!("  ЗАПУСК СКАНЕРОВ");
    println!("══════════════════════════════════════════════════════════════════");

    let mut report = ScanReport::new();
    let total_scanners = 15;
    let mut n = 0;

    macro_rules! run {
        ($name:expr, $label:expr, $body:block) => {{
            n += 1;
            println!("[{}/{}] {}...", n, total_scanners, $label);
            let result: Result<Vec<_>, _> = panic::catch_unwind(panic::AssertUnwindSafe(|| $body));
            match result {
                Ok(v) => {
                    println!("  Найдено: {}", v.len());
                    v
                }
                Err(_) => {
                    eprintln!("  [ОШИБКА] Сканер '{}' упал, пропуск.", $name);
                    Vec::new()
                }
            }
        }};
    }

    let v;
    v = run!("system", "Системный сканер", {
        let mut s = SystemScanner::new();
        s.scan().into_iter().map(|r| ScanResult { category: r.category, cheat_name: r.cheat_name, evidence: r.evidence, severity: r.severity, confidence: r.confidence }).collect::<Vec<_>>()
    });
    report.results.extend(v);

    let v;
    v = run!("process", "Сканер процессов", {
        let mut s = ProcessScanner::new();
        s.scan().into_iter().map(|r| ScanResult { category: r.category, cheat_name: r.cheat_name, evidence: r.evidence, severity: r.severity, confidence: r.confidence }).collect::<Vec<_>>()
    });
    report.results.extend(v);

    let v;
    v = run!("dll", "DLL сканер", {
        let mut s = DllScanner::new();
        s.scan().into_iter().map(|r| ScanResult { category: r.category, cheat_name: r.cheat_name, evidence: r.evidence, severity: r.severity, confidence: r.confidence }).collect::<Vec<_>>()
    });
    report.results.extend(v);

    let v;
    v = run!("file", "Сканер файлов", {
        let mut s = FileScanner::new();
        s.scan().into_iter().map(|r| ScanResult { category: r.category, cheat_name: r.cheat_name, evidence: r.evidence, severity: r.severity, confidence: r.confidence }).collect::<Vec<_>>()
    });
    report.results.extend(v);

    let v;
    v = run!("minecraft", "Minecraft сканер", {
        let mut s = MinecraftScanner::new();
        s.scan().into_iter().map(|r| ScanResult { category: r.category, cheat_name: r.cheat_name, evidence: r.evidence, severity: r.severity, confidence: r.confidence }).collect::<Vec<_>>()
    });
    report.results.extend(v);

    let v;
    v = run!("mod_analyzer", "Анализатор модов", {
        let mut s = ModAnalyzer::new();
        s.scan().into_iter().map(|r| ScanResult { category: r.category, cheat_name: r.cheat_name, evidence: r.evidence, severity: r.severity, confidence: r.confidence }).collect::<Vec<_>>()
    });
    report.results.extend(v);

    let v;
    v = run!("registry", "Реестр сканер", {
        let mut s = RegistryScanner::new();
        s.scan().into_iter().map(|r| ScanResult { category: r.category, cheat_name: r.cheat_name, evidence: r.evidence, severity: r.severity, confidence: r.confidence }).collect::<Vec<_>>()
    });
    report.results.extend(v);

    let v;
    v = run!("prefetch", "Prefetch сканер", {
        let mut s = PrefetchScanner::new();
        s.scan().into_iter().map(|r| ScanResult { category: r.category, cheat_name: r.cheat_name, evidence: r.evidence, severity: r.severity, confidence: r.confidence }).collect::<Vec<_>>()
    });
    report.results.extend(v);

    let v;
    v = run!("eventlog", "Событийный журнал", {
        let mut s = EventLogScanner::new();
        s.scan().into_iter().map(|r| ScanResult { category: r.category, cheat_name: r.cheat_name, evidence: r.evidence, severity: r.severity, confidence: r.confidence }).collect::<Vec<_>>()
    });
    report.results.extend(v);

    let v;
    v = run!("recent", "Недавние файлы", {
        let mut s = RecentScanner::new();
        s.scan().into_iter().map(|r| ScanResult { category: r.category, cheat_name: r.cheat_name, evidence: r.evidence, severity: r.severity, confidence: r.confidence }).collect::<Vec<_>>()
    });
    report.results.extend(v);

    let v;
    v = run!("network", "Сетевой сканер", {
        let mut s = NetworkScanner::new();
        s.scan().into_iter().map(|r| ScanResult { category: r.category, cheat_name: r.cheat_name, evidence: r.evidence, severity: r.severity, confidence: r.confidence }).collect::<Vec<_>>()
    });
    report.results.extend(v);

    let v;
    v = run!("dns", "DNS сканер", {
        let mut s = DnsScanner::new();
        s.scan().into_iter().map(|r| ScanResult { category: r.category, cheat_name: r.cheat_name, evidence: r.evidence, severity: r.severity, confidence: r.confidence }).collect::<Vec<_>>()
    });
    report.results.extend(v);

    let v;
    v = run!("strings", "Сканер строк", {
        let mut s = StringsScanner::new();
        s.scan().into_iter().map(|r| ScanResult { category: r.category, cheat_name: r.cheat_name, evidence: r.evidence, severity: r.severity, confidence: r.confidence }).collect::<Vec<_>>()
    });
    report.results.extend(v);

    let v;
    v = run!("clipboard", "Буфер обмена", {
        let mut s = ClipboardScanner::new();
        s.scan().into_iter().map(|r| ScanResult { category: r.category, cheat_name: r.cheat_name, evidence: r.evidence, severity: r.severity, confidence: r.confidence }).collect::<Vec<_>>()
    });
    report.results.extend(v);

    let v;
    v = run!("browser", "Браузер сканер", {
        let mut s = BrowserScanner::new();
        s.scan().into_iter().map(|r| ScanResult { category: r.category, cheat_name: r.cheat_name, evidence: r.evidence, severity: r.severity, confidence: r.confidence }).collect::<Vec<_>>()
    });
    report.results.extend(v);

    println!();
    println!("══════════════════════════════════════════════════════════════════");
    println!("  ИТОГИ СКАНИРОВАНИЯ");
    println!("══════════════════════════════════════════════════════════════════");
    println!();

    let total = report.results.len();
    let filtered = report.all_results_filtered();
    let filtered_count = filtered.len();
    let high = filtered.iter().filter(|r| r.confidence >= 70).count();
    let medium = filtered.iter().filter(|r| r.confidence >= 40 && r.confidence < 70).count();

    println!("  Сканеров выполнено: {}", total_scanners);
    println!("  Всего находок (raw): {}", total);
    println!("  После фильтрации (confidence >= 40): {}", filtered_count);
    println!("    Высокая уверенность (>= 70): {}", high);
    println!("    Средняя уверенность (40-69): {}", medium);
    println!();

    if filtered_count == 0 {
        println!("  ╔══════════════════════════════════════════╗");
        println!("  ║  ЧИСТО — Читы не обнаружены            ║");
        println!("  ╚══════════════════════════════════════════╝");
    } else {
        println!("  ╔══════════════════════════════════════════╗");
        println!("  ║  ОБНАРУЖЕНЫ ПОДОЗРИТЕЛЬНЫЕ ЭЛЕМЕНТЫ     ║");
        println!("  ╚══════════════════════════════════════════╝");
        println!();

        for (i, r) in filtered.iter().enumerate() {
            let severity_icon = match r.confidence {
                90..=100 => "!!!",
                70..=89 => " !!",
                40..=69 => " ! ",
                _ => " . ",
            };
            println!(
                "  {:3}. [{}] [{}%] {} — {} ({})",
                i + 1,
                severity_icon,
                r.confidence,
                r.cheat_name,
                r.evidence,
                r.category
            );
        }
    }

    println!();
    println!("══════════════════════════════════════════════════════════════════");
    println!("  SantaChecker v2.0 завершён.");
    println!("══════════════════════════════════════════════════════════════════");
    println!();
    let _ = std::io::stdout().flush();
    let mut buf = String::new();
    let _ = std::io::stdin().read_line(&mut buf);
}

fn get_app_root() -> std::path::PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| std::path::PathBuf::from("."))
}
