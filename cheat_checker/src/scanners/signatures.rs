use std::collections::HashMap;

#[derive(Clone, Debug)]
pub struct CheatSignature {
    pub process_names: Vec<&'static str>,
    pub window_titles: Vec<&'static str>,
    pub file_patterns: Vec<&'static str>,
    pub registry_keys: Vec<&'static str>,
    pub recent_patterns: Vec<&'static str>,
    pub prefetch_patterns: Vec<&'static str>,
    pub folder_names: Vec<&'static str>,
    pub jar_names: Vec<&'static str>,
    pub dns_cache: Vec<&'static str>,
    pub browser_history: Vec<&'static str>,
    pub suspicious_tools: Vec<&'static str>,
}

impl CheatSignature {
    const fn new() -> Self {
        Self {
            process_names: Vec::new(),
            window_titles: Vec::new(),
            file_patterns: Vec::new(),
            registry_keys: Vec::new(),
            recent_patterns: Vec::new(),
            prefetch_patterns: Vec::new(),
            folder_names: Vec::new(),
            jar_names: Vec::new(),
            dns_cache: Vec::new(),
            browser_history: Vec::new(),
            suspicious_tools: Vec::new(),
        }
    }
}

pub struct SystemWhitelist;

impl SystemWhitelist {
    pub fn is_whitelisted_path(path: &str) -> bool {
        let p = path.to_lowercase();
        if p.starts_with("c:\\windows\\") { return true; }
        if p.starts_with("c:\\windows\\system32\\") { return true; }
        if p.starts_with("c:\\windows\\syswow64\\") { return true; }
        if p.starts_with("c:\\windows\\sysnative\\") { return true; }
        if p.starts_with("c:\\program files\\google\\") { return true; }
        if p.starts_with("c:\\program files (x86)\\google\\") { return true; }
        if p.starts_with("c:\\program files\\microsoft\\") { return true; }
        if p.starts_with("c:\\program files (x86)\\microsoft\\") { return true; }
        if p.starts_with("c:\\program files\\mozilla firefox\\") { return true; }
        if p.starts_with("c:\\program files\\eclipse adoptium\\") { return true; }
        if p.contains("eclipse adoptium") { return true; }
        if p.contains("\\microsoft vs code\\") { return true; }
        if p.contains("appdata\\local\\programs\\microsoft") { return true; }
        if p.contains("appdata\\local\\@opencode") { return true; }
        if p.contains("appdata\\local\\programs\\@opencode") { return true; }
        if p.contains("\\lib\\") && p.contains("python") { return true; }
        if p.contains("python314") || p.contains("python313") || p.contains("python312") { return true; }
        if p.starts_with("c:\\program files\\ffmpeg") { return true; }
        if p.starts_with("c:\\ffmpeg\\") { return true; }
        if p.starts_with("c:\\python") { return true; }
        false
    }

    pub fn is_whitelisted_dll(name: &str, path: &str) -> bool {
        if Self::is_whitelisted_path(path) { return true; }
        let n = name.to_lowercase();
        let safe: &[&str] = &[
            "bamsettingsclient.dll", "onesettingsclient.dll",
            "fdpnp.dll", "fdprint.dll", "fdeploy.dll",
            "fdphost.dll", "fdproxy.dll", "wlidfdp.dll",
            "msdelta.dll", "fdwprovider.dll", "wfdprov.dll",
            "enterprisecsps.dll", "enterpriseetw.dll",
            "enterpriseresourcemanager.dll", "enterpriseappmgmtclient.dll",
            "enterpriseappmgmtsvc.dll", "enterpriseappvmgmtcsp.dll",
            "enterprisedesktopappmgmtcsp.dll", "enterprisemodernappmgmtcsp.dll",
            "enterpriseapncsp.dll", "dmenterprisediagnostics.dll",
            "enterpriselegacydeploymentclient.dll",
            "aethereal.dll", "freetype.dll", "glfw.dll",
            "jemalloc.dll", "lwjgl.dll", "lwjgl_opengl.dll",
            "lwjgl_stb.dll", "lwjgl_tinyfd.dll", "openal.dll",
        ];
        for s in safe { if n == *s { return true; } }
        if n.starts_with("enterprise") { return true; }
        false
    }

    pub fn is_whitelisted_process(name: &str, exe_path: &str) -> bool {
        if Self::is_whitelisted_path(exe_path) { return true; }
        let n = name.to_lowercase();
        let safe: &[&str] = &[
            "chrome.exe", "msedge.exe", "msedgewebview2.exe",
            "firefox.exe", "opera.exe", "brave.exe",
            "code.exe", "opencode.exe", "devenv.exe",
            "python.exe", "pythonw.exe", "ffmpeg.exe", "ffprobe.exe",
            "robloxcrashhandler.exe", "explorer.exe", "svchost.exe",
            "searchhost.exe", "searchindexer.exe", "searchprotocolhost.exe",
            "StartMenuExperienceHost.exe", "RuntimeBroker.exe",
            "ShellExperienceHost.exe", "taskhostw.exe",
            "dllhost.exe", "sihost.exe", "ctfmon.exe",
            "conhost.exe", "fontdrvhost.exe", "dasHost.exe",
            "WmiPrvSE.exe", "msdtc.exe", "spoolsv.exe",
        ];
        for s in safe { if n == *s { return true; } }
        false
    }

    pub fn is_whitelisted_file(path: &str) -> bool {
        if Self::is_whitelisted_path(path) { return true; }
        let p = path.to_lowercase();
        if p.ends_with(".py") { return true; }
        if p.contains("__future__") && p.contains("python") { return true; }
        if p.contains("\\lib\\") && p.contains("python") { return true; }
        if p.contains("\\site-packages\\rich\\") { return true; }
        if p.contains("eclipse adoptium") { return true; }
        if p.contains("\\ffmpeg\\") { return true; }
        if p.contains("\\ffmpeg") && p.contains("fate") { return true; }
        if p.contains("\\ffmpeg") && p.contains("entropy") { return true; }
        if p.contains("velocity") && (p.contains("server.jar") || p.contains("velocity.toml")) { return true; }
        if p.contains("forwarding.secret") { return true; }
        if p.contains("start.bat") || p.contains("start.sh") { return true; }
        if p.contains("server-icon.png") { return true; }
        if p.contains("messages_") && p.contains(".properties") { return true; }
        if p.contains("\\logs\\") && p.contains(".gz") { return true; }
        if p.contains("latest.log") { return true; }
        if p.contains("\\plugins\\") && !p.contains(".minecraft") { return true; }
        false
    }

    pub fn is_whitelisted_folder(path: &str) -> bool {
        let p = path.to_lowercase();
        if p.starts_with("c:\\windows\\") { return true; }
        if p.starts_with("c:\\program files\\") { return true; }
        if p.starts_with("c:\\program files (x86)\\") { return true; }
        if p.starts_with("c:\\python") { return true; }
        if p.contains("\\site-packages\\") { return true; }
        if p.contains("\\lib\\") && p.contains("python") { return true; }
        if p.contains("eclipse adoptium") { return true; }
        if p.contains("\\ffmpeg\\") { return true; }
        if p.contains("\\logs\\") { return true; }
        if p.contains("\\lang\\") { return true; }
        if p.contains("\\plugins\\") && !p.contains(".minecraft") { return true; }
        false
    }
}

pub struct CheatDatabase {
    signatures: Vec<(&'static str, CheatSignature)>,
    name_index: HashMap<&'static str, usize>,
    all_domains: Vec<&'static str>,
}

impl CheatDatabase {
    pub fn new() -> Self {
        let signatures = vec![
            Self::sig_impact(),
            Self::sig_wurst(),
            Self::sig_meteor(),
            Self::sig_nursultan(),
            Self::sig_celestial(),
            Self::sig_expensive(),
            Self::sig_aristois(),
            Self::sig_inertia(),
            Self::sig_kami_blue(),
            Self::sig_lambda(),
            Self::sig_liquidbounce(),
            Self::sig_vape(),
            Self::sig_future(),
            Self::sig_novoline(),
            Self::sig_moon(),
            Self::sig_rise(),
            Self::sig_tenacity(),
            Self::sig_entropy(),
            Self::sig_fdp(),
            Self::sig_rusherhack(),
            Self::sig_konas(),
            Self::sig_exhibition(),
            Self::sig_sigma(),
            Self::sig_wolfram(),
            Self::sig_forgehax(),
            Self::sig_baritone(),
            Self::sig_xray(),
            Self::sig_wild(),
            Self::sig_akrien(),
            Self::sig_nuclear(),
            Self::sig_scycore(),
            Self::sig_catlavan(),
            Self::sig_azura(),
            Self::sig_delta(),
            Self::sig_astolfo(),
            Self::sig_remix(),
            Self::sig_rockstar(),
            Self::sig_hanabi(),
            Self::sig_thunderhack(),
            Self::sig_fate(),
            Self::sig_phantom(),
            Self::sig_wwe(),
            Self::sig_rich(),
            Self::sig_excellon(),
            Self::sig_sapphire(),
            Self::sig_bleachhack(),
            Self::sig_gs(),
            Self::sig_prestige(),
            Self::sig_mayhem(),
            Self::sig_xulu(),
            Self::sig_pyro(),
            Self::sig_solar(),
            Self::sig_vestige(),
            Self::sig_drip(),
            Self::sig_flux(),
            Self::sig_flavor(),
            Self::sig_3arthh4ck(),
            Self::sig_eclipse(),
            Self::sig_nightx(),
            Self::sig_crescent(),
            Self::sig_aurora(),
            Self::sig_reborn(),
            Self::sig_midnight(),
            Self::sig_deadcode(),
            Self::sig_salhack(),
            Self::sig_suspicious_tools(),
        ];

        let mut name_index = HashMap::new();
        for (i, (name, _)) in signatures.iter().enumerate() {
            name_index.insert(*name, i);
        }

        let mut all_domains = Vec::new();
        for (_, sig) in &signatures {
            for &domain in &sig.dns_cache {
                if !all_domains.contains(&domain) {
                    all_domains.push(domain);
                }
            }
            for &domain in &sig.browser_history {
                if !all_domains.contains(&domain) {
                    all_domains.push(domain);
                }
            }
        }

        Self {
            signatures,
            name_index,
            all_domains,
        }
    }

    pub fn get(&self, name: &str) -> Option<&CheatSignature> {
        self.name_index.get(name).map(|&i| &self.signatures[i].1)
    }

    pub fn get_name(&self, index: usize) -> Option<&str> {
        self.signatures.get(index).map(|(n, _)| *n)
    }

    pub fn len(&self) -> usize {
        self.signatures.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &CheatSignature)> {
        self.signatures.iter().map(|(n, s)| (*n, s))
    }

    pub fn all_domains(&self) -> &[&str] {
        &self.all_domains
    }

    fn sig_impact() -> (&'static str, CheatSignature) {
        ("Impact", CheatSignature {
            process_names: vec!["impact"],
            window_titles: vec!["Impact Client"],
            file_patterns: vec!["*/Impact*", "*impactclient*", "*/.minecraft/Impact*"],
            registry_keys: vec![r"SOFTWARE\Impact"],
            recent_patterns: vec!["*impact*", "*impactclient*"],
            prefetch_patterns: vec!["IMPACT"],
            folder_names: vec!["Impact", "impactclient"],
            jar_names: vec!["impact*.jar"],
            dns_cache: vec!["impactclient.net"],
            browser_history: vec!["impactclient.net"],
            suspicious_tools: Vec::new(),
        })
    }

    fn sig_wurst() -> (&'static str, CheatSignature) {
        ("Wurst", CheatSignature {
            process_names: vec!["wurst"],
            window_titles: vec!["Wurst Client"],
            file_patterns: vec!["*/Wurst*", "*/.minecraft/Wurst*"],
            registry_keys: vec![r"SOFTWARE\Wurst"],
            recent_patterns: vec!["*wurst*"],
            prefetch_patterns: vec!["WURST"],
            folder_names: vec!["Wurst"],
            jar_names: vec!["wurst*.jar"],
            dns_cache: vec!["wurstclient.net"],
            browser_history: vec!["wurstclient.net"],
            suspicious_tools: Vec::new(),
        })
    }

    fn sig_meteor() -> (&'static str, CheatSignature) {
        ("Meteor Client", CheatSignature {
            process_names: vec!["meteor"],
            window_titles: vec!["Meteor Client"],
            file_patterns: vec!["*/meteor*", "*/.meteor*", "*/.minecraft/meteor*"],
            registry_keys: vec![r"SOFTWARE\Meteor"],
            recent_patterns: vec!["*meteor*"],
            prefetch_patterns: vec!["METEOR"],
            folder_names: vec!["meteor", ".meteor"],
            jar_names: vec!["meteor*.jar"],
            dns_cache: vec!["meteorclient.com"],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_nursultan() -> (&'static str, CheatSignature) {
        ("Nursultan", CheatSignature {
            process_names: vec!["nursultan", "nrslt"],
            window_titles: vec!["Nursultan"],
            file_patterns: vec!["*nursultan*", "*nrslt*", "*/.minecraft/nursultan*"],
            registry_keys: vec![r"SOFTWARE\Nursultan"],
            recent_patterns: vec!["*nursultan*", "*nrslt*"],
            prefetch_patterns: vec!["NURSULTAN", "NRSLT"],
            folder_names: vec!["Nursultan", "nrslt"],
            jar_names: vec!["nursultan*.jar", "nrslt*.jar"],
            dns_cache: vec!["nursultan.fun", "nursultan.ru"],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_celestial() -> (&'static str, CheatSignature) {
        ("Celestial", CheatSignature {
            process_names: vec!["celestial"],
            window_titles: vec!["Celestial"],
            file_patterns: vec!["*celestial*", "*/.minecraft/celestial*"],
            registry_keys: vec![r"SOFTWARE\Celestial"],
            recent_patterns: vec!["*celestial*"],
            prefetch_patterns: vec!["CELESTIAL"],
            folder_names: vec!["Celestial"],
            jar_names: vec!["celestial*.jar"],
            dns_cache: vec!["celestial.su"],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_expensive() -> (&'static str, CheatSignature) {
        ("Expensive", CheatSignature {
            process_names: vec!["expensive"],
            window_titles: vec!["Expensive"],
            file_patterns: vec!["*expensive*", "*/.minecraft/expensive*"],
            registry_keys: vec![r"SOFTWARE\Expensive"],
            recent_patterns: vec!["*expensive*"],
            prefetch_patterns: vec!["EXPENSIVE"],
            folder_names: vec!["Expensive"],
            jar_names: vec!["expensive*.jar"],
            dns_cache: vec!["expensive.su"],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_aristois() -> (&'static str, CheatSignature) {
        ("Aristois", CheatSignature {
            process_names: vec!["aristois"],
            window_titles: vec!["Aristois"],
            file_patterns: vec!["*aristois*", "*/.minecraft/Aristois*"],
            registry_keys: vec![r"SOFTWARE\Aristois"],
            recent_patterns: vec!["*aristois*"],
            prefetch_patterns: vec!["ARISTOIS"],
            folder_names: vec!["Aristois"],
            jar_names: vec!["aristois*.jar"],
            dns_cache: vec!["aristois.net"],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_inertia() -> (&'static str, CheatSignature) {
        ("Inertia", CheatSignature {
            process_names: vec!["inertia"],
            window_titles: vec!["Inertia Client"],
            file_patterns: vec!["*inertia*", "*/.minecraft/Inertia*"],
            registry_keys: vec![r"SOFTWARE\Inertia"],
            recent_patterns: vec!["*inertia*"],
            prefetch_patterns: vec!["INERTIA"],
            folder_names: vec!["Inertia"],
            jar_names: vec!["inertia*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_kami_blue() -> (&'static str, CheatSignature) {
        ("Kami Blue", CheatSignature {
            process_names: vec!["kami", "kamiblue"],
            window_titles: vec!["Kami Blue"],
            file_patterns: vec!["*kami*", "*/.minecraft/kami*"],
            registry_keys: vec![r"SOFTWARE\KamiBlue"],
            recent_patterns: vec!["*kami*"],
            prefetch_patterns: vec!["KAMI"],
            folder_names: vec!["kami", "KamiBlue"],
            jar_names: vec!["kami*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_lambda() -> (&'static str, CheatSignature) {
        ("Lambda", CheatSignature {
            process_names: vec!["lambda"],
            window_titles: vec!["Lambda Client"],
            file_patterns: vec!["*lambda*", "*/.minecraft/Lambda*"],
            registry_keys: vec![r"SOFTWARE\Lambda"],
            recent_patterns: vec!["*lambda*"],
            prefetch_patterns: vec!["LAMBDA"],
            folder_names: vec!["Lambda"],
            jar_names: vec!["lambda*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_liquidbounce() -> (&'static str, CheatSignature) {
        ("LiquidBounce", CheatSignature {
            process_names: vec!["liquidbounce"],
            window_titles: vec!["LiquidBounce"],
            file_patterns: vec!["*liquidbounce*", "*/.minecraft/LiquidBounce*"],
            registry_keys: vec![r"SOFTWARE\LiquidBounce"],
            recent_patterns: vec!["*liquidbounce*"],
            prefetch_patterns: vec!["LIQUIDBOUNCE"],
            folder_names: vec!["LiquidBounce"],
            jar_names: vec!["liquidbounce*.jar"],
            dns_cache: vec!["liquidbounce.net"],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_vape() -> (&'static str, CheatSignature) {
        ("Vape", CheatSignature {
            process_names: vec!["vape", "vapev4", "vapelite"],
            window_titles: vec!["Vape", "Vape V4", "Vape Lite"],
            file_patterns: vec!["*vape*", "*/.minecraft/vape*"],
            registry_keys: vec![r"SOFTWARE\Vape"],
            recent_patterns: vec!["*vape*"],
            prefetch_patterns: vec!["VAPE"],
            folder_names: vec!["Vape"],
            jar_names: vec!["vape*.jar"],
            dns_cache: vec!["vape.gg"],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_future() -> (&'static str, CheatSignature) {
        ("Future", CheatSignature {
            process_names: vec!["futureclient"],
            window_titles: vec!["Future Client"],
            file_patterns: vec!["*futureclient*", "*/.minecraft/Future*", "*/FutureProxy*"],
            registry_keys: vec![r"SOFTWARE\Future"],
            recent_patterns: vec!["*futureclient*"],
            prefetch_patterns: vec!["FUTURECLIENT"],
            folder_names: vec!["Future", "FutureClient"],
            jar_names: vec!["futureclient*.jar", "FutureClient*.jar"],
            dns_cache: vec!["futureclient.net"],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_novoline() -> (&'static str, CheatSignature) {
        ("Novoline", CheatSignature {
            process_names: vec!["novoline", "novo"],
            window_titles: vec!["Novoline"],
            file_patterns: vec!["*novoline*", "*/.minecraft/Novoline*"],
            registry_keys: vec![r"SOFTWARE\Novoline"],
            recent_patterns: vec!["*novoline*"],
            prefetch_patterns: vec!["NOVOLINE"],
            folder_names: vec!["Novoline"],
            jar_names: vec!["novoline*.jar"],
            dns_cache: vec!["novoline.me"],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_moon() -> (&'static str, CheatSignature) {
        ("Moon", CheatSignature {
            process_names: vec!["moon"],
            window_titles: vec!["Moon Client"],
            file_patterns: vec!["*moon*", "*/.minecraft/Moon*"],
            registry_keys: vec![r"SOFTWARE\Moon"],
            recent_patterns: vec!["*moon*"],
            prefetch_patterns: vec!["MOON"],
            folder_names: vec!["Moon"],
            jar_names: vec!["moon*.jar"],
            dns_cache: vec!["moonclient.org"],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_rise() -> (&'static str, CheatSignature) {
        ("Rise", CheatSignature {
            process_names: vec!["riseclient"],
            window_titles: vec!["Rise Client"],
            file_patterns: vec!["*riseclient*", "*/.minecraft/Rise*", "*rise-chat*"],
            registry_keys: vec![r"SOFTWARE\Rise"],
            recent_patterns: vec!["*riseclient*", "*risechat*"],
            prefetch_patterns: vec!["RISECLIENT"],
            folder_names: vec!["Rise", "RiseChat"],
            jar_names: vec!["rise*.jar", "risechat*.jar"],
            dns_cache: vec!["riseclient.xyz"],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_tenacity() -> (&'static str, CheatSignature) {
        ("Tenacity", CheatSignature {
            process_names: vec!["tenacity"],
            window_titles: vec!["Tenacity"],
            file_patterns: vec!["*tenacity*", "*/.minecraft/Tenacity*"],
            registry_keys: vec![r"SOFTWARE\Tenacity"],
            recent_patterns: vec!["*tenacity*"],
            prefetch_patterns: vec!["TENACITY"],
            folder_names: vec!["Tenacity"],
            jar_names: vec!["tenacity*.jar"],
            dns_cache: vec!["tenacityclient.com"],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_entropy() -> (&'static str, CheatSignature) {
        ("Entropy", CheatSignature {
            process_names: vec!["entropyclient"],
            window_titles: vec!["Entropy"],
            file_patterns: vec!["*entropyclient*", "*/.minecraft/Entropy*"],
            registry_keys: vec![r"SOFTWARE\Entropy"],
            recent_patterns: vec!["*entropyclient*"],
            prefetch_patterns: vec!["ENTROPYCLIENT"],
            folder_names: vec!["Entropy"],
            jar_names: vec!["entropyclient*.jar", "EntropyClient*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_fdp() -> (&'static str, CheatSignature) {
        ("FDP Client", CheatSignature {
            process_names: vec!["fdpclient"],
            window_titles: vec!["FDP Client"],
            file_patterns: vec!["*fdpclient*", "*/.minecraft/FDP*"],
            registry_keys: vec![r"SOFTWARE\FDP"],
            recent_patterns: vec!["*fdpclient*"],
            prefetch_patterns: vec!["FDPCLIENT"],
            folder_names: vec!["FDP", "FDP Client"],
            jar_names: vec!["fdpclient*.jar", "FDPClient*.jar"],
            dns_cache: vec!["fdclient.xyz"],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_rusherhack() -> (&'static str, CheatSignature) {
        ("Rusherhack", CheatSignature {
            process_names: vec!["rusherhack"],
            window_titles: vec!["Rusherhack"],
            file_patterns: vec!["*rusherhack*", "*/.minecraft/rusherhack*"],
            registry_keys: vec![r"SOFTWARE\Rusherhack"],
            recent_patterns: vec!["*rusherhack*"],
            prefetch_patterns: vec!["RUSHERHACK"],
            folder_names: vec!["rusherhack"],
            jar_names: vec!["rusherhack*.jar"],
            dns_cache: vec!["rusherhack.com"],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_konas() -> (&'static str, CheatSignature) {
        ("Konas", CheatSignature {
            process_names: vec!["konas"],
            window_titles: vec!["Konas"],
            file_patterns: vec!["*konas*", "*/.minecraft/Konas*"],
            registry_keys: vec![r"SOFTWARE\Konas"],
            recent_patterns: vec!["*konas*"],
            prefetch_patterns: vec!["KONAS"],
            folder_names: vec!["Konas"],
            jar_names: vec!["konas*.jar"],
            dns_cache: vec!["konasclient.com"],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_exhibition() -> (&'static str, CheatSignature) {
        ("Exhibition", CheatSignature {
            process_names: vec!["exhibition"],
            window_titles: vec!["Exhibition"],
            file_patterns: vec!["*exhibition*", "*/.minecraft/Exhibition*"],
            registry_keys: vec![r"SOFTWARE\Exhibition"],
            recent_patterns: vec!["*exhibition*"],
            prefetch_patterns: vec!["EXHIBITION"],
            folder_names: vec!["Exhibition"],
            jar_names: vec!["exhibition*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_sigma() -> (&'static str, CheatSignature) {
        ("Sigma", CheatSignature {
            process_names: vec!["sigma"],
            window_titles: vec!["Sigma"],
            file_patterns: vec!["*sigma*", "*/.minecraft/Sigma*"],
            registry_keys: vec![r"SOFTWARE\Jello"],
            recent_patterns: vec!["*sigma*"],
            prefetch_patterns: vec!["SIGMA"],
            folder_names: vec!["Sigma", "Jello"],
            jar_names: vec!["sigma*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_wolfram() -> (&'static str, CheatSignature) {
        ("Wolfram", CheatSignature {
            process_names: vec!["wolfram"],
            window_titles: vec!["Wolfram Client"],
            file_patterns: vec!["*wolfram*", "*/.minecraft/Wolfram*"],
            registry_keys: vec![r"SOFTWARE\Wolfram"],
            recent_patterns: vec!["*wolfram*"],
            prefetch_patterns: vec!["WOLFRAM"],
            folder_names: vec!["Wolfram"],
            jar_names: vec!["wolfram*.jar"],
            dns_cache: vec!["wolframclient.net"],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_forgehax() -> (&'static str, CheatSignature) {
        ("ForgeHax", CheatSignature {
            process_names: vec!["forgehax"],
            window_titles: vec!["ForgeHax"],
            file_patterns: vec!["*forgehax*", "*/.minecraft/ForgeHax*"],
            registry_keys: vec![r"SOFTWARE\ForgeHax"],
            recent_patterns: vec!["*forgehax*"],
            prefetch_patterns: vec!["FORGEHAX"],
            folder_names: vec!["ForgeHax"],
            jar_names: vec!["forgehax*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_baritone() -> (&'static str, CheatSignature) {
        ("Baritone", CheatSignature {
            process_names: vec!["baritone"],
            window_titles: vec![],
            file_patterns: vec!["*baritone*", "*/.minecraft/baritone*"],
            registry_keys: vec![],
            recent_patterns: vec!["*baritone*"],
            prefetch_patterns: vec!["BARITONE"],
            folder_names: vec!["baritone"],
            jar_names: vec!["baritone*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_xray() -> (&'static str, CheatSignature) {
        ("Xray", CheatSignature {
            process_names: vec!["xray"],
            window_titles: vec![],
            file_patterns: vec!["*xray*", "*/.minecraft/xray*", "*xray*.jar"],
            registry_keys: vec![],
            recent_patterns: vec!["*xray*"],
            prefetch_patterns: vec!["XRAY"],
            folder_names: vec!["Xray"],
            jar_names: vec!["xray*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_wild() -> (&'static str, CheatSignature) {
        ("Wild Client", CheatSignature {
            process_names: vec!["wild"],
            window_titles: vec!["Wild Client"],
            file_patterns: vec!["*wildclient*", "*/.minecraft/Wild*"],
            registry_keys: vec![r"SOFTWARE\Wild"],
            recent_patterns: vec!["*wild*"],
            prefetch_patterns: vec!["WILD"],
            folder_names: vec!["Wild"],
            jar_names: vec!["wild*.jar"],
            dns_cache: vec!["wild.cc"],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_akrien() -> (&'static str, CheatSignature) {
        ("Akrien", CheatSignature {
            process_names: vec!["akrien"],
            window_titles: vec!["Akrien"],
            file_patterns: vec!["*akrien*", "*/.minecraft/Akrien*"],
            registry_keys: vec![r"SOFTWARE\Akrien"],
            recent_patterns: vec!["*akrien*"],
            prefetch_patterns: vec!["AKRIEN"],
            folder_names: vec!["Akrien"],
            jar_names: vec!["akrien*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_nuclear() -> (&'static str, CheatSignature) {
        ("Nuclear", CheatSignature {
            process_names: vec!["nuclear"],
            window_titles: vec!["Nuclear"],
            file_patterns: vec!["*nuclear*", "*/.minecraft/Nuclear*"],
            registry_keys: vec![r"SOFTWARE\Nuclear"],
            recent_patterns: vec!["*nuclear*"],
            prefetch_patterns: vec!["NUCLEAR"],
            folder_names: vec!["Nuclear"],
            jar_names: vec!["nuclear*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_scycore() -> (&'static str, CheatSignature) {
        ("ScyCore", CheatSignature {
            process_names: vec!["scycore"],
            window_titles: vec!["ScyCore"],
            file_patterns: vec!["*scycore*", "*/.minecraft/ScyCore*"],
            registry_keys: vec![r"SOFTWARE\ScyCore"],
            recent_patterns: vec!["*scycore*"],
            prefetch_patterns: vec!["SCYCORE"],
            folder_names: vec!["ScyCore"],
            jar_names: vec!["scycore*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_catlavan() -> (&'static str, CheatSignature) {
        ("Catlavan", CheatSignature {
            process_names: vec!["catlavan"],
            window_titles: vec!["Catlavan"],
            file_patterns: vec!["*catlavan*", "*/.minecraft/Catlavan*"],
            registry_keys: vec![r"SOFTWARE\Catlavan"],
            recent_patterns: vec!["*catlavan*"],
            prefetch_patterns: vec!["CATLAVAN"],
            folder_names: vec!["Catlavan"],
            jar_names: vec!["catlavan*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_azura() -> (&'static str, CheatSignature) {
        ("Azura", CheatSignature {
            process_names: vec!["azura"],
            window_titles: vec!["Azura"],
            file_patterns: vec!["*azura*", "*/.minecraft/Azura*"],
            registry_keys: vec![r"SOFTWARE\Azura"],
            recent_patterns: vec!["*azura*"],
            prefetch_patterns: vec!["AZURA"],
            folder_names: vec!["Azura"],
            jar_names: vec!["azura*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_delta() -> (&'static str, CheatSignature) {
        ("Delta", CheatSignature {
            process_names: vec!["delta"],
            window_titles: vec!["Delta"],
            file_patterns: vec!["*delta*", "*/.minecraft/Delta*"],
            registry_keys: vec![r"SOFTWARE\Delta"],
            recent_patterns: vec!["*delta*"],
            prefetch_patterns: vec!["DELTA"],
            folder_names: vec!["Delta"],
            jar_names: vec!["delta*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_astolfo() -> (&'static str, CheatSignature) {
        ("Astolfo", CheatSignature {
            process_names: vec!["astolfo"],
            window_titles: vec!["Astolfo"],
            file_patterns: vec!["*astolfo*", "*/.minecraft/Astolfo*"],
            registry_keys: vec![r"SOFTWARE\Astolfo"],
            recent_patterns: vec!["*astolfo*"],
            prefetch_patterns: vec!["ASTOLFO"],
            folder_names: vec!["Astolfo"],
            jar_names: vec!["astolfo*.jar"],
            dns_cache: vec!["astolfo.club"],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_remix() -> (&'static str, CheatSignature) {
        ("Remix", CheatSignature {
            process_names: vec!["remix"],
            window_titles: vec!["Remix"],
            file_patterns: vec!["*remix*", "*/.minecraft/Remix*"],
            registry_keys: vec![r"SOFTWARE\Remix"],
            recent_patterns: vec!["*remix*"],
            prefetch_patterns: vec!["REMIX"],
            folder_names: vec!["Remix"],
            jar_names: vec!["remix*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_rockstar() -> (&'static str, CheatSignature) {
        ("RockStar", CheatSignature {
            process_names: vec!["rockstar"],
            window_titles: vec!["RockStar"],
            file_patterns: vec!["*rockstar*", "*/.minecraft/RockStar*"],
            registry_keys: vec![r"SOFTWARE\RockStar"],
            recent_patterns: vec!["*rockstar*"],
            prefetch_patterns: vec!["ROCKSTAR"],
            folder_names: vec!["RockStar"],
            jar_names: vec!["rockstar*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_hanabi() -> (&'static str, CheatSignature) {
        ("Hanabi", CheatSignature {
            process_names: vec!["hanabi"],
            window_titles: vec!["Hanabi"],
            file_patterns: vec!["*hanabi*", "*/.minecraft/Hanabi*"],
            registry_keys: vec![r"SOFTWARE\Hanabi"],
            recent_patterns: vec!["*hanabi*"],
            prefetch_patterns: vec!["HANABI"],
            folder_names: vec!["Hanabi"],
            jar_names: vec!["hanabi*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_thunderhack() -> (&'static str, CheatSignature) {
        ("Thunderhack", CheatSignature {
            process_names: vec!["thunderhack"],
            window_titles: vec!["ThunderHack"],
            file_patterns: vec!["*thunderhack*", "*/.minecraft/ThunderHack*"],
            registry_keys: vec![r"SOFTWARE\ThunderHack"],
            recent_patterns: vec!["*thunderhack*"],
            prefetch_patterns: vec!["THUNDERHACK"],
            folder_names: vec!["ThunderHack"],
            jar_names: vec!["thunderhack*.jar"],
            dns_cache: vec!["thunderhack.re"],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_fate() -> (&'static str, CheatSignature) {
        ("Fate", CheatSignature {
            process_names: vec!["fateclient"],
            window_titles: vec!["Fate Client"],
            file_patterns: vec!["*fateclient*", "*/.minecraft/Fate*"],
            registry_keys: vec![r"SOFTWARE\Fate"],
            recent_patterns: vec!["*fateclient*"],
            prefetch_patterns: vec!["FATECLIENT"],
            folder_names: vec!["Fate"],
            jar_names: vec!["fateclient*.jar", "FateClient*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_phantom() -> (&'static str, CheatSignature) {
        ("Phantom", CheatSignature {
            process_names: vec!["phantom"],
            window_titles: vec!["Phantom"],
            file_patterns: vec!["*phantom*", "*/.minecraft/Phantom*"],
            registry_keys: vec![r"SOFTWARE\Phantom"],
            recent_patterns: vec!["*phantom*"],
            prefetch_patterns: vec!["PHANTOM"],
            folder_names: vec!["Phantom"],
            jar_names: vec!["phantom*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_wwe() -> (&'static str, CheatSignature) {
        ("WWE Client", CheatSignature {
            process_names: vec!["wwe"],
            window_titles: vec!["WWE"],
            file_patterns: vec!["*wwe*", "*/.minecraft/WWE*"],
            registry_keys: vec![r"SOFTWARE\WWE"],
            recent_patterns: vec!["*wwe*"],
            prefetch_patterns: vec!["WWE"],
            folder_names: vec!["WWE"],
            jar_names: vec!["wwe*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_rich() -> (&'static str, CheatSignature) {
        ("Rich Client", CheatSignature {
            process_names: vec!["richclient"],
            window_titles: vec!["Rich Client"],
            file_patterns: vec!["*richclient*", "*/.minecraft/Rich*"],
            registry_keys: vec![r"SOFTWARE\RichClient"],
            recent_patterns: vec!["*richclient*"],
            prefetch_patterns: vec!["RICHCLIENT"],
            folder_names: vec!["Rich Client"],
            jar_names: vec!["richclient*.jar", "RichClient*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_excellon() -> (&'static str, CheatSignature) {
        ("Excellon", CheatSignature {
            process_names: vec!["excellon"],
            window_titles: vec!["Excellon"],
            file_patterns: vec!["*excellon*", "*/.minecraft/Excellon*"],
            registry_keys: vec![r"SOFTWARE\Excellon"],
            recent_patterns: vec!["*excellon*"],
            prefetch_patterns: vec!["EXCELLON"],
            folder_names: vec!["Excellon"],
            jar_names: vec!["excellon*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_sapphire() -> (&'static str, CheatSignature) {
        ("Sapphire", CheatSignature {
            process_names: vec!["sapphire"],
            window_titles: vec!["Sapphire"],
            file_patterns: vec!["*sapphire*", "*/.minecraft/Sapphire*"],
            registry_keys: vec![r"SOFTWARE\Sapphire"],
            recent_patterns: vec!["*sapphire*"],
            prefetch_patterns: vec!["SAPPHIRE"],
            folder_names: vec!["Sapphire"],
            jar_names: vec!["sapphire*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_bleachhack() -> (&'static str, CheatSignature) {
        ("BleachHack", CheatSignature {
            process_names: vec!["bleachhack"],
            window_titles: vec!["BleachHack"],
            file_patterns: vec!["*bleachhack*", "*/.minecraft/BleachHack*"],
            registry_keys: vec![r"SOFTWARE\BleachHack"],
            recent_patterns: vec!["*bleachhack*"],
            prefetch_patterns: vec!["BLEACHHACK"],
            folder_names: vec!["BleachHack"],
            jar_names: vec!["bleachhack*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_gs() -> (&'static str, CheatSignature) {
        ("GS Client", CheatSignature {
            process_names: vec!["gsclient"],
            window_titles: vec!["GS Client"],
            file_patterns: vec!["*gs-client*", "*/.minecraft/GS*"],
            registry_keys: vec![r"SOFTWARE\GS"],
            recent_patterns: vec!["*gs-client*"],
            prefetch_patterns: vec!["GSCLIENT"],
            folder_names: vec!["GSClient", "GS Client"],
            jar_names: vec!["gs-client*.jar", "gsclient*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_prestige() -> (&'static str, CheatSignature) {
        ("Prestige", CheatSignature {
            process_names: vec!["prestige"],
            window_titles: vec!["Prestige"],
            file_patterns: vec!["*prestige*", "*/.minecraft/Prestige*"],
            registry_keys: vec![r"SOFTWARE\Prestige"],
            recent_patterns: vec!["*prestige*"],
            prefetch_patterns: vec!["PRESTIGE"],
            folder_names: vec!["Prestige"],
            jar_names: vec!["prestige*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_mayhem() -> (&'static str, CheatSignature) {
        ("Mayhem", CheatSignature {
            process_names: vec!["mayhem"],
            window_titles: vec!["Mayhem"],
            file_patterns: vec!["*mayhem*", "*/.minecraft/Mayhem*"],
            registry_keys: vec![r"SOFTWARE\Mayhem"],
            recent_patterns: vec!["*mayhem*"],
            prefetch_patterns: vec!["MAYHEM"],
            folder_names: vec!["Mayhem"],
            jar_names: vec!["mayhem*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_xulu() -> (&'static str, CheatSignature) {
        ("Xulu", CheatSignature {
            process_names: vec!["xulu"],
            window_titles: vec!["Xulu"],
            file_patterns: vec!["*xulu*", "*/.minecraft/Xulu*"],
            registry_keys: vec![r"SOFTWARE\Xulu"],
            recent_patterns: vec!["*xulu*"],
            prefetch_patterns: vec!["XULU"],
            folder_names: vec!["Xulu"],
            jar_names: vec!["xulu*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_pyro() -> (&'static str, CheatSignature) {
        ("Pyro", CheatSignature {
            process_names: vec!["pyro"],
            window_titles: vec!["Pyro"],
            file_patterns: vec!["*pyro*", "*/.minecraft/Pyro*"],
            registry_keys: vec![r"SOFTWARE\Pyro"],
            recent_patterns: vec!["*pyro*"],
            prefetch_patterns: vec!["PYRO"],
            folder_names: vec!["Pyro"],
            jar_names: vec!["pyro*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_solar() -> (&'static str, CheatSignature) {
        ("Solar", CheatSignature {
            process_names: vec!["solar"],
            window_titles: vec!["Solar Client"],
            file_patterns: vec!["*solar*", "*/.minecraft/Solar*"],
            registry_keys: vec![r"SOFTWARE\Solar"],
            recent_patterns: vec!["*solar*"],
            prefetch_patterns: vec!["SOLAR"],
            folder_names: vec!["Solar"],
            jar_names: vec!["solar*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_vestige() -> (&'static str, CheatSignature) {
        ("Vestige", CheatSignature {
            process_names: vec!["vestige"],
            window_titles: vec!["Vestige"],
            file_patterns: vec!["*vestige*", "*/.minecraft/Vestige*"],
            registry_keys: vec![r"SOFTWARE\Vestige"],
            recent_patterns: vec!["*vestige*"],
            prefetch_patterns: vec!["VESTIGE"],
            folder_names: vec!["Vestige"],
            jar_names: vec!["vestige*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_drip() -> (&'static str, CheatSignature) {
        ("Drip", CheatSignature {
            process_names: vec!["drip"],
            window_titles: vec!["Drip Client"],
            file_patterns: vec!["*drip*", "*/.minecraft/Drip*"],
            registry_keys: vec![r"SOFTWARE\Drip"],
            recent_patterns: vec!["*drip*"],
            prefetch_patterns: vec!["DRIP"],
            folder_names: vec!["Drip"],
            jar_names: vec!["drip*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_flux() -> (&'static str, CheatSignature) {
        ("Flux", CheatSignature {
            process_names: vec!["flux"],
            window_titles: vec!["Flux"],
            file_patterns: vec!["*flux*", "*/.minecraft/Flux*"],
            registry_keys: vec![r"SOFTWARE\Flux"],
            recent_patterns: vec!["*flux*"],
            prefetch_patterns: vec!["FLUX"],
            folder_names: vec!["Flux"],
            jar_names: vec!["flux*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_flavor() -> (&'static str, CheatSignature) {
        ("FLAVOR", CheatSignature {
            process_names: vec!["flavor"],
            window_titles: vec!["FLAVOR"],
            file_patterns: vec!["*flavor*", "*/.minecraft/FLAVOR*"],
            registry_keys: vec![r"SOFTWARE\FLAVOR"],
            recent_patterns: vec!["*flavor*"],
            prefetch_patterns: vec!["FLAVOR"],
            folder_names: vec!["FLAVOR"],
            jar_names: vec!["flavor*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_3arthh4ck() -> (&'static str, CheatSignature) {
        ("3arthh4ck", CheatSignature {
            process_names: vec!["3arthh4ck"],
            window_titles: vec!["3arthh4ck"],
            file_patterns: vec!["*3arthh4ck*", "*/.minecraft/3arthh4ck*"],
            registry_keys: vec![r"SOFTWARE\3arthh4ck"],
            recent_patterns: vec!["*3arthh4ck*"],
            prefetch_patterns: vec!["3ARTH"],
            folder_names: vec!["3arthh4ck"],
            jar_names: vec!["3arthh4ck*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_eclipse() -> (&'static str, CheatSignature) {
        ("Eclipse", CheatSignature {
            process_names: vec!["eclipsecheat"],
            window_titles: vec!["Eclipse"],
            file_patterns: vec!["*eclipsecheat*", "*/.minecraft/Eclipse*", "*/Eclipse Client*"],
            registry_keys: vec![r"SOFTWARE\EclipseCheat"],
            recent_patterns: vec!["*eclipsecheat*"],
            prefetch_patterns: vec!["ECLIPSECHEAT"],
            folder_names: vec!["Eclipse", "Eclipse Client"],
            jar_names: vec!["eclipsecheat*.jar", "EclipseClient*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_nightx() -> (&'static str, CheatSignature) {
        ("NightX", CheatSignature {
            process_names: vec!["nightx"],
            window_titles: vec!["NightX"],
            file_patterns: vec!["*nightx*", "*/.minecraft/NightX*"],
            registry_keys: vec![r"SOFTWARE\NightX"],
            recent_patterns: vec!["*nightx*"],
            prefetch_patterns: vec!["NIGHTX"],
            folder_names: vec!["NightX"],
            jar_names: vec!["nightx*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_crescent() -> (&'static str, CheatSignature) {
        ("Crescent", CheatSignature {
            process_names: vec!["crescent"],
            window_titles: vec!["Crescent"],
            file_patterns: vec!["*crescent*", "*/.minecraft/Crescent*"],
            registry_keys: vec![r"SOFTWARE\Crescent"],
            recent_patterns: vec!["*crescent*"],
            prefetch_patterns: vec!["CRESCENT"],
            folder_names: vec!["Crescent"],
            jar_names: vec!["crescent*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_aurora() -> (&'static str, CheatSignature) {
        ("Aurora", CheatSignature {
            process_names: vec!["aurora"],
            window_titles: vec!["Aurora"],
            file_patterns: vec!["*aurora*", "*/.minecraft/Aurora*"],
            registry_keys: vec![r"SOFTWARE\Aurora"],
            recent_patterns: vec!["*aurora*"],
            prefetch_patterns: vec!["AURORA"],
            folder_names: vec!["Aurora"],
            jar_names: vec!["aurora*.jar"],
            dns_cache: vec!["auroraclient.xyz"],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_reborn() -> (&'static str, CheatSignature) {
        ("Reborn", CheatSignature {
            process_names: vec!["reborn"],
            window_titles: vec!["Reborn"],
            file_patterns: vec!["*reborn*", "*/.minecraft/Reborn*"],
            registry_keys: vec![r"SOFTWARE\Reborn"],
            recent_patterns: vec!["*reborn*"],
            prefetch_patterns: vec!["REBORN"],
            folder_names: vec!["Reborn"],
            jar_names: vec!["reborn*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_midnight() -> (&'static str, CheatSignature) {
        ("Midnight", CheatSignature {
            process_names: vec!["midnight"],
            window_titles: vec!["Midnight"],
            file_patterns: vec!["*midnight*", "*/.minecraft/Midnight*"],
            registry_keys: vec![r"SOFTWARE\Midnight"],
            recent_patterns: vec!["*midnight*"],
            prefetch_patterns: vec!["MIDNIGHT"],
            folder_names: vec!["Midnight"],
            jar_names: vec!["midnight*.jar"],
            dns_cache: vec!["midnight.re"],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_deadcode() -> (&'static str, CheatSignature) {
        ("DeadCode", CheatSignature {
            process_names: vec!["deadcode", "dead"],
            window_titles: vec!["DeadCode"],
            file_patterns: vec!["*deadcode*", "*/.minecraft/DeadCode*"],
            registry_keys: vec![r"SOFTWARE\DeadCode"],
            recent_patterns: vec!["*deadcode*"],
            prefetch_patterns: vec!["DEADCODE"],
            folder_names: vec!["DeadCode"],
            jar_names: vec!["deadcode*.jar"],
            dns_cache: vec![],
            browser_history: vec![], suspicious_tools: Vec::new(),
        })
    }

    fn sig_salhack() -> (&'static str, CheatSignature) {
        ("SalHack", CheatSignature {
            process_names: vec!["salhack"],
            window_titles: vec!["SalHack"],
            file_patterns: vec!["*salhack*", "*/.minecraft/SalHack*"],
            registry_keys: vec![r"SOFTWARE\SalHack"],
            recent_patterns: vec!["*salhack*"],
            prefetch_patterns: vec!["SALHACK"],
            folder_names: vec!["SalHack"],
            jar_names: vec!["salhack*.jar"],
            dns_cache: vec![],
            browser_history: vec![],
            suspicious_tools: Vec::new(),
        })
    }

    fn sig_suspicious_tools() -> (&'static str, CheatSignature) {
        ("SuspiciousTools", CheatSignature {
            process_names: vec![
                "processhacker", "processhacker2", "processhacker3",
                "procexp", "procexp64",
                "extremedumper", "megadumper", "codecracker",
            ],
            window_titles: vec![
                "Process Hacker", "Process Hacker 2", "Process Hacker 3",
                "Process Explorer",
            ],
            file_patterns: vec![
                "*ProcessHacker*", "*ProcessHacker2*", "*ProcessHacker3*",
                "*procexp*", "*procexp64*",
                "*ExtremeDumper*", "*MegaDumper*", "*CodeCracker*",
            ],
            registry_keys: vec![],
            recent_patterns: vec![
                "*ProcessHacker*", "*procexp*",
                "*ExtremeDumper*", "*MegaDumper*", "*CodeCracker*",
            ],
            prefetch_patterns: vec![
                "PROCESSHACKER", "PROCEXP",
                "EXTREMEDUMPER", "MEGADUMPER", "CODECRACKER",
            ],
            folder_names: vec![
                "Process Hacker", "Process Hacker 2", "Process Hacker 3",
                "Process Explorer",
            ],
            jar_names: vec![],
            dns_cache: vec![],
            browser_history: vec![],
            suspicious_tools: vec![
                "ProcessHacker.exe", "ProcessHacker2.exe", "ProcessHacker3.exe",
                "procexp.exe", "procexp64.exe",
                "ExtremeDumper.exe", "MegaDumper.exe", "CodeCracker.exe",
            ],
        })
    }
}

impl Default for CheatDatabase {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_database_creation() {
        let db = CheatDatabase::new();
        assert_eq!(db.len(), 65);
    }

    #[test]
    fn test_lookup_impact() {
        let db = CheatDatabase::new();
        let sig = db.get("Impact").unwrap();
        assert_eq!(sig.process_names, vec!["impact"]);
        assert_eq!(sig.dns_cache, vec!["impactclient.net"]);
    }

    #[test]
    fn test_lookup_wurst() {
        let db = CheatDatabase::new();
        let sig = db.get("Wurst").unwrap();
        assert!(sig.window_titles.contains(&"Wurst Client"));
    }

    #[test]
    fn test_all_domains() {
        let db = CheatDatabase::new();
        let domains = db.all_domains();
        assert!(domains.contains(&"impactclient.net"));
        assert!(domains.contains(&"meteorclient.com"));
        assert!(domains.contains(&"liquidbounce.net"));
    }

    #[test]
    fn test_unknown_cheat() {
        let db = CheatDatabase::new();
        assert!(db.get("Nonexistent").is_none());
    }

    #[test]
    fn test_all_entries_have_names() {
        let db = CheatDatabase::new();
        for i in 0..db.len() {
            assert!(db.get_name(i).is_some());
        }
    }
}


