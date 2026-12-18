pub const CORE_SKILL: &str = include_str!("../../../SKILL.md");

pub fn cmd_skills(args: &[String]) -> i32 {
    if args.is_empty() || args[0] == "list" {
        println!("nxa skills (v{}):", env!("CARGO_PKG_VERSION"));
        println!("  core  — Zero-leak network forensics workflow for HAR/PCAP/PCAPNG/Playwright trace.zip");
        return 0;
    }
    if args[0] == "get" {
        let name = args.get(1).map(|s| s.as_str()).unwrap_or("core");
        if name == "core" || name == "nxa" {
            print!("{CORE_SKILL}");
            return 0;
        }
        eprintln!("Unknown skill '{name}'. Available: core");
        return 2;
    }
    eprintln!("Usage: nxa skills [list | get core]");
    2
}
