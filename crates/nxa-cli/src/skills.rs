const CORE_SKILL: &str = concat!(
    "---\n",
    "name: nxa\n",
    "version: ",
    env!("CARGO_PKG_VERSION"),
    "\n",
    "description: Headless network forensics & API root-cause analysis for HAR, PCAP, PCAPNG, JSONL, .gz, and Playwright trace.zip captures.\n",
    "---\n\n",
    "# nxa v",
    env!("CARGO_PKG_VERSION"),
    " — Network X-ray Anything\n\n",
    "NEVER read raw `.har`, `.pcap`, `.pcapng`, `.gz`, or Playwright `trace.zip` files directly with `Read`, `cat`, `jq`, or `python`.\n",
    "They blow up your context window and leak plaintext JWTs/Cookies/API keys.\n\n",
    "## Fast Path (1–2 calls)\n",
    "1. **Root-cause diagnosis**:\n",
    "   ```sh\n",
    "   nxa <capture.har|trace.zip|capture.pcapng>\n",
    "   # equivalent to: nxa critique <file>\n",
    "   ```\n",
    "2. **Drill into a specific flow** (using `@f<id>` from critique output):\n",
    "   ```sh\n",
    "   nxa inspect @f181 <file>\n",
    "   ```\n",
    "3. **Filter or search flows** (`Nxa-Pipe`):\n",
    "   ```sh\n",
    "   nxa query 'flows | failed' <file>\n",
    "   nxa query 'flows | where status >= 400 | head(10)' <file>\n",
    "   nxa query 'flows | grep(\"TENANT_MISMATCH\")' <file>\n",
    "   ```\n",
    "4. **Compare working vs broken captures**:\n",
    "   ```sh\n",
    "   nxa diff good.har bad.har\n",
    "   ```\n",
    "5. **Safe curl replay & sanitized export**:\n",
    "   ```sh\n",
    "   nxa curl @f181 <file>\n",
    "   nxa sanitize <file> --out clean.har\n",
    "   ```\n"
);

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
