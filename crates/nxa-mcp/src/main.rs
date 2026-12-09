fn main() {
    if let Err(e) = nxa_mcp::run_stdio_server() {
        eprintln!("nxa-mcp error: {e}");
        std::process::exit(1);
    }
}
