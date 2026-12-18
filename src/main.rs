fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(udm_reconciler::app::main_with(args));
}
