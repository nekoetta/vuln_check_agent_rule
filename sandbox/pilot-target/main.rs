use std::env;
use std::fs;
use std::process::ExitCode;

/// Minimal self-contained Rust target for QA testing of the Stage 11 isolated microVM harness.
/// Reads an input file path from `--input-file <PATH>` and triggers a deterministic panic
/// when input exceeds a small fixed buffer bound, allowing repeatable detector verification
/// without external network or host dependencies.
fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let input_path = args
        .windows(2)
        .find(|w| w[0] == "--input-file")
        .map(|w| w[1].as_str())
        .unwrap_or("/poc/input.txt");

    let content = match fs::read_to_string(input_path) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("failed to read input '{input_path}': {err}");
            return ExitCode::from(2);
        }
    };

    let bytes = content.trim().as_bytes();
    let mut fixed_buf = [0u8; 8];
    // Intentional unchecked copy for isolated microVM panic-detector QA only.
    fixed_buf[..bytes.len()].copy_from_slice(bytes);
    println!("accepted {} bytes", bytes.len());
    ExitCode::SUCCESS
}
