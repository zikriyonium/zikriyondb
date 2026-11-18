// SPDX-License-Identifier: BUSL-1.1
//! The `zikriyon` command line tool.

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = zdb_server::cli::run(&args) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}