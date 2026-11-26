//! Native-messaging bridge: stdio <-> named pipe. See the library for how it works.

use std::io;
use std::process::ExitCode;

use aegis_nm_host::{Outcome, run};

fn main() -> ExitCode {
    #[cfg(windows)]
    let connect = || aegis_nm_host::pipe::connect(&aegis_ipc::pipe::pipe_path());
    #[cfg(not(windows))]
    let connect = || -> io::Result<(io::Empty, io::Sink)> {
        Err(io::Error::new(io::ErrorKind::Unsupported, "Windows only"))
    };
    match run(connect, io::stdin(), io::stdout()) {
        Outcome::BrowserClosed | Outcome::AppClosed => ExitCode::SUCCESS,
        Outcome::AppUnavailable | Outcome::Failed => ExitCode::FAILURE,
    }
}
