//! The native component of the Safari extension: hands the messages of the extension to the
//! [`Exchange`](aegis_nm_host::exchange::Exchange), which holds the connections to the app.
//!
//! The app is reached on the socket it opens for the other browsers. The sandbox lets this program
//! open that socket and nothing else of the user's (`tools/package-macos.sh` writes the rule).

#[cfg(target_os = "macos")]
fn main() {
    use std::io;
    use std::os::unix::net::UnixStream;

    use aegis_ipc::pipe::socket_path_for_home;
    use aegis_nm_host::exchange::{Exchange, Patience};

    let connect = || {
        let path = aegis_platform::home_folder().and_then(|home| socket_path_for_home(&home));
        UnixStream::connect(path.ok_or(io::ErrorKind::NotFound)?)
    };
    let exchange = Exchange::new(connect, Patience::default());
    aegis_platform::serve_safari(move |message| exchange.answer(message))
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("aegis-safari is a part of Aegis for macOS");
}
