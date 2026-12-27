//! Steam overlay socket redirection. On Linux the title's Steam overlay sockets are moved to a
//! helper process; Windows runs the overlay natively, so nothing is redirected.

pub const HELPER: &str = "steam-overlay-sockets";

pub fn keep_sockets_on_host() {}

pub fn answer_recording() {}

pub fn serve() -> ! {
    std::process::exit(1)
}
