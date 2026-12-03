//! `boneli-shim`: PID 1 of an exec in a sandbox (ADR-050); see the
//! library's docs for what it does and in which order.
//!
//! A panic aborts: a dead PID 1 ends the exec and its whole PID namespace,
//! instead of leaving a program whose relay or reaper half works.

fn main() {
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        default_hook(info);
        std::process::abort();
    }));
    let code = boneli_shim::run(
        std::env::args_os().skip(1).collect(),
        std::env::vars_os().collect(),
    );
    std::process::exit(code);
}
