//! The envault app. It is a client of the daemon, as the command line is, and never reads the
//! vault.

mod app;
mod bitwarden;
mod connect;
mod daemon;
mod fill;
mod item;
mod kit;
mod moving;
mod popup;
mod secret;
mod server;
mod settings;
mod setup;
mod sign_in;
mod tray;
mod tree;
mod window;

use std::{env, os::unix::process::CommandExt, process::Command};

use adw::prelude::*;
use gtk::{gio, glib};

pub const ID: &str = "io.github.thanhbinh1905.envault";

fn main() -> glib::ExitCode {
    // SAFETY: no other thread runs yet.
    unsafe { env::set_var("GDK_DEBUG", "no-portals") };
    // The portal answers libadwaita only if it saw this process before the hardening below.
    if adw::init().is_ok()
        && !adw::StyleManager::default().system_supports_color_schemes()
        && env::var_os("ADW_DISABLE_PORTAL").is_none()
        && let Ok(program) = env::current_exe()
    {
        // Only a start without the portal makes libadwaita read GSettings.
        let mut again = Command::new(program);
        again.args(env::args_os().skip(1));
        let _ = again.env("ADW_DISABLE_PORTAL", "1").exec();
    }
    if let Err(error) = envault::files::harden_process() {
        eprintln!("envault-gui: {}", error.message);
        return glib::ExitCode::FAILURE;
    }
    let arguments: Vec<_> = env::args().skip(1).collect();
    let arguments: Vec<_> = arguments.iter().map(String::as_str).collect();
    let background = match arguments[..] {
        // Chromium starts the native messaging host of the extension with its origin.
        [origin, ..] if origin.starts_with("chrome-extension://") => return fill::run(),
        [] => false,
        ["--background"] => true,
        ["--ask", id] if id.parse::<u64>().is_ok() => return popup::run(id.parse().unwrap_or(0)),
        ["--version"] => {
            println!("envault-gui {}", env!("CARGO_PKG_VERSION"));
            return glib::ExitCode::SUCCESS;
        }
        _ => {
            eprintln!("Usage: envault-gui [--background | --version]");
            return glib::ExitCode::from(2);
        }
    };
    let application = adw::Application::new(Some(ID), gio::ApplicationFlags::default());
    application.connect_startup(move |application| {
        kit::load_style();
        app::App::start(application, background);
    });
    // Without a handler a second start of the app prints a warning. `App` opens the window.
    application.run_with_args(&["envault-gui"])
}
