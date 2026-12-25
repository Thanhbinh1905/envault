//! The tray icon. GNOME shows it only with the AppIndicators extension.

use std::{
    process,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use adw::prelude::*;
use gtk::{gdk, gio, glib};
use ksni::{MenuItem, OfflineReason, blocking::TrayMethods, menu::StandardItem};

const ICON: &[u8] = include_bytes!("../data/tray.png");

pub struct Tray {
    icon: Vec<ksni::Icon>,
    /// False while the desktop shows no tray icons.
    is_shown: Arc<AtomicBool>,
}

/// Returns whether the desktop shows the icon, now and later.
pub fn start() -> Arc<AtomicBool> {
    let is_shown = Arc::new(AtomicBool::new(true));
    let tray = Tray {
        icon: icon().into_iter().collect(),
        is_shown: Arc::clone(&is_shown),
    };
    match tray.assume_sni_available(true).spawn() {
        // The icon stays until the process ends.
        Ok(handle) => std::mem::forget(handle),
        Err(error) => {
            eprintln!("envault-gui: no tray icon: {error}");
            is_shown.store(false, Ordering::Relaxed);
        }
    }
    is_shown
}

fn icon() -> Option<ksni::Icon> {
    let texture = gdk::Texture::from_bytes(&glib::Bytes::from_static(ICON)).ok()?;
    let mut downloader = gdk::TextureDownloader::new(&texture);
    downloader.set_format(gdk::MemoryFormat::A8r8g8b8);
    let (bytes, _) = downloader.download_bytes();
    Some(ksni::Icon {
        width: texture.width(),
        height: texture.height(),
        data: bytes.to_vec(),
    })
}

fn act(action: &'static str) {
    glib::MainContext::default().invoke(move || {
        if let Some(application) = gio::Application::default() {
            application.activate_action(action, None);
        }
    });
}

fn item(label: &str, action: &'static str) -> MenuItem<Tray> {
    StandardItem {
        label: label.into(),
        activate: Box::new(move |_| act(action)),
        ..Default::default()
    }
    .into()
}

impl ksni::Tray for Tray {
    fn id(&self) -> String {
        format!("envault-{}", process::id())
    }

    fn title(&self) -> String {
        "envault".into()
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        self.icon.clone()
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        act("open");
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        vec![
            item("Open envault", "open"),
            item("Lock the vault", "lock"),
            MenuItem::Separator,
            item("Quit", "quit"),
        ]
    }

    fn watcher_online(&self) {
        self.is_shown.store(true, Ordering::Relaxed);
    }

    /// The extension also goes away while the screen is locked, so keep waiting for it.
    fn watcher_offline(&self, _reason: OfflineReason) -> bool {
        self.is_shown.store(false, Ordering::Relaxed);
        true
    }
}
