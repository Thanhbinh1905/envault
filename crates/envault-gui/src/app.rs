//! The signed-in state of the app: who may use the password, and when it is forgotten.

use std::{
    cell::{Cell, RefCell},
    collections::BTreeSet,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use adw::prelude::*;
use envault::{
    error::{Error, Result},
    ipc::{Need, Reply, Request, Secret, State, SyncState},
    vault::{ItemType, Mode, now},
};
use gtk::{gdk, gio, glib};

use crate::{
    ID, daemon, item, kit,
    secret::{self, Dialog},
    setup, sign_in, tray,
    window::Main,
};

const TICK: Duration = Duration::from_secs(2);
const CLEAR_SECONDS: u32 = 30;
const VALUE_CLASS: &str = "secret-value";

/// What the User typed in an open form and did not save.
pub enum Edit {
    Secret(secret::Edit),
    Item(item::Draft),
}

impl Edit {
    pub fn title(&self) -> String {
        match self {
            Self::Secret(edit) => edit.title().to_owned(),
            Self::Item(draft) => draft.title(),
        }
    }
}

pub trait Editor {
    fn unsaved(&self) -> Option<Edit>;
}

#[derive(Clone)]
pub struct RestoreNotice {
    pub text: String,
    pub warning: Option<String>,
}

pub struct App {
    pub window: adw::ApplicationWindow,
    toasts: adw::ToastOverlay,
    password: RefCell<Option<Secret>>,
    last_use: Cell<Duration>,
    clipboard_generation: Cell<u64>,
    clipboard_value: RefCell<Option<Secret>>,
    main: RefCell<Option<Rc<Main>>>,
    close_after_settings: Cell<bool>,
    pub dialog: RefCell<Option<Rc<dyn Editor>>>,
    /// The unsaved edit that was open at the sign-out.
    kept: RefCell<Option<Edit>>,
    /// Says on the sign-in screen why the User must sign in again.
    heading: RefCell<Option<gtk::Label>>,
    restore_notice: RefCell<Option<RestoreNotice>>,
    /// The prefixes that the User closed in the tree.
    pub closed: RefCell<BTreeSet<String>>,
    has_tray: Arc<AtomicBool>,
}

impl App {
    pub fn start(application: &adw::Application, background: bool) {
        gtk::Window::set_default_icon_name(ID);
        let toasts = adw::ToastOverlay::new();
        let window = adw::ApplicationWindow::builder()
            .application(application)
            .title("envault")
            .default_width(900)
            .default_height(740)
            .width_request(520)
            .height_request(300)
            .content(&toasts)
            .build();
        let app = Rc::new(Self {
            window: kit::class(window, "ev"),
            toasts,
            password: RefCell::default(),
            last_use: Cell::new(now()),
            clipboard_generation: Cell::default(),
            clipboard_value: RefCell::default(),
            main: RefCell::default(),
            close_after_settings: Cell::default(),
            dialog: RefCell::default(),
            kept: RefCell::default(),
            heading: RefCell::default(),
            restore_notice: RefCell::default(),
            closed: RefCell::default(),
            has_tray: tray::start(),
        });
        app.add_actions(application);
        app.watch_use();
        app.watch_screen_lock(application);
        app.watch_selection();

        let this = Rc::clone(&app);
        app.window.connect_close_request(move |window| {
            if this.saving_settings() {
                this.close_after_settings.set(true);
            } else if this.has_tray.load(Ordering::Relaxed) {
                window.set_visible(false);
            } else {
                this.quit();
            }
            glib::Propagation::Stop
        });
        let this = Rc::clone(&app);
        // Something else may have changed the vault while another window was in front.
        app.window.connect_is_active_notify(move |window| {
            if window.is_active() {
                this.reload();
            }
        });
        let this = Rc::clone(&app);
        glib::timeout_add_local(TICK, move || {
            let this = Rc::clone(&this);
            glib::spawn_future_local(async move { this.check().await });
            glib::ControlFlow::Continue
        });
        let is_quiet = Cell::new(background);
        application.connect_activate(move |_| {
            if !is_quiet.replace(false) {
                app.open();
            }
        });
    }

    fn add_actions(self: &Rc<Self>, application: &adw::Application) {
        let add = |name: &str, act: fn(&Rc<Self>)| {
            let action = gio::SimpleAction::new(name, None);
            let this = Rc::clone(self);
            action.connect_activate(move |_, _| act(&this));
            application.add_action(&action);
        };
        add("open", Self::open);
        add("lock", |app| {
            let app = Rc::clone(app);
            glib::spawn_future_local(async move { app.lock().await });
        });
        add("quit", Self::quit);
        add("add-secret", Dialog::add);
        add("add-login", |app| item::add(app, ItemType::Login));
        add("add-ssh-key", |app| item::add(app, ItemType::SshKey));
        add("add-note", |app| item::add(app, ItemType::Note));
    }

    fn saving_settings(&self) -> bool {
        self.main.borrow().as_ref().is_some_and(|main| main.saving_settings())
    }

    pub fn settings_finished(&self, saved: bool) {
        if self.close_after_settings.replace(false) && saved {
            self.window.close();
        }
    }

    /// An edit can be open or kept, and the window can be hidden.
    fn quit(self: &Rc<Self>) {
        if self.saving_settings() {
            return;
        }
        let Some(application) = self.window.application() else {
            return;
        };
        let open = self.dialog.borrow().as_ref().and_then(|dialog| dialog.unsaved());
        let kept = self.kept.borrow();
        let Some(edit) = open.as_ref().or(kept.as_ref()) else {
            return self.quit_app(&application);
        };
        let body = format!("Your edit to {} is not saved.", edit.title());
        let alert = kit::alert("Quit and discard the edit?", &body, "Quit");
        alert.set_response_label("cancel", "Keep editing");
        alert.set_response_appearance("ok", adw::ResponseAppearance::Destructive);
        let this = Rc::clone(self);
        alert.connect_response(Some("ok"), move |_, _| this.quit_app(&application));
        self.open();
        alert.present(Some(&self.window));
    }

    fn quit_app(self: &Rc<Self>, application: &gtk::Application) {
        let Some(copied) = self.clipboard_value.borrow().clone() else {
            return application.quit();
        };
        self.window.set_sensitive(false);
        let clipboard = self.window.clipboard();
        let application = application.clone();
        glib::spawn_future_local(async move {
            if clipboard.read_text_future().await.ok().flatten().is_some_and(|current| current.as_str() == copied.as_str()) {
                clipboard.set_text("");
            }
            application.quit();
        });
    }

    fn watch_use(self: &Rc<Self>) {
        let events = gtk::EventControllerLegacy::new();
        events.set_propagation_phase(gtk::PropagationPhase::Capture);
        let this = Rc::clone(self);
        events.connect_event(move |_, event| {
            use gdk::EventType::{ButtonPress, KeyPress, MotionNotify, Scroll, TouchBegin};
            let is_use = matches!(event.event_type(), ButtonPress | KeyPress | MotionNotify | Scroll | TouchBegin);
            if is_use {
                this.last_use.set(now());
            }
            glib::Propagation::Proceed
        });
        self.window.add_controller(events);
    }

    fn watch_screen_lock(self: &Rc<Self>, application: &adw::Application) {
        let Some(bus) = application.dbus_connection() else {
            return;
        };
        for interface in ["org.gnome.ScreenSaver", "org.freedesktop.ScreenSaver"] {
            let this = Rc::clone(self);
            let flags = gio::DBusSignalFlags::NONE;
            let changed = Some("ActiveChanged");
            // The subscription ends with the process.
            #[allow(deprecated)]
            bus.signal_subscribe(None, Some(interface), changed, None, None, flags, move |_, _, _, _, _, active| {
                if active.child_value(0).get::<bool>() == Some(true) {
                    this.sign_out();
                }
            });
        }
    }

    pub fn open(self: &Rc<Self>) {
        self.last_use.set(now());
        if self.password.borrow().is_none() && !self.window.is_visible() {
            self.show_start(false);
        }
        self.window.present();
    }

    pub fn show_start(self: &Rc<Self>, was_signed_in: bool) {
        let this = Rc::clone(self);
        glib::spawn_future_local(async move {
            let state = daemon::status().await;
            if this.password.borrow().is_some() {
                return;
            }
            let screen = match state {
                Ok(State::None) => sign_in::no_vault(&this),
                Ok(state) => {
                    let message = this.restore_notice.borrow().clone();
                    let heading = (was_signed_in || message.is_some()).then(|| sign_in::heading(if message.is_some() { "Backup restored" } else { "" }));
                    this.heading.replace(heading.clone());
                    this.show_state(state);
                    sign_in::password(&this, heading.as_ref(), this.kept.borrow().as_ref())
                }
                Err(_) if this.restore_notice.borrow().is_some() => {
                    let heading = sign_in::heading("Backup restored");
                    this.heading.replace(Some(heading.clone()));
                    sign_in::password(&this, Some(&heading), this.kept.borrow().as_ref())
                }
                Err(error) => match daemon::is_installed().await {
                    Ok(false) => sign_in::not_installed(&this),
                    _ => sign_in::unreachable(&this, &error.message),
                },
            };
            this.toasts.set_child(Some(&screen));
        });
    }

    /// The popup can unlock the vault while this window is signed out.
    fn show_state(&self, state: State) {
        if self.restore_notice.borrow().is_some() {
            return;
        }
        if let Some(heading) = &*self.heading.borrow() {
            heading.set_label(match state {
                State::Locked => "The vault locked",
                _ => "Signed out",
            });
        }
    }

    pub fn discard_kept(self: &Rc<Self>) {
        self.kept.take();
        self.show_start(false);
    }

    pub fn has_kept_edit(&self) -> bool {
        self.kept.borrow().is_some()
    }

    /// Checks the password with the daemon, on an open vault too.
    pub async fn sign_in(self: &Rc<Self>, password: Secret) -> Result<()> {
        let request = Request::Unlock { password: Some(password.clone()) };
        match daemon::send(request).await? {
            Reply::Done | Reply::Unchanged => self.signed_in(password).await,
            _ => Err(Error::version_mismatch()),
        }
    }

    async fn signed_in(self: &Rc<Self>, password: Secret) -> Result<()> {
        let restore_notice = self.restore_notice.take();
        self.password.replace(Some(password));
        self.last_use.set(now());
        let main = Main::new(self);
        if let Err(error) = main.load().await {
            self.password.take();
            self.restore_notice.replace(restore_notice);
            return Err(error);
        }
        self.toasts.set_child(Some(main.widget()));
        self.main.replace(Some(Rc::clone(&main)));
        main.load_checked();
        self.focus();
        match self.kept.take() {
            Some(Edit::Secret(edit)) => Dialog::resume(self, edit),
            Some(Edit::Item(draft)) => item::resume(self, draft),
            None => {}
        }
        Ok(())
    }

    /// A new screen would otherwise focus its first button and frame it.
    pub fn focus(&self) {
        if let Some(main) = &*self.main.borrow() {
            main.focus();
        }
    }

    /// Takes the current password from the User, not from the sign-in. A wrong one keeps the
    /// User signed in.
    pub async fn change_password(self: &Rc<Self>, current: Secret, new: Secret) -> Result<()> {
        let request = Request::Password { password: Some(current), new_password: Some(new.clone()) };
        match daemon::send(request).await? {
            Reply::Done => {
                self.password.replace(Some(new));
                Ok(())
            }
            Reply::Need(Need::Unlock) => {
                self.sign_out();
                Err(Error::needs_fix("the vault is locked"))
            }
            _ => Err(Error::version_mismatch()),
        }
    }

    pub fn sign_out(self: &Rc<Self>) {
        if self.password.take().is_none() {
            return;
        }
        self.restore_notice.take();
        self.main.take();
        self.close_after_settings.set(false);
        if let Some(dialog) = self.dialog.take() {
            self.kept.replace(dialog.unsaved());
        }
        // Alerts and the password dialog hold nothing to keep.
        while let Some(dialog) = self.window.visible_dialog() {
            dialog.force_close();
        }
        self.show_start(true);
    }

    /// Asks only for the state, because every other request restarts the auto-lock time.
    async fn check(self: &Rc<Self>) {
        let is_signed_in = self.password.borrow().is_some();
        if !is_signed_in && !self.window.is_visible() {
            return;
        }
        let state = daemon::status().await;
        if !is_signed_in {
            if let Ok(state) = state {
                self.show_state(state);
            }
            return;
        }
        let Ok(State::Unlocked { gui_sign_out_minutes: limit }) = state else {
            return self.sign_out();
        };
        let limit = limit.map(|minutes| Duration::from_secs(60 * u64::from(minutes)));
        if limit.is_some_and(|limit| now().saturating_sub(self.last_use.get()) >= limit) {
            self.sign_out();
        }
    }

    pub async fn lock(self: &Rc<Self>) {
        if self.saving_settings() {
            return;
        }
        match daemon::send(Request::Lock).await {
            Ok(_) => self.sign_out(),
            Err(error) => self.toast(&kit::sentence(&error.message)),
        }
    }

    /// Sends a request that may need the password. The answer can sign the User out.
    pub async fn send(self: &Rc<Self>, build: impl FnOnce(Option<Secret>) -> Request) -> Result<Reply> {
        let password = self.password.borrow().clone();
        match daemon::send(build(password)).await {
            Ok(Reply::Need(Need::Unlock)) => {
                self.sign_out();
                Err(Error::needs_fix("the vault is locked"))
            }
            // Someone changed the master password elsewhere.
            Err(error) if error.code == kit::REFUSED => {
                self.sign_out();
                Err(error)
            }
            answer => answer,
        }
    }

    /// Holds the password back at first, so that a name in use is reported and not replaced.
    pub async fn store_new(self: &Rc<Self>, build: impl Fn(Option<Secret>) -> Request) -> Result<Reply> {
        match self.send(|_| build(None)).await? {
            Reply::Need(Need::Password) => self.send(build).await,
            reply => Ok(reply),
        }
    }

    pub fn restored_backup(self: &Rc<Self>, notice: RestoreNotice) {
        self.kept.take();
        self.password.take();
        self.main.take();
        self.dialog.take();
        while let Some(dialog) = self.window.visible_dialog() {
            dialog.force_close();
        }
        self.restore_notice.replace(Some(notice));
        self.show_start(false);
        self.window.present();
    }

    pub fn restore_notice(&self) -> Option<RestoreNotice> {
        self.restore_notice.borrow().clone()
    }

    pub fn is_signed_in(&self) -> bool {
        self.password.borrow().is_some()
    }

    pub fn secret_count(&self) -> Option<usize> {
        self.main.borrow().as_ref().map(|main| main.secret_count())
    }

    pub fn reload(self: &Rc<Self>) {
        let main = self.main.borrow().clone();
        let this = Rc::clone(self);
        glib::spawn_future_local(async move {
            if let Some(main) = main
                && let Err(error) = main.load().await
            {
                this.toast(&kit::sentence(&error.message));
            }
        });
    }

    pub fn password(&self) -> Option<Secret> {
        self.password.borrow().clone()
    }

    pub fn vaults(&self) -> Vec<(String, SyncState)> {
        self.main.borrow().as_ref().map_or_else(Vec::new, |main| main.vaults())
    }

    pub fn main(&self) -> Option<Rc<Main>> {
        self.main.borrow().clone()
    }

    pub fn closed_editor(&self, editor: *const u8) {
        let is_open = self.dialog.borrow().as_ref().is_some_and(|open| std::ptr::eq(Rc::as_ptr(open).cast(), editor));
        if is_open {
            self.dialog.take();
        }
    }

    /// Runs `then` once the User has typed the master password again.
    pub fn confirm(self: &Rc<Self>, reason: &str, then: impl Fn() + 'static) {
        let dialog = adw::Dialog::builder().title("Master password").build();
        let password = self.password_box();
        let field = kit::field(&kit::label("Master password", "fl"), &password);
        let problem = kit::problem();
        let cancel = kit::button("Cancel", "ghost");
        setup::close_on_click(&cancel, &dialog);
        let next = kit::button("Continue", "primary");
        let actions = kit::row(8, &[kit::spacer().upcast_ref(), cancel.upcast_ref(), next.upcast_ref()]);
        let reason = kit::wrapped(reason, "");
        let form = kit::column(16, &[reason.upcast_ref(), field.upcast_ref(), problem.upcast_ref(), actions.upcast_ref()]);
        let busy = setup::busy_form(&dialog, &form);
        dialog.set_default_widget(Some(&next));
        let then = Rc::new(then);
        let (sheet, input) = (dialog.downgrade(), password.clone());
        next.connect_clicked(move |_| {
            if input.text().is_empty() {
                return;
            }
            let (sheet, input, then) = (sheet.clone(), input.clone(), Rc::clone(&then));
            let (busy, problem) = (busy.clone(), problem.clone());
            glib::spawn_future_local(async move {
                let request = Request::Unlock { password: Some(kit::text(&input)) };
                let result = busy.run("Checking…", daemon::send(request)).await;
                let Some(sheet) = sheet.upgrade() else { return };
                match result {
                    Ok(Reply::Done | Reply::Unchanged) => {
                        sheet.force_close();
                        then();
                    }
                    Ok(_) => kit::show_problem(&problem, "envault couldn’t check the password."),
                    Err(error) => {
                        kit::show_problem(&problem, &kit::password_problem(&error));
                        kit::retry(&input);
                    }
                }
            });
        });
        dialog.present(Some(&self.window));
        password.grab_focus();
    }

    /// The mode that a new secret of this name starts with.
    pub fn new_mode(&self, name: &str) -> Mode {
        let main = self.main.borrow();
        main.as_ref().map_or(Mode::Always, |main| main.new_mode(name))
    }

    pub fn toast(&self, text: &str) {
        let toast = adw::Toast::builder().title(text).use_markup(false);
        // The news of the last action does not wait for the one before it.
        let toast = toast.priority(adw::ToastPriority::High);
        let dialog = self.window.visible_dialog().and_then(|dialog| dialog.child());
        let toasts = dialog.and_then(|layers| layers.last_child()).and_downcast::<adw::ToastOverlay>();
        toasts.as_ref().unwrap_or(&self.toasts).add_toast(toast.timeout(3).build());
    }

    pub fn copy(self: &Rc<Self>, value: &Secret) {
        let clipboard = self.window.clipboard();
        clipboard.set_text(value);
        let copied = value.clone();
        let generation = self.clipboard_generation.get().wrapping_add(1);
        self.clipboard_generation.set(generation);
        self.clipboard_value.replace(Some(copied.clone()));
        let this = Rc::downgrade(self);
        glib::timeout_add_seconds_local_once(CLEAR_SECONDS, move || {
            let this = this.clone();
            let clipboard = clipboard.clone();
            let copied = copied.clone();
            glib::spawn_future_local(async move {
                let current = clipboard.read_text_future().await.ok().flatten();
                if let Some(this) = this.upgrade()
                    && this.clipboard_generation.get() == generation
                {
                    if current.as_deref() == Some(copied.as_str()) {
                        clipboard.set_text("");
                    }
                    this.clipboard_value.take();
                }
            });
        });
        self.toast("Copied. Clears after 30 seconds.");
    }

    /// A box for a master password, which clears after a copy as a value does.
    pub fn password_box(self: &Rc<Self>) -> gtk::PasswordEntry {
        let entry = kit::password();
        self.guard_value(&entry);
        entry
    }

    /// Sends Ctrl+C and Ctrl+X in the box of a value through `copy`, so what they take clears too.
    pub fn guard_value(self: &Rc<Self>, input: &impl IsA<gtk::Widget>) {
        let input = input.upcast_ref::<gtk::Widget>();
        if let Some(view) = input.downcast_ref::<gtk::TextView>() {
            view.add_css_class(VALUE_CLASS);
            for (signal, is_cut) in [("copy-clipboard", false), ("cut-clipboard", true)] {
                let app = Rc::downgrade(self);
                view.connect_local(signal, false, move |values| {
                    let view: gtk::TextView = values[0].get().ok()?;
                    let buffer = view.buffer();
                    let (start, end) = buffer.selection_bounds()?;
                    view.stop_signal_emission_by_name(signal);
                    app.upgrade()?.copy(&Secret::new(buffer.text(&start, &end, false).into()));
                    if is_cut {
                        buffer.delete_selection(true, view.is_editable());
                    }
                    None
                });
            }
        } else if let Some(text) = input.clone().dynamic_cast::<gtk::Editable>().ok().and_then(|entry| entry.delegate()).and_downcast::<gtk::Text>() {
            text.add_css_class(VALUE_CLASS);
            for (signal, is_cut) in [("copy-clipboard", false), ("cut-clipboard", true)] {
                let app = Rc::downgrade(self);
                text.connect_local(signal, false, move |values| {
                    let text: gtk::Text = values[0].get().ok()?;
                    let (start, end) = text.selection_bounds()?;
                    // A masked box refuses to copy by itself.
                    if !text.property::<bool>("visibility") {
                        return None;
                    }
                    text.stop_signal_emission_by_name(signal);
                    app.upgrade()?.copy(&Secret::new(text.chars(start, end).into()));
                    if is_cut {
                        text.delete_text(start, end);
                    }
                    None
                });
            }
        }
    }

    /// A selection in the box of a value can be pasted with the middle button, so it leaves the
    /// primary selection as a copy leaves the clipboard. Taking it away at once would also undo the
    /// selection.
    fn watch_selection(self: &Rc<Self>) {
        let window = self.window.downgrade();
        let generation = Rc::new(Cell::new(0_u64));
        self.window.primary_clipboard().connect_changed(move |primary| {
            generation.set(generation.get().wrapping_add(1));
            let is_value = window.upgrade().and_then(|window| gtk::prelude::RootExt::focus(&window)).is_some_and(|focus| focus.has_css_class(VALUE_CLASS));
            if is_value && primary.is_local() && primary.content().is_some() {
                let (primary, generation, selected) = (primary.clone(), Rc::clone(&generation), generation.get());
                glib::timeout_add_seconds_local_once(CLEAR_SECONDS, move || {
                    if generation.get() == selected && primary.is_local() {
                        let _ = primary.set_content(None::<&gdk::ContentProvider>);
                    }
                });
            }
        });
    }

    pub fn copy_name(&self, name: &str) {
        self.window.clipboard().set_text(name);
        self.clipboard_generation.set(self.clipboard_generation.get().wrapping_add(1));
        self.clipboard_value.take();
        self.toast(&format!("Copied the name {name}"));
    }
}
