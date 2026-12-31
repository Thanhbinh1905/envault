//! The native messaging host of the browser extension, and the window in which the User picks a
//! login and allows it. One process answers one message of the browser.

use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    io::{self, Read, Write},
    os::unix::process::CommandExt,
    process::{Command, Stdio},
    rc::Rc,
    time::Duration,
};

use adw::prelude::*;
use envault::{
    error::{Error, Result},
    ipc::{self, Login, Need, Reply, Request, State, SyncState},
    vault::{self, now},
};
use gtk::{gdk, gio, glib};
use zeroize::Zeroizing;

use crate::{ID, daemon, kit, popup};

const WIDTH: i32 = 480;
const LIST_HEIGHT: i32 = 320;
const MAX_MESSAGE_BYTES: usize = 64 * 1024;
/// As long as a request of `run` stays open.
const LIFE: Duration = Duration::from_secs(10 * 60);

/// What the browser gets: the fields of a login, or nothing.
type Answer = Rc<RefCell<Zeroizing<Vec<u8>>>>;

struct Window {
    url: String,
    application: adw::Application,
    window: gtk::Window,
    focused_at: popup::FocusedAt,
    answer: Answer,
    /// The User typed the master password in this window.
    has_typed: Cell<bool>,
    screen: RefCell<Option<Rc<Screen>>>,
}

/// The widgets that act when the User allows.
struct Screen {
    logins: Vec<Login>,
    list: Option<gtk::ListBox>,
    field: gtk::Box,
    password: gtk::PasswordEntry,
    problem: gtk::Label,
    allow: gtk::Button,
    allow_text: gtk::Label,
    is_busy: Cell<bool>,
}

pub fn run() -> glib::ExitCode {
    let url = match read_url() {
        Ok(url) => url,
        Err(error) => {
            eprintln!("envault-gui: cannot read the request of the browser: {error}");
            return glib::ExitCode::FAILURE;
        }
    };
    let application = adw::Application::new(Some(ID), gio::ApplicationFlags::NON_UNIQUE);
    let answer: Answer = Rc::new(RefCell::new(Zeroizing::new(b"{}".to_vec())));
    let host_answer = Rc::clone(&answer);
    application.connect_activate(move |application| {
        kit::load_style();
        let window = Window::new(application, url.clone(), Rc::clone(&host_answer));
        glib::spawn_future_local(async move { window.show("").await });
    });
    let _wait_for_screen = application.hold();
    let code = application.run_with_args(&["envault-gui"]);
    let answer = answer.borrow();
    let mut stdout = io::stdout();
    let length = (answer.len() as u32).to_ne_bytes();
    let written = stdout.write_all(&length).and_then(|()| stdout.write_all(&answer)).and_then(|()| stdout.flush());
    if let Err(error) = written {
        eprintln!("envault-gui: cannot answer the browser: {error}");
        return glib::ExitCode::FAILURE;
    }
    code
}

/// A native message is its length in the byte order of the machine, then JSON.
fn read_url() -> io::Result<String> {
    let mut length = [0; 4];
    io::stdin().read_exact(&mut length)?;
    let length = u32::from_ne_bytes(length) as usize;
    if length > MAX_MESSAGE_BYTES {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut message = vec![0; length];
    io::stdin().read_exact(&mut message)?;
    let mut message: BTreeMap<String, String> = serde_json::from_slice(&message)?;
    message.remove("url").ok_or_else(|| io::ErrorKind::InvalidData.into())
}

impl Window {
    fn new(application: &adw::Application, url: String, answer: Answer) -> Rc<Self> {
        let window = gtk::Window::builder().application(application).title("envault").resizable(false).build();
        // GNOME draws no title bar, and the content moves the window instead.
        let bar = gtk::Box::builder().visible(false).build();
        window.set_titlebar(Some(&bar));
        let this = Rc::new(Self {
            url,
            application: application.clone(),
            window: kit::class(window, "pop"),
            focused_at: popup::FocusedAt::default(),
            answer,
            has_typed: Cell::default(),
            screen: RefCell::default(),
        });
        // Enter allows from the list and the password field, not from a focused button.
        // GTK runs the controller added last first, so the guard below sees each key before this one.
        let keys = gtk::EventControllerKey::new();
        keys.set_propagation_phase(gtk::PropagationPhase::Capture);
        let enter = Rc::clone(&this);
        keys.connect_key_pressed(move |_, key, _, _| {
            let is_enter = matches!(key, gdk::Key::Return | gdk::Key::KP_Enter | gdk::Key::ISO_Enter);
            let is_button = GtkWindowExt::focus(&enter.window).is_some_and(|focus| focus.is::<gtk::Button>());
            if !is_enter || is_button {
                return glib::Propagation::Proceed;
            }
            match &*enter.screen.borrow() {
                Some(screen) if screen.allow.is_sensitive() => {
                    screen.allow.emit_clicked();
                    glib::Propagation::Stop
                }
                // Enter picks the focused login.
                _ => glib::Propagation::Proceed,
            }
        });
        this.window.add_controller(keys);
        let close = Rc::clone(&this);
        popup::guard_keys(&this.window, &this.focused_at, move || close.close());
        let close = Rc::clone(&this);
        this.window.connect_close_request(move |_| {
            close.close();
            glib::Propagation::Stop
        });
        let late = application.clone();
        glib::timeout_add_local_once(LIFE, move || late.quit());
        // The browser closes the pipe when it no longer waits, for example at its exit.
        let gone = application.clone();
        glib::spawn_future_local(async move {
            let _ = gio::spawn_blocking(|| io::stdin().read(&mut [0])).await;
            gone.quit();
        });
        this
    }

    fn close(&self) {
        self.application.quit();
    }

    async fn show(self: &Rc<Self>, problem: &str) {
        if let Err(error) = self.load(problem).await {
            let text = kit::sentence(&error.message);
            self.show_message("envault can’t fill this page", &text, false);
        }
    }

    async fn load(self: &Rc<Self>, problem: &str) -> Result<()> {
        let host = vault::page(&self.url)?;
        if daemon::status().await? == State::None {
            self.show_message("There is no vault yet", "Create your vault in envault, then fill the page again.", true);
            return Ok(());
        }
        // Waits for the first checks after an unlock, so the list holds what the servers have.
        let checked = daemon::send(Request::SyncStatus { wait: true }).await?;
        let logins = match daemon::send(Request::Logins { url: self.url.clone() }).await? {
            Reply::Logins(logins) => logins,
            Reply::Need(Need::Unlock) => {
                self.has_typed.set(false);
                self.show_locked(&host, problem);
                return Ok(());
            }
            _ => return Err(Error::version_mismatch()),
        };
        let Reply::SyncStatus(vaults) = checked else {
            return Err(Error::version_mismatch());
        };
        if logins.is_empty() {
            let mut text = format!("To fill this page, add a login in envault with the website https://{host}.");
            for note in closed_notes(&vaults) {
                text = format!("{text}\n\n{note}");
            }
            self.show_message(&format!("No login for {host}"), &text, true);
        } else {
            self.show_logins(&host, logins, &vaults, problem);
        }
        Ok(())
    }

    /// `can_open` offers the app, where the User can add what is missing.
    fn show_message(self: &Rc<Self>, title: &str, text: &str, can_open: bool) {
        let close = key_button("Close", "Esc", "no");
        let this = Rc::clone(self);
        close.connect_clicked(move |_| this.close());
        let body = kit::class(kit::wrapped(text, ""), "reach");
        self.screen.take();
        let mut buttons = vec![close];
        if can_open {
            let open = key_button("Open envault", "Enter", "yes");
            let this = Rc::clone(self);
            open.connect_clicked(move |_| {
                open_app();
                this.close();
            });
            buttons.push(open);
        }
        let buttons: Vec<_> = buttons.iter().collect();
        let focus = buttons[buttons.len() - 1].upcast_ref();
        self.present(title, &[body.upcast_ref()], &buttons, focus);
    }

    fn show_locked(self: &Rc<Self>, host: &str, problem: &str) {
        let screen = self.screen(Vec::new(), None, "Unlock");
        screen.field.set_visible(true);
        self.present_screen(&format!("Unlock the vault to fill {host}"), screen, problem);
    }

    fn show_logins(self: &Rc<Self>, host: &str, logins: Vec<Login>, vaults: &BTreeMap<String, SyncState>, problem: &str) {
        let list = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::Browse).build();
        if logins.len() > 1 {
            // Nothing is picked until the User picks.
            list.set_selection_mode(gtk::SelectionMode::Single);
        }
        list.update_property(&[gtk::accessible::Property::Label("Logins")]);
        for login in &logins {
            list.append(&row(login, vaults));
        }
        let screen = self.screen(logins, Some(list.clone()), "Allow");
        let this = Rc::clone(self);
        let weak = Rc::downgrade(&screen);
        list.connect_selected_rows_changed(move |_| {
            if let Some(screen) = weak.upgrade() {
                this.follow_pick(&screen);
            }
        });
        if screen.logins.len() == 1 {
            list.select_row(list.row_at_index(0).as_ref());
        }
        self.follow_pick(&screen);
        // A picked login that asks for the password takes it at once.
        let password = screen.password.clone();
        let field = screen.field.clone();
        list.connect_row_activated(move |_, _| {
            if field.get_visible() {
                password.grab_focus();
            }
        });
        let title = format!("Fill a login on {host}?");
        self.present_screen(&title, screen, problem);
    }

    fn follow_pick(&self, screen: &Screen) {
        let login = screen.picked();
        screen.allow.set_sensitive(login.is_some());
        let asks = login.is_some_and(|login| login.reprompt) && !self.has_typed.get();
        screen.field.set_visible(asks);
    }

    fn screen(self: &Rc<Self>, logins: Vec<Login>, list: Option<gtk::ListBox>, verb: &str) -> Rc<Screen> {
        let password = kit::password();
        password.set_activates_default(false);
        kit::refuse_copy(&password);
        let field = kit::field(&kit::label("Master password", "lab"), &password);
        field.set_visible(false);
        let allow_text = kit::label(verb, "bt");
        let allow = popup::key_button(&allow_text, "Enter", "yes");
        let screen = Rc::new(Screen { logins, list, field, password, problem: kit::problem(), allow, allow_text, is_busy: Cell::default() });
        let this = Rc::clone(self);
        let weak = Rc::downgrade(&screen);
        screen.allow.connect_clicked(move |_| {
            let Some(screen) = weak.upgrade() else { return };
            if screen.is_busy.replace(true) {
                return;
            }
            let this = Rc::clone(&this);
            glib::spawn_future_local(async move {
                this.allow(&screen).await;
                screen.is_busy.set(false);
            });
        });
        screen
    }

    fn present_screen(self: &Rc<Self>, title: &str, screen: Rc<Screen>, problem: &str) {
        let deny = key_button("Deny", "Esc", "no");
        let this = Rc::clone(self);
        deny.connect_clicked(move |_| this.close());
        let below = kit::class(kit::column(6, &[screen.field.upcast_ref(), screen.problem.upcast_ref()]), "pwbox");
        let mut body = Vec::new();
        if let Some(list) = &screen.list {
            let scroller = gtk::ScrolledWindow::builder()
                .hscrollbar_policy(gtk::PolicyType::Never)
                .propagate_natural_height(true)
                // A scrollbar that hides would leave no sign of the logins below.
                .overlay_scrolling(false)
                .max_content_height(LIST_HEIGHT)
                .child(list)
                .build();
            body.push(kit::class(scroller, "logins").upcast::<gtk::Widget>());
        }
        body.push(below.clone().upcast());
        // Without a field or a problem the box would only add its margin.
        let (field, note, shown) = (screen.field.clone(), screen.problem.clone(), below.clone());
        let follow = move || shown.set_visible(field.get_visible() || note.get_visible());
        follow();
        let again = follow.clone();
        screen.field.connect_visible_notify(move |_| again());
        screen.problem.connect_visible_notify(move |_| follow());
        kit::show_problem(&screen.problem, problem);
        let body: Vec<_> = body.iter().collect();
        let focus: gtk::Widget = match &screen.list {
            Some(list) if !screen.field.get_visible() => list.selected_row().or_else(|| list.row_at_index(0)).map_or(deny.clone().upcast(), Cast::upcast),
            _ => screen.password.clone().upcast(),
        };
        self.screen.replace(Some(Rc::clone(&screen)));
        self.present(title, &body, &[&deny, &screen.allow], &focus);
        // The focus must not pick one of several logins.
        if screen.logins.len() > 1
            && let Some(list) = &screen.list
        {
            list.unselect_all();
        }
    }

    fn present(&self, title: &str, body: &[&gtk::Widget], buttons: &[&gtk::Button], focus: &gtk::Widget) {
        let heading = kit::wrapped(title, "q");
        heading.set_hexpand(true);
        let head = kit::row(13, &[kit::logo(34).upcast_ref(), heading.upcast_ref()]);
        let foot = kit::row(10, &[]);
        for button in buttons {
            foot.append(*button);
        }
        foot.set_homogeneous(true);
        let content = kit::column(0, &[kit::class(head, "head").upcast_ref()]);
        for widget in body {
            content.append(*widget);
        }
        content.append(&kit::class(foot, "foot"));
        content.set_size_request(WIDTH, -1);
        // Long lines must wrap instead of making the window wider.
        let content = adw::Clamp::builder().maximum_size(WIDTH).tightening_threshold(WIDTH).child(&content).build();
        self.window.set_child(Some(&gtk::WindowHandle::builder().child(&content).build()));
        // A window that was hidden comes back in its old size otherwise.
        self.window.set_default_size(-1, -1);
        self.focused_at.set(self.window.is_active().then(now));
        self.window.present();
        focus.grab_focus();
    }

    async fn allow(self: &Rc<Self>, screen: &Screen) {
        if screen.field.is_visible() {
            if screen.password.text().is_empty() {
                screen.password.grab_focus();
                return;
            }
            let label = screen.allow_text.label();
            screen.allow_text.set_label("Checking…");
            screen.allow.set_sensitive(false);
            let password = Some(kit::text(&screen.password));
            let unlocked = daemon::send(Request::Unlock { password }).await;
            screen.allow_text.set_label(&label);
            screen.allow.set_sensitive(true);
            if let Err(error) = unlocked {
                kit::class(screen.password.clone(), "err");
                let problem = format!("{} Nothing was filled.", kit::password_problem(&error));
                kit::show_problem(&screen.problem, &problem);
                kit::retry(&screen.password);
                return;
            }
            self.has_typed.set(true);
        }
        // Esc or the close button can have come while the vault opened.
        if !self.window.is_visible() {
            return;
        }
        let Some(login) = screen.picked() else {
            return self.show("").await;
        };
        // polkit can ask for the Linux password now.
        self.window.set_visible(false);
        let fill = Request::Fill { prefix: login.prefix.clone(), url: self.url.clone() };
        match daemon::send(fill).await {
            Ok(Reply::Values(values)) => {
                let fields: BTreeMap<_, _> = values.iter().map(|(name, value)| (name.to_lowercase(), value)).collect();
                match ipc::to_json(&fields) {
                    Ok(json) => *self.answer.borrow_mut() = json,
                    Err(error) => eprintln!("envault-gui: cannot answer the browser: {error}"),
                }
                self.close();
            }
            Ok(Reply::Need(Need::Unlock)) => self.show("The vault locked.").await,
            Ok(_) => self.show("envault couldn’t fill the login.").await,
            Err(error) => self.show(&kit::sentence(&error.message)).await,
        }
    }
}

impl Screen {
    fn picked(&self) -> Option<&Login> {
        let row = self.list.as_ref()?.selected_row()?;
        self.logins.get(usize::try_from(row.index()).ok()?)
    }
}

fn row(login: &Login, vaults: &BTreeMap<String, SyncState>) -> gtk::ListBoxRow {
    let (_, last) = vault::split_name(&login.prefix);
    let title = if login.title.is_empty() { last } else { &login.title };
    let title = kit::wrapped(title, "strong");
    title.set_hexpand(true);
    let first = login.prefix.split_once('/').map(|(first, _)| first);
    let server = first.and_then(|first| vaults.get_key_value(first));
    let store = match server {
        Some((name, SyncState::Current)) => name.clone(),
        Some((name, state)) => format!("{name} · {}", kit::state_text(*state)),
        None => "This computer".to_owned(),
    };
    let store = kit::label(&store, "vault");
    store.set_valign(gtk::Align::Start);
    let head = kit::row(12, &[title.upcast_ref(), store.upcast_ref()]);
    let username = if login.username.is_empty() { "No username" } else { &login.username };
    let lines = kit::column(2, &[head.upcast_ref(), kit::wrapped(username, "who").upcast_ref(), kit::wrapped(&login.prefix, "mono lab").upcast_ref()]);
    gtk::ListBoxRow::builder().child(&lines).build()
}

/// The app, which outlives this window and must not write into the pipe of the browser.
fn open_app() {
    let started = std::env::current_exe().and_then(|app| Command::new(app).stdin(Stdio::null()).stdout(Stdio::null()).process_group(0).spawn());
    if let Err(error) = started {
        eprintln!("envault-gui: cannot open the app: {error}");
    }
}

/// A closed server vault can hold the login that the User looks for.
fn closed_notes(vaults: &BTreeMap<String, SyncState>) -> impl Iterator<Item = String> {
    let closed = vaults.iter().filter(|(_, state)| **state == SyncState::NewPassword);
    closed.map(|(name, _)| format!("{name} is closed because its password changed. Open envault to enter it."))
}

fn key_button(text: &str, key: &str, classes: &str) -> gtk::Button {
    popup::key_button(&kit::label(text, "bt"), key, classes)
}
