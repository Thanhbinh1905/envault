//! The approval popup for one request. The daemon starts it as it starts zenity, and opens the
//! system dialogs if this process ends while the request is still waiting.

use std::{
    cell::{Cell, RefCell},
    collections::BTreeSet,
    io::Write,
    rc::Rc,
    time::Duration,
};

use adw::prelude::*;
use envault::{
    error::{Error, Result},
    ipc::{Need, Question, Reply, Request, State, show_command},
    vault::{self, Mode, now},
};
use gtk::{cairo, gdk, gio, glib, pango};

use crate::{ID, daemon, kit};

const WIDTH: i32 = 640;
/// The width of a line in characters, without the room for the shortest wire.
const LINE_CHARS: i32 = 58;
const VARIABLE_CHARS: i32 = 24;
/// A word up to this length moves to the next line instead of being broken.
const WORD_CHARS: usize = 60;
/// The top bar of the desktop, and some air.
const SCREEN_MARGIN: i32 = 40;
/// A key that was meant for the window behind the popup must not allow a command.
const TOO_EARLY: Duration = Duration::from_secs(1);

struct Popup {
    id: u64,
    application: adw::Application,
    window: gtk::Window,
    /// An answer is on its way.
    has_answer: Cell<bool>,
    is_denied: Cell<bool>,
    /// When the User could first see the question with the focus on the popup.
    focused_at: Cell<Option<Duration>>,
    /// An ignored key repeats while it is held, so it stays ignored until its release.
    is_ignoring: Cell<bool>,
    ask: RefCell<Option<Rc<Ask>>>,
}

/// The question as it is on the screen.
struct Ask {
    question: Question,
    password: Option<gtk::PasswordEntry>,
    problem: gtk::Label,
    allow: gtk::Button,
    allow_text: gtk::Label,
}

pub fn run(id: u64) -> glib::ExitCode {
    let application = adw::Application::new(Some(ID), gio::ApplicationFlags::NON_UNIQUE);
    let failed = Rc::new(Cell::new(false));
    let has_failed = Rc::clone(&failed);
    application.connect_activate(move |application| {
        kit::load_style();
        let popup = Popup::new(application, id);
        let failed = Rc::clone(&failed);
        glib::spawn_future_local(async move {
            if let Err(error) = popup.show("").await {
                eprintln!("envault-gui: {}", error.message);
                failed.set(true);
                popup.application.quit();
            }
        });
    });
    let _wait_for_question = application.hold();
    let code = application.run_with_args(&["envault-gui"]);
    if has_failed.get() {
        return glib::ExitCode::FAILURE;
    }
    code
}

impl Popup {
    fn new(application: &adw::Application, id: u64) -> Rc<Self> {
        let window = gtk::Window::builder()
            .application(application)
            .title("envault")
            .resizable(false)
            .build();
        // GNOME draws no title bar, and the content moves the window instead.
        let bar = gtk::Box::builder().visible(false).build();
        window.set_titlebar(Some(&bar));
        let popup = Rc::new(Self {
            id,
            application: application.clone(),
            window: kit::class(window, "pop"),
            has_answer: Cell::new(false),
            is_denied: Cell::new(false),
            focused_at: Cell::default(),
            is_ignoring: Cell::default(),
            ask: RefCell::default(),
        });
        let keys = gtk::EventControllerKey::new();
        keys.set_propagation_phase(gtk::PropagationPhase::Capture);
        let this = Rc::clone(&popup);
        keys.connect_key_pressed(move |_, key, _, _| {
            if key == gdk::Key::Escape {
                this.deny();
                return glib::Propagation::Stop;
            }
            if this.presses_button(key) && (this.is_ignoring.get() || this.is_too_early()) {
                this.is_ignoring.set(true);
                return glib::Propagation::Stop;
            }
            glib::Propagation::Proceed
        });
        let this = Rc::clone(&popup);
        keys.connect_key_released(move |_, _, _, _| this.is_ignoring.set(false));
        popup.window.add_controller(keys);
        let this = Rc::clone(&popup);
        popup.window.connect_is_active_notify(move |window| {
            this.focused_at.set(window.is_active().then(now));
        });
        let this = Rc::clone(&popup);
        popup.window.connect_close_request(move |_| {
            this.deny();
            glib::Propagation::Stop
        });
        // The daemon waits for this line before it trusts that the User sees the question.
        popup.window.connect_map(|_| {
            // It reads only the first one and then closes the pipe.
            let mut stdout = std::io::stdout();
            let _ = writeln!(stdout, "open").and_then(|()| stdout.flush());
        });
        popup
    }

    fn presses_button(&self, key: gdk::Key) -> bool {
        use gdk::Key;
        match key {
            Key::Return | Key::KP_Enter | Key::ISO_Enter => true,
            Key::space | Key::KP_Space => {
                GtkWindowExt::focus(&self.window).is_some_and(|focus| focus.is::<gtk::Button>())
            }
            _ => false,
        }
    }

    fn is_too_early(&self) -> bool {
        let focused_at = self.focused_at.get();
        focused_at.is_none_or(|focused_at| now().saturating_sub(focused_at) < TOO_EARLY)
    }

    /// Shows the question as it stands now, or ends when it is no longer open.
    async fn show(self: &Rc<Self>, problem: &str) -> Result<()> {
        let is_locked = daemon::status().await? == State::Locked;
        let Reply::Pending(questions) = daemon::send(Request::Pending).await? else {
            return Err(Error::version_mismatch());
        };
        let question = questions.into_iter().find(|one| one.id == self.id);
        let Some(question) = question.filter(|question| !question.denied) else {
            self.application.quit();
            return Ok(());
        };
        let reach = if is_locked {
            Some(
                "If a secret is set to “Ask once”, Allow lets every command use it until the vault locks."
                    .to_owned(),
            )
        } else {
            let Reply::Names(secrets) = daemon::send(Request::List).await? else {
                return Err(Error::version_mismatch());
            };
            reach(&question, &secrets)
        };
        if self.is_denied.get() {
            return Ok(());
        }
        let (content, ask) = self.build(question, is_locked, reach);
        self.window
            .set_child(Some(&gtk::WindowHandle::builder().child(&content).build()));
        self.fits(&content)?;
        self.window.set_default_widget(Some(&ask.allow));
        // A window that was hidden comes back in its old size otherwise.
        self.window.set_default_size(-1, -1);
        self.focused_at.set(self.window.is_active().then(now));
        self.window.present();
        match &ask.password {
            Some(password) => password.grab_focus(),
            None => ask.allow.grab_focus(),
        };
        kit::show_problem(&ask.problem, problem);
        self.ask.replace(Some(ask));
        self.has_answer.set(false);
        Ok(())
    }

    /// What cannot be shown in full cannot be allowed here. The style applies only to content that
    /// is in the window, so it must be there already.
    fn fits(&self, content: &gtk::Widget) -> Result<()> {
        let display = WidgetExt::display(&self.window);
        let monitors = display.monitors();
        let monitors = monitors.iter::<gdk::Monitor>().flatten();
        let height = monitors.map(|monitor| monitor.geometry().height()).min();
        let (_, wanted, _, _) = content.measure(gtk::Orientation::Vertical, WIDTH);
        let (width, _, _, _) = content.measure(gtk::Orientation::Horizontal, -1);
        if width > WIDTH || height.is_none_or(|height| wanted > height - SCREEN_MARGIN) {
            return Err(Error::general("the request does not fit the screen"));
        }
        Ok(())
    }

    fn build(
        self: &Rc<Self>,
        question: Question,
        is_locked: bool,
        reach: Option<String>,
    ) -> (gtk::Widget, Rc<Ask>) {
        let hides_names = !question.unresolved.is_empty();
        let count = question.secrets.len();
        let title = match count {
            _ if hides_names => "Unlock the vault for this command?".to_owned(),
            1 => "Allow this command to use 1\u{a0}secret?".to_owned(),
            _ => format!("Allow this command to use {count}\u{a0}secrets?"),
        };
        let allow_text = kit::label(
            match (is_locked, hides_names) {
                (true, true) => "Unlock",
                (true, false) => "Unlock and allow",
                _ => "Allow",
            },
            "bt",
        );
        let heading = kit::wrapped(&title, "q");
        heading.set_hexpand(true);
        let head = kit::row(13, &[kit::logo(34).upcast_ref(), heading.upcast_ref()]);

        let deny = key_button(&kit::label("Deny", "bt"), "Esc", "no");
        let this = Rc::clone(self);
        deny.connect_clicked(move |_| this.deny());
        let allow = key_button(&allow_text, "Enter", "yes");
        let this = Rc::clone(self);
        allow.connect_clicked(move |_| this.allow());
        let foot = kit::row(10, &[deny.upcast_ref(), allow.upcast_ref()]);
        foot.set_homogeneous(true);

        let content = kit::column(
            0,
            &[
                kit::class(head, "head").upcast_ref(),
                wiring(&question).upcast_ref(),
            ],
        );
        // After the unlock the question comes again, with the names.
        if let Some(reach) = reach.filter(|_| !hides_names) {
            content.append(&kit::class(kit::wrapped(&reach, ""), "reach"));
        }
        let problem = kit::problem();
        let below = kit::class(kit::column(6, &[]), "pwbox");
        let password = is_locked.then(|| {
            let entry = kit::password();
            let field = kit::field(&kit::label("Master password", "lab"), &entry);
            below.append(&field);
            entry
        });
        below.append(&problem);
        // Without a field or a problem the box would only add its margin.
        below.set_visible(is_locked);
        let shown = below.clone();
        problem.connect_visible_notify(move |problem| {
            shown.set_visible(is_locked || problem.is_visible());
        });
        content.append(&below);
        content.append(&kit::class(foot, "foot"));
        content.set_size_request(WIDTH, -1);
        let ask = Ask {
            question,
            password,
            problem,
            allow,
            allow_text,
        };
        // Long lines must wrap instead of making the window wider.
        let content = adw::Clamp::builder()
            .maximum_size(WIDTH)
            .tightening_threshold(WIDTH)
            .child(&content)
            .build();
        (content.upcast(), Rc::new(ask))
    }

    fn deny(self: &Rc<Self>) {
        self.is_denied.set(true);
        self.window.set_visible(false);
        let this = Rc::clone(self);
        glib::spawn_future_local(async move {
            if let Err(error) = daemon::send(Request::Deny { id: this.id }).await {
                eprintln!("envault-gui: {}", error.message);
            }
            this.application.quit();
        });
    }

    fn allow(self: &Rc<Self>) {
        let Some(ask) = self.ask.borrow().clone() else {
            return;
        };
        if self.is_denied.get() || self.has_answer.replace(true) {
            return;
        }
        let this = Rc::clone(self);
        glib::spawn_future_local(async move {
            if let Err(error) = this.answer(&ask).await {
                eprintln!("envault-gui: {}", error.message);
                this.application.quit();
            }
        });
    }

    async fn answer(self: &Rc<Self>, ask: &Rc<Ask>) -> Result<()> {
        if let Some(entry) = &ask.password {
            if entry.text().is_empty() {
                self.has_answer.set(false);
                return Ok(());
            }
            let text = ask.allow_text.label();
            ask.allow_text.set_label("Unlocking…");
            ask.allow.set_sensitive(false);
            let password = Some(kit::text(entry));
            if let Err(error) = daemon::send(Request::Unlock { password }).await {
                ask.allow_text.set_label(&text);
                ask.allow.set_sensitive(true);
                kit::class(entry.clone(), "err");
                let problem = kit::password_problem(&error);
                kit::show_problem(&ask.problem, &format!("{problem} Nothing was allowed."));
                kit::retry(entry);
                self.has_answer.set(false);
                return Ok(());
            }
            // Esc works while the vault opens, and a later Allow would undo the Deny.
            if self.is_denied.get() {
                return Ok(());
            }
            if !ask.question.unresolved.is_empty() {
                return self.show("").await;
            }
        }
        // polkit can ask for the Linux password now, and one request shows one dialog.
        self.window.set_visible(false);
        let allow = Request::Allow {
            id: self.id,
            shown: ask.question.secrets.clone(),
        };
        match daemon::send(allow).await {
            Ok(Reply::Allowed { .. }) => {
                self.application.quit();
                Ok(())
            }
            Ok(Reply::Need(Need::Unlock)) => self.show("The vault locked.").await,
            Ok(_) => Err(Error::version_mismatch()),
            // The question can have changed, or it is no longer open.
            Err(error) => self.show(&kit::sentence(&error.message)).await,
        }
    }
}

/// What an Allow covers besides this command, if one of the secrets is set to "Ask once".
fn reach(question: &Question, secrets: &[(String, Mode)]) -> Option<String> {
    let is_once = |name: &str| {
        let found = secrets.iter().find(|(secret, _)| secret == name);
        found.is_some_and(|(_, mode)| *mode == Mode::Once)
    };
    let asked: BTreeSet<_> = question.secrets.iter().map(|one| &*one.secret).collect();
    let once: Vec<_> = asked.iter().copied().filter(|name| is_once(name)).collect();
    if once.is_empty() {
        return None;
    }
    let what = match once.len() {
        1 if asked.len() == 1 => "this secret".to_owned(),
        many if many == asked.len() => "these secrets".to_owned(),
        1 => once.concat(),
        many => format!("{} and {}", once[..many - 1].join(", "), once[many - 1]),
    };
    Some(format!(
        "Allow lets every command use {what} until the vault locks."
    ))
}

fn key_button(text: &gtk::Label, key: &str, classes: &str) -> gtk::Button {
    let cap = kit::label(key, "cap");
    cap.set_valign(gtk::Align::Center);
    let line = kit::row(10, &[text.upcast_ref(), cap.upcast_ref()]);
    line.set_halign(gtk::Align::Center);
    kit::class(gtk::Button::builder().child(&line).build(), classes)
}

/// Draws a line from each secret to its variable, and from there into the command.
fn wiring(question: &Question) -> gtk::Overlay {
    let grid = gtk::Grid::builder().margin_start(26).margin_end(46).build();
    let mut ends = Vec::new();
    let plain = question.secrets.iter().map(|mapping| {
        let classes = if mapping.is_plain() { "strong" } else { "okw" };
        (mapping.secret.as_str(), mapping.variable.as_str(), classes)
    });
    let hidden = question.unresolved.iter();
    let hidden = hidden.map(|entry| (entry.as_str(), "after unlock", "dim"));
    let lines: Vec<_> = plain.chain(hidden).collect();
    let height = if lines.len() > 1 { 25 } else { 40 };
    for (at, (secret, variable, classes)) in lines.into_iter().enumerate() {
        let (left, right) = widths(secret.len() as i32, variable.len() as i32);
        let secret = name(secret, left);
        let variable = chars(kit::wrapped(variable, &format!("mono {classes}")), right);
        variable.set_halign(gtk::Align::End);
        let gap = gtk::Box::builder().hexpand(true).build();
        gap.set_size_request(56, height);
        grid.attach(&secret, 0, at as i32, 1, 1);
        grid.attach(&gap, 1, at as i32, 1, 1);
        grid.attach(&variable, 2, at as i32, 1, 1);
        ends.push((secret, variable));
    }
    let left = kit::label("Secret", "lab");
    left.set_hexpand(true);
    let heads = kit::row(
        0,
        &[
            left.upcast_ref(),
            kit::label("Variable", "lab").upcast_ref(),
        ],
    );
    heads.set_margin_start(26);
    heads.set_margin_end(46);
    heads.set_margin_bottom(4);
    let panel = kit::column(
        2,
        &[
            kit::label("Command", "lab").upcast_ref(),
            command(&show_command(&question.command)).upcast_ref(),
            kit::label("Folder", "lab gapt").upcast_ref(),
            kit::wrapped(&question.folder, "mono").upcast_ref(),
        ],
    );
    let panel = kit::class(panel, "panel");
    panel.set_margin_top(22);
    let body = kit::column(
        0,
        &[heads.upcast_ref(), grid.upcast_ref(), panel.upcast_ref()],
    );
    let drawing = gtk::DrawingArea::builder()
        .can_target(false)
        .css_classes(["okw"])
        .build();
    drawing.set_draw_func(move |area, context, width, _| {
        let color = area.color();
        context.set_source_rgba(
            color.red().into(),
            color.green().into(),
            color.blue().into(),
            color.alpha().into(),
        );
        if draw_wires(area, context, f64::from(width) - 26.0, &ends, &panel).is_none() {
            eprintln!("envault-gui: cannot draw the lines of the popup");
        }
    });
    let overlay = gtk::Overlay::builder().child(&drawing).build();
    overlay.add_overlay(&body);
    overlay.set_measure_overlay(&body, true);
    overlay
}

fn draw_wires(
    area: &gtk::DrawingArea,
    context: &cairo::Context,
    bus: f64,
    ends: &[(gtk::Label, gtk::Label)],
    panel: &gtk::Box,
) -> Option<()> {
    let place = |widget: &gtk::Widget| {
        let bounds = widget.compute_bounds(area)?;
        let left = f64::from(bounds.x());
        let middle = f64::from(bounds.y() + bounds.height() / 2.0);
        Some((left, left + f64::from(bounds.width()), middle))
    };
    context.set_line_width(1.6);
    context.set_line_cap(cairo::LineCap::Round);
    for (secret, variable) in ends {
        let (_, start, y) = place(secret.upcast_ref())?;
        let (left, right, _) = place(variable.upcast_ref())?;
        context.move_to(start + 13.0, y);
        context.line_to(left - 9.0, y);
        context.stroke().ok()?;
        context.arc(start + 10.0, y, 3.0, 0.0, std::f64::consts::TAU);
        context.stroke().ok()?;
        context.move_to(left - 13.0, y - 3.5);
        context.line_to(left - 8.0, y);
        context.line_to(left - 13.0, y + 3.5);
        context.move_to(right + 6.0, y);
        context.line_to(bus - 8.0, y);
        context.line_to(bus, y + 5.0);
        context.stroke().ok()?;
    }
    let (_, _, first) = place(ends.first()?.0.upcast_ref())?;
    let end = f64::from(panel.compute_bounds(area)?.y()) - 2.0;
    context.move_to(bus, first + 5.0);
    context.line_to(bus, end);
    context.move_to(bus - 5.0, end - 6.0);
    context.line_to(bus, end);
    context.line_to(bus + 5.0, end - 6.0);
    context.stroke().ok()
}

/// Shares a line between a secret and its variable. What is longer continues on the next line.
fn widths(secret: i32, variable: i32) -> (i32, i32) {
    let right = variable.min(VARIABLE_CHARS.max(LINE_CHARS - secret));
    (secret.min(LINE_CHARS - right), right)
}

fn chars(label: gtk::Label, width: i32) -> gtk::Label {
    label.set_wrap_mode(pango::WrapMode::Char);
    label.set_width_chars(width);
    label.set_max_width_chars(width);
    label.set_valign(gtk::Align::Center);
    label
}

fn name(secret: &str, width: i32) -> gtk::Label {
    let (prefix, _) = vault::split_name(secret);
    let label = chars(kit::wrapped(secret, "mono strong"), width);
    label.set_halign(gtk::Align::Start);
    let light = prefix.len() as u32 + 1;
    if let Some(attributes) = label.attributes() {
        let mut weight = pango::AttrInt::new_weight(pango::Weight::Normal);
        weight.set_end_index(light);
        let mut alpha = pango::AttrInt::new_foreground_alpha(u16::MAX / 100 * 72);
        alpha.set_end_index(light);
        attributes.insert(weight);
        attributes.insert(alpha);
        label.set_attributes(Some(&attributes));
    }
    label
}

/// Breaks at spaces, and inside a word only if it is longer than a line.
fn command(text: &str) -> gtk::Label {
    let label = kit::wrapped(text, "mono cmdt");
    if let Some(attributes) = label.attributes() {
        let mut at = 0;
        for word in text.split(' ') {
            if word.chars().count() <= WORD_CHARS {
                let mut whole = pango::AttrInt::new_allow_breaks(false);
                whole.set_start_index(at);
                whole.set_end_index(at + word.len() as u32);
                attributes.insert(whole);
            }
            at += word.len() as u32 + 1;
        }
        label.set_attributes(Some(&attributes));
    }
    label
}
