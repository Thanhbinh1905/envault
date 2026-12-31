//! Connects this computer to a server vault: pair first, then the vault's password.

use std::{cell::RefCell, rc::Rc};

use adw::prelude::*;
use envault::{
    error::{Error, Result},
    ipc::{Need, Reply, Request, Secret, SyncState},
    vault,
};
use gtk::glib;

use crate::{app::App, daemon, kit, setup};

#[derive(Clone)]
struct Flow {
    app: Rc<App>,
    dialog: adw::Dialog,
    /// What Back keeps.
    typed: Rc<RefCell<Typed>>,
    /// The server that this computer paired with, and the name it gave. Neither can change.
    paired: Rc<RefCell<Option<(String, String)>>>,
    /// The handlers of the steps' buttons. They hold the dialog and its password fields.
    clicks: Rc<RefCell<Vec<(gtk::Button, glib::SignalHandlerId)>>>,
}

struct Typed {
    computer: String,
    link: Secret,
    ssh: Secret,
}

/// The parts that each step of the flow has.
struct Step {
    form: gtk::Box,
    problem: gtk::Label,
    back: gtk::Button,
    next: gtk::Button,
}

impl Flow {
    fn new(app: &Rc<App>) -> Self {
        let dialog = adw::Dialog::builder().title("Connect to my server").build();
        let clicks: Rc<RefCell<Vec<(gtk::Button, glib::SignalHandlerId)>>> = Rc::default();
        let held = Rc::clone(&clicks);
        dialog.connect_closed(move |_| {
            for (button, handler) in held.take() {
                button.disconnect(handler);
            }
        });
        let typed = Typed { computer: hostname(), link: Secret::default(), ssh: Secret::default() };
        Self { app: Rc::clone(app), dialog, typed: Rc::new(RefCell::new(typed)), paired: Rc::default(), clicks }
    }

    fn on_click(&self, button: &gtk::Button, action: impl Fn() + 'static) {
        let handler = button.connect_clicked(move |_| action());
        self.clicks.borrow_mut().push((button.clone(), handler));
    }

    fn step(&self, heading: &str, hint: &str, fields: &[&gtk::Widget], back: Option<&str>, next: &str) -> Step {
        let problem = kit::problem();
        let back_button = kit::button(back.unwrap_or_default(), "link");
        back_button.set_visible(back.is_some());
        let cancel = kit::button("Cancel", "ghost");
        setup::close_on_click(&cancel, &self.dialog);
        let next = kit::button(next, "primary");
        let actions = kit::row(8, &[back_button.upcast_ref(), kit::spacer().upcast_ref(), cancel.upcast_ref(), next.upcast_ref()]);
        let form = kit::column(16, &[kit::wrapped(heading, "sh").upcast_ref(), kit::wrapped(hint, "dim").upcast_ref()]);
        for field in fields {
            form.append(*field);
        }
        form.append(&problem);
        form.append(&actions);
        self.dialog.set_default_widget(Some(&next));
        Step { form, problem, back: back_button, next }
    }

    /// Runs `request` with the controls off, and shows its error under the fields.
    fn submit<F>(&self, step: &Step, busy: &kit::Busy, text: &str, request: F, then: impl FnOnce(Flow, Result<Reply>) + 'static)
    where
        F: std::future::Future<Output = Result<Reply>> + 'static,
    {
        kit::show_problem(&step.problem, "");
        // The controls that are off lose the focus, so it has to come back after an error.
        let focused = gtk::prelude::GtkWindowExt::focus(&self.app.window);
        busy.set(true, text);
        self.dialog.set_can_close(false);
        let (flow, busy, problem) = (self.clone(), busy.clone(), step.problem.clone());
        glib::spawn_future_local(async move {
            let result = request.await;
            busy.set(false, "");
            flow.dialog.set_can_close(true);
            match result {
                Ok(Reply::Need(Need::Unlock)) => flow.app.sign_out(),
                Err(error) => {
                    kit::show_problem(&problem, &kit::password_problem(&error));
                    if let Some(field) = focused {
                        field.grab_focus();
                        if let Ok(field) = field.downcast::<gtk::Text>() {
                            field.select_region(0, -1);
                        }
                    }
                }
                reply => then(flow, reply),
            }
        });
    }

    /// The pairing link, or the SSH address.
    fn address(&self, is_ssh: bool, problem: &str) {
        let entry = gtk::Entry::builder()
            .placeholder_text(if is_ssh { "git@example.com:vault.git" } else { "https://vault.example.com/#…" })
            .activates_default(true)
            .build();
        let typed = self.typed.borrow();
        let computer = gtk::Entry::builder().text(&typed.computer).activates_default(true).build();
        entry.set_text(if is_ssh { &typed.ssh } else { &typed.link });
        drop(typed);
        let address = kit::field(&kit::label(if is_ssh { "SSH address" } else { "Pairing link" }, "fl"), &entry);
        let named = kit::field(&kit::label("Name of this computer", "fl"), &computer);
        let step = if is_ssh {
            let hint = "For a Git repository on a server that you manage. Your SSH key must open it without asking, and this computer must already trust the server.";
            self.step("Connect over SSH", hint, &[address.upcast_ref()], Some("Use a link instead"), "Connect")
        } else {
            let hint = "Paste the link from your server, or from the server’s page on a computer that is already connected.";
            self.step("Connect to my server", hint, &[address.upcast_ref(), named.upcast_ref()], Some("Use SSH instead"), "Connect")
        };
        let busy = setup::busy_form(&self.dialog, &step.form);
        kit::show_problem(&step.problem, problem);
        let flow = self.clone();
        self.on_click(&step.back, move || flow.address(!is_ssh, ""));
        let flow = self.clone();
        let (input, computer_entry) = (entry.clone(), computer.clone());
        self.on_click(&step.next.clone(), move || {
            let address = Secret::new(input.text().trim().into());
            let computer_name = computer_entry.text().trim().to_owned();
            let is_link = address.starts_with("https://") && address.contains("/#");
            if address.is_empty() || is_link == is_ssh {
                let problem = if is_ssh {
                    "Enter an SSH address, such as git@example.com:vault.git."
                } else {
                    "Paste the whole pairing link. It starts with https:// and has a # near the end."
                };
                kit::show_problem(&step.problem, problem);
                input.grab_focus();
                return;
            }
            let mut typed = flow.typed.borrow_mut();
            let paired = flow.paired.borrow().clone().filter(|(server, name)| !is_ssh && *server == server_of(&address) && *name != computer_name);
            if let Some((_, name)) = paired {
                computer_entry.set_text(&name);
                computer_entry.grab_focus();
                return kit::show_problem(&step.problem, &format!("The server already lists this computer as “{name}”, so that name stays."));
            }
            typed.computer.clone_from(&computer_name);
            *(if is_ssh { &mut typed.ssh } else { &mut typed.link }) = address.clone();
            drop(typed);
            flow.pair(&step, &busy, address, computer_name);
        });
        entry.grab_focus();
    }

    fn pair(&self, step: &Step, busy: &kit::Busy, address: Secret, computer: String) {
        let request = Request::Pair { address: address.clone(), computer: computer.clone(), password: self.app.password() };
        let is_first = !self.app.is_signed_in();
        let request = async move {
            if is_first {
                daemon::ensure_installed().await?;
            }
            daemon::send(request).await
        };
        self.submit(step, busy, "Connecting…", request, move |flow, reply| match reply {
            Ok(Reply::Need(need)) => {
                // Only an HTTPS pairing registers the name.
                if address.starts_with("https://") {
                    flow.paired.replace(Some((server_of(&address), computer.clone())));
                }
                flow.password(need, address, computer);
            }
            Ok(Reply::Connected(name)) => flow.done(&name, None),
            _ => flow.address(false, "envault couldn’t read the server’s answer. Try again."),
        });
    }

    /// The server is paired. An existing vault takes its password, an empty server gets one.
    fn password(&self, need: Need, address: Secret, computer: String) {
        let is_new = !matches!(need, Need::ServerPassword);
        let is_first = !self.app.is_signed_in();
        let name = gtk::Entry::builder().placeholder_text("home").activates_default(true).build();
        let (password, repeat) = (self.app.password_box(), self.app.password_box());
        let named = kit::field(&kit::label("Vault name", "fl"), &name);
        named.append(&kit::wrapped("One word. Its secrets start with it, as in home/acme/API_KEY.", "dim caption"));
        let first = kit::field(&kit::label("Vault master password", "fl"), &password);
        let second = kit::field(&kit::label("Repeat the password", "fl"), &repeat);
        let mut fields: Vec<&gtk::Widget> = vec![first.upcast_ref()];
        let (heading, mut hint) = if is_new {
            first.append(&kit::wrapped("Use 12 or more characters from three unrelated words.", "dim caption"));
            fields = vec![named.upcast_ref(), first.upcast_ref(), second.upcast_ref()];
            ("Create the server vault", "The server has no vault yet. Name it and choose its master password.".to_owned())
        } else {
            ("Enter the vault password", "The server already holds a vault. Enter its master password.".to_owned())
        };
        if is_first {
            hint.push_str(" This computer uses the same password.");
        }
        let step = self.step(heading, &hint, &fields, Some("Back"), "Connect");
        let busy = setup::busy_form(&self.dialog, &step.form);
        let flow = self.clone();
        let is_ssh = !address.starts_with("https://");
        self.on_click(&step.back, move || flow.address(is_ssh, ""));
        let flow = self.clone();
        let (input, named_input) = (password.clone(), name.clone());
        self.on_click(&step.next.clone(), move || {
            let chosen = kit::text(&input);
            let taken = is_new && matches!(named_input.text().trim(), "" | "default");
            if taken {
                named_input.grab_focus();
            }
            let problem = if taken {
                Some("Name the vault with a word other than default, such as home.".to_owned())
            } else if chosen.is_empty() {
                Some("Enter the master password.".to_owned())
            } else if !is_new {
                None
            } else if let Err(error) = vault::check_password(&chosen) {
                Some(kit::sentence(&error.message))
            } else {
                (chosen != kit::text(&repeat)).then(|| "The passwords differ.".to_owned())
            };
            if let Some(problem) = problem {
                return kit::show_problem(&step.problem, &problem);
            }
            let request = Request::Connect {
                address: address.clone(),
                computer: computer.clone(),
                password: flow.app.password(),
                new_password: is_first.then(|| chosen.clone()),
                server_password: Some(chosen.clone()),
                name: is_new.then(|| named_input.text().trim().to_owned()),
            };
            let (address, computer) = (address.clone(), computer.clone());
            flow.submit(&step, &busy, "Connecting…", daemon::send(request), move |flow, reply| match reply {
                Ok(Reply::Connected(name)) => flow.done(&name, Some(chosen)),
                Ok(Reply::Need(need)) => flow.password(need, address, computer),
                _ => flow.address(false, "envault couldn’t read the server’s answer. Try again."),
            });
        });
        if is_new {
            name.grab_focus();
        } else {
            password.grab_focus();
        }
    }

    fn done(&self, name: &str, password: Option<Secret>) {
        self.dialog.force_close();
        let (app, name) = (Rc::clone(&self.app), name.to_owned());
        match password.filter(|_| !app.is_signed_in()) {
            Some(password) => {
                glib::spawn_future_local(async move {
                    if app.sign_in(password).await.is_ok() {
                        let ready = format!("Connected to your server. Its secrets are in the vault “{name}”.");
                        setup::finish(&app, &ready, None).await;
                    } else {
                        app.show_start(false);
                        app.toast("Connected. Sign in to open your vaults.");
                    }
                });
            }
            None => {
                app.reload();
                app.toast(&format!("Connected to {name}"));
            }
        }
    }
}

/// The address without the code of a pairing link.
fn server_of(address: &str) -> String {
    address.split("/#").next().unwrap_or(address).to_owned()
}

fn hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname").map_or_else(|_| String::new(), |name| name.trim().to_owned())
}

pub fn show(app: &Rc<App>) {
    open(app, true);
}

/// A first run that paired and did not finish returns to the password.
pub fn resume(app: &Rc<App>) {
    open(app, false);
}

/// A server that paired and has no vault here yet goes on from there, for its link is spent.
fn open(app: &Rc<App>, is_asked: bool) {
    let app = Rc::clone(app);
    glib::spawn_future_local(async move {
        let is_signed_in = app.is_signed_in();
        let unfinished = match daemon::send(Request::Unfinished).await {
            Ok(Reply::Unfinished(addresses)) => addresses.into_iter().next(),
            _ => None,
        };
        let flow = Flow::new(&app);
        match unfinished {
            Some((address, computer)) => {
                flow.typed.borrow_mut().computer.clone_from(&computer);
                flow.paired.replace(Some((address.clone(), computer.clone())));
                let address = Secret::new(address);
                let pair = Request::Pair { address: address.clone(), computer: computer.clone(), password: app.password() };
                match daemon::send(pair).await {
                    Ok(Reply::Need(need)) => flow.password(need, address, computer),
                    Err(error) => flow.address(false, &kit::sentence(&error.message)),
                    Ok(_) => flow.address(false, ""),
                }
            }
            None if is_asked => flow.address(false, ""),
            None => return,
        }
        if app.is_signed_in() == is_signed_in && app.window.visible_dialog().is_none() {
            flow.dialog.present(Some(&app.window));
        }
    });
}

/// The server vault's password changed elsewhere.
pub fn new_password(app: &Rc<App>, name: &str) {
    let flow = Flow::new(app);
    flow.dialog.set_title("New vault password");
    let password = app.password_box();
    let field = kit::field(&kit::label("New master password of the vault", "fl"), &password);
    let hint = format!("Someone changed the password of “{name}”. Enter the new one to open it.");
    let step = flow.step("Password changed", &hint, &[field.upcast_ref()], None, "Open vault");
    let busy = setup::busy_form(&flow.dialog, &step.form);
    let (this, input, name) = (flow.clone(), password.clone(), name.to_owned());
    flow.on_click(&step.next.clone(), move || {
        if input.text().is_empty() {
            return kit::show_problem(&step.problem, "Enter the new password.");
        }
        let request = Request::Refresh { name: name.clone(), password: this.app.password(), server_password: Some(kit::text(&input)) };
        let name = name.clone();
        let request = async move {
            match daemon::send(request).await? {
                Reply::SyncStatus(states) => match states.values().find(|state| **state != SyncState::Current) {
                    None => Ok(Reply::Done),
                    Some(SyncState::NewPassword) => Err(Error::needs_fix("that password does not open the vault")),
                    Some(state) => Err(Error::needs_fix(kit::state_note(*state).unwrap_or_default())),
                },
                reply => Ok(reply),
            }
        };
        this.submit(&step, &busy, "Opening the vault…", request, move |flow, _| {
            flow.dialog.force_close();
            flow.app.reload();
            flow.app.toast(&format!("Opened {name}"));
        });
    });
    flow.dialog.present(Some(&app.window));
    password.grab_focus();
}
