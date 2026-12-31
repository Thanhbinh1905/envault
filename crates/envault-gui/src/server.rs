//! The settings page of one server vault.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use adw::prelude::*;
use envault::ipc::{Reply, Request, Secret, Server, SyncState};
use gtk::glib;

use crate::{app::App, connect, kit, setup};

pub struct Page {
    app: Rc<App>,
    page: gtk::ScrolledWindow,
    name: RefCell<String>,
    /// Drops the answer for a page that is gone.
    shown: Cell<u64>,
}

impl Page {
    pub fn new(app: &Rc<App>) -> Rc<Self> {
        let page = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).build();
        Rc::new(Self { app: Rc::clone(app), page, name: RefCell::default(), shown: Cell::default() })
    }

    pub fn widget(&self) -> &gtk::ScrolledWindow {
        &self.page
    }

    pub fn name(&self) -> String {
        self.name.borrow().clone()
    }

    pub fn show(self: &Rc<Self>, name: &str) {
        if *self.name.borrow() != name {
            self.page.set_child(Some(&kit::class(kit::column(0, &[kit::label("Asking the server…", "dim").upcast_ref()]), "setp")));
        }
        self.name.replace(name.to_owned());
        let shown = self.shown.get() + 1;
        self.shown.set(shown);
        let (this, name) = (Rc::clone(self), name.to_owned());
        glib::spawn_future_local(async move {
            let request = Request::Server { name: name.clone() };
            let reply = this.app.send(|_| request).await;
            if this.shown.get() != shown {
                return;
            }
            match reply {
                Ok(Reply::Server(server)) => this.render(&name, &server),
                Ok(_) => this.render_problem(&name, "envault couldn’t read this vault’s settings."),
                Err(error) => this.render_problem(&name, &kit::sentence(&error.message)),
            }
        });
    }

    /// Redraws after a slow action, unless another vault's page is open by now.
    fn refresh(self: &Rc<Self>, name: &str) {
        if *self.name.borrow() == name {
            self.show(name);
        }
    }

    fn render_problem(self: &Rc<Self>, name: &str, problem: &str) {
        let rows = kit::class(kit::column(0, &[]), "setp");
        add_row(&rows, true, &[&kit::wrapped(problem, "errt")], None);
        add_row(&rows, false, &[&kit::label("Disconnect", "")], Some(&self.disconnect_button(name, None)));
        self.page.set_child(Some(&rows));
    }

    fn render(self: &Rc<Self>, name: &str, server: &Server) {
        let state = self.app.vaults().into_iter().find(|(vault, _)| vault == name).map_or(SyncState::Offline, |(_, state)| state);
        let rows = kit::class(kit::column(0, &[]), "setp");

        let status = kit::label(kit::state_text(state), if state == SyncState::Current { "okw" } else { "errt" });
        let mut texts = vec![kit::label("Status", ""), status];
        texts.extend(kit::state_note(state).map(|note| kit::wrapped(note, "dim caption")));
        let action = match state {
            SyncState::NewPassword => {
                let button = kit::button("Enter password", "ghost");
                let (app, name) = (Rc::clone(&self.app), name.to_owned());
                button.connect_clicked(move |_| connect::new_password(&app, &name));
                button
            }
            SyncState::Removed => {
                let button = kit::button("Connect again", "ghost");
                let app = Rc::clone(&self.app);
                button.connect_clicked(move |_| connect::show(&app));
                button
            }
            _ => self.check_button(name),
        };
        add_row(&rows, true, &texts.iter().collect::<Vec<_>>(), Some(&action));

        let address = kit::wrapped(&server.address, "mono dim");
        address.set_selectable(true);
        address.set_can_focus(false);
        add_row(&rows, false, &[&kit::label("Server", ""), &address], None);

        if !server.is_https {
            let note = "Computers with an SSH key for this server can connect. Add and remove keys on the server.";
            add_row(&rows, false, &[&kit::label("Computers", ""), &kit::wrapped(note, "dim caption")], None);
        } else if let Some(computers) = &server.computers {
            let add = kit::button("Add a computer", "ghost");
            let (this, vault) = (Rc::downgrade(self), name.to_owned());
            add.connect_clicked(move |button| {
                if let Some(this) = this.upgrade() {
                    this.add_computer(&vault, button);
                }
            });
            add_row(&rows, false, &[&kit::label("Computers", "")], Some(&add));
            for computer in computers {
                let label = kit::wrapped(computer, "mono");
                if Some(computer) == server.computer.as_ref() {
                    add_row(&rows, false, &[&label, &kit::label("This computer", "dim caption")], None);
                    continue;
                }
                let remove = kit::button("Remove", "ghost");
                kit::set_name(&remove, &format!("Remove {computer}"));
                let (this, vault, computer) = (Rc::downgrade(self), name.to_owned(), computer.clone());
                remove.connect_clicked(move |_| {
                    if let Some(this) = this.upgrade() {
                        this.ask_remove(&vault, &computer);
                    }
                });
                add_row(&rows, false, &[&label], Some(&remove));
            }
        } else {
            let note = if state == SyncState::Removed {
                "Connect this computer again to see the others."
            } else {
                "The server didn’t answer, so its computers can’t be listed."
            };
            add_row(&rows, false, &[&kit::label("Computers", ""), &kit::wrapped(note, "dim caption")], None);
        }

        let only = server.computers.as_ref().is_some_and(|all| all.len() == 1);
        let detail = kit::wrapped("Removes this computer’s copy. The server keeps the vault.", "dim caption");
        add_row(&rows, false, &[&kit::label("Disconnect", ""), &detail], Some(&self.disconnect_button(name, Some(only))));
        self.page.set_child(Some(&rows));
    }

    fn check_button(self: &Rc<Self>, name: &str) -> gtk::Button {
        let button = kit::button("Check now", "ghost");
        let (this, name) = (Rc::downgrade(self), name.to_owned());
        button.connect_clicked(move |button| {
            let Some(this) = this.upgrade() else { return };
            button.set_sensitive(false);
            button.set_label("Checking…");
            let name = name.clone();
            glib::spawn_future_local(async move {
                let request = Request::Refresh { name: name.clone(), password: None, server_password: None };
                if let Err(error) = this.app.send(|_| request).await {
                    this.app.toast(&kit::sentence(&error.message));
                }
                this.app.reload();
                this.refresh(&name);
            });
        });
        button
    }

    fn add_computer(self: &Rc<Self>, name: &str, button: &gtk::Button) {
        button.set_sensitive(false);
        let (this, name, button) = (Rc::clone(self), name.to_owned(), button.clone());
        glib::spawn_future_local(async move {
            let reply = this.app.send(|password| Request::AddComputer { name, password }).await;
            button.set_sensitive(true);
            match reply {
                Ok(Reply::Link(link)) => this.show_link(link),
                Ok(_) => this.app.toast("envault couldn’t make a link."),
                Err(error) => this.app.toast(&kit::sentence(&error.message)),
            }
        });
    }

    fn show_link(self: &Rc<Self>, link: Secret) {
        let dialog = adw::Dialog::builder().title("Add a computer").build();
        let hint = "Within 10 minutes, choose Connect to my server on the other computer and paste this link. It works once.";
        let text = kit::wrapped(&link, "mono");
        text.set_selectable(true);
        text.set_can_focus(false);
        let close = kit::button("Close", "ghost");
        setup::close_on_click(&close, &dialog);
        let copy = kit::button("Copy link", "primary");
        let app = Rc::clone(&self.app);
        let sheet = dialog.downgrade();
        copy.connect_clicked(move |_| {
            if let Some(sheet) = sheet.upgrade() {
                sheet.force_close();
            }
            app.copy(&link);
        });
        let actions = kit::row(8, &[kit::spacer().upcast_ref(), close.upcast_ref(), copy.upcast_ref()]);
        let parts = [kit::wrapped("Add a computer", "sh").upcast(), kit::wrapped(hint, "dim").upcast(), text.upcast::<gtk::Widget>(), actions.upcast()];
        let form = kit::column(16, &parts.iter().collect::<Vec<_>>());
        kit::fill_dialog(&dialog, &form);
        dialog.set_default_widget(Some(&copy));
        // The computer that used the link shows once this one closes.
        let this = Rc::clone(self);
        dialog.connect_closed(move |_| this.show(&this.name()));
        dialog.present(Some(&self.app.window));
        copy.grab_focus();
    }

    fn ask_remove(self: &Rc<Self>, name: &str, computer: &str) {
        let body = format!("It can no longer sync or change “{name}”. The copy on it stays, and the vault password still opens that copy.");
        let alert = kit::alert(&format!("Remove {computer}?"), &body, "Remove");
        alert.set_response_appearance("ok", adw::ResponseAppearance::Destructive);
        let (this, name, computer) = (Rc::clone(self), name.to_owned(), computer.to_owned());
        alert.connect_response(Some("ok"), move |_, _| {
            let (this, name, computer) = (Rc::clone(&this), name.clone(), computer.clone());
            glib::spawn_future_local(async move {
                let message = format!("Removed {computer}");
                let request = |password| Request::RemoveComputer { name: name.clone(), computer, password };
                match this.app.send(request).await {
                    Ok(_) => this.app.toast(&message),
                    Err(error) => this.app.toast(&kit::sentence(&error.message)),
                }
                this.refresh(&name);
            });
        });
        alert.present(Some(&self.app.window));
    }

    /// `is_only` is `None` when the server's computers are unknown.
    fn disconnect_button(self: &Rc<Self>, name: &str, is_only: Option<bool>) -> gtk::Button {
        let button = kit::button("Disconnect…", "ghost");
        let (this, name) = (Rc::downgrade(self), name.to_owned());
        button.connect_clicked(move |_| {
            let Some(this) = this.upgrade() else { return };
            let mut body =
                format!("The secrets of “{name}” leave this computer, and commands that use them stop working here. The server keeps the vault.");
            if is_only == Some(true) {
                body.push_str(" This is the only computer on the server. To connect again you need a link from another computer, so add one first.");
            }
            let alert = kit::alert(&format!("Disconnect {name}?"), &body, "Disconnect");
            alert.set_response_appearance("ok", adw::ResponseAppearance::Destructive);
            let name = name.clone();
            let window = this.app.window.clone();
            alert.connect_response(Some("ok"), move |_, _| {
                let (this, name) = (Rc::clone(&this), name.clone());
                glib::spawn_future_local(async move {
                    let request = |password| Request::Disconnect { name: name.clone(), password };
                    match this.app.send(request).await {
                        Ok(_) => this.app.toast(&format!("Disconnected {name}")),
                        Err(error) => this.app.toast(&kit::sentence(&error.message)),
                    }
                    this.app.reload();
                });
            });
            alert.present(Some(&window));
        });
        button
    }
}

/// A row of a settings page: texts on the left, one control on the right.
fn add_row(rows: &gtk::Box, is_first: bool, texts: &[&gtk::Label], control: Option<&gtk::Button>) {
    let detail = kit::column(3, &[]);
    for text in texts {
        detail.append(*text);
    }
    detail.set_hexpand(true);
    detail.set_valign(gtk::Align::Center);
    // Three lines fill the row, and would touch its borders.
    detail.set_margin_top(9);
    detail.set_margin_bottom(9);
    let row = kit::row(12, &[detail.upcast_ref()]);
    if let Some(control) = control {
        control.set_valign(gtk::Align::Center);
        control.update_relation(&[gtk::accessible::Relation::DescribedBy(&[texts[0].upcast_ref()])]);
        row.append(control);
    }
    rows.append(&kit::class(row, if is_first { "set first" } else { "set" }));
}
