//! The screen of a login, SSH key or note: its record and the secrets that are its fields.

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use adw::prelude::*;
use envault::{
    error::{Error, Result},
    ipc::{Reply, Request, Secret},
    vault::{self, ItemChange, ItemType},
};
use gtk::glib;

use crate::{
    app::{App, Edit, Editor},
    kit, window,
};

pub const KINDS: [ItemType; 3] = [ItemType::Login, ItemType::SshKey, ItemType::Note];

/// The first inputs of every form. The secrets of the item follow them.
const TITLE: usize = 0;
const NAME: usize = 1;
const SITES: usize = 2;
const FIELDS: usize = 3;

#[derive(Clone, Copy, PartialEq)]
enum Shape {
    Plain,
    Hidden,
    Generated,
    Text,
}

fn fields(kind: ItemType) -> &'static [(&'static str, &'static str, Shape)] {
    match kind {
        ItemType::Login => &[("USERNAME", "Username", Shape::Plain), ("PASSWORD", "Password", Shape::Generated), ("TOTP", "TOTP key", Shape::Hidden)],
        ItemType::SshKey => {
            &[("PRIVATE_KEY", "Private key", Shape::Text), ("PUBLIC_KEY", "Public key", Shape::Plain), ("PASSPHRASE", "Passphrase", Shape::Generated)]
        }
        ItemType::Note => &[("NOTE", "Note", Shape::Text)],
    }
}

pub fn kind_text(kind: ItemType) -> &'static str {
    match kind {
        ItemType::Login => "Login",
        ItemType::SshKey => "SSH key",
        ItemType::Note => "Note",
    }
}

/// The kind inside a sentence.
pub fn noun(kind: ItemType) -> &'static str {
    match kind {
        ItemType::Login => "login",
        ItemType::SshKey => "SSH key",
        ItemType::Note => "note",
    }
}

pub fn a_noun(kind: ItemType) -> String {
    format!("{} {}", if kind == ItemType::SshKey { "an" } else { "a" }, noun(kind))
}

/// What the User typed and did not save.
#[derive(Clone)]
pub struct Draft {
    /// `None` is a new item.
    prefix: Option<String>,
    kind: ItemType,
    saved: Vec<Secret>,
    typed: Vec<Secret>,
    store: u32,
}

impl Draft {
    pub fn title(&self) -> String {
        self.prefix.clone().unwrap_or_else(|| format!("a new {}", noun(self.kind)))
    }
}

enum Input {
    Line(gtk::Editable),
    Text(gtk::TextBuffer),
}

impl Input {
    fn text(&self) -> Secret {
        match self {
            Self::Line(entry) => kit::text(entry),
            Self::Text(buffer) => Secret::new(buffer.text(&buffer.start_iter(), &buffer.end_iter(), true).into()),
        }
    }

    fn set(&self, text: &str) {
        match self {
            Self::Line(entry) => entry.set_text(text),
            Self::Text(buffer) => buffer.set_text(text),
        }
    }
}

pub struct Form {
    app: Rc<App>,
    dialog: adw::Dialog,
    kind: ItemType,
    /// Set once the record is stored.
    prefix: RefCell<Option<String>>,
    inputs: Vec<Input>,
    /// The password check of every field of the item.
    check: gtk::CheckButton,
    store: gtk::DropDown,
    store_before_name: Cell<Option<u32>>,
    vaults: Vec<String>,
    /// The inputs and the check as the vault holds them.
    saved: RefCell<Vec<Secret>>,
    controls: gtk::Box,
    problem: gtk::Label,
    close: gtk::Button,
    save: gtk::Button,
    busy: kit::Busy,
    is_busy: Cell<bool>,
}

pub fn add(app: &Rc<App>, kind: ItemType) {
    Form::open(app, None, kind);
}

pub fn show(app: &Rc<App>, prefix: &str) {
    let Some(kind) = app.main().and_then(|main| main.item(prefix)).map(|item| item.kind) else { return };
    let form = Form::open(app, Some(prefix), kind);
    form.load(None);
}

pub fn resume(app: &Rc<App>, draft: Draft) {
    let form = Form::open(app, draft.prefix.as_deref(), draft.kind);
    form.store.set_selected(draft.store);
    if draft.prefix.is_some() {
        form.load(Some(draft));
    } else {
        form.apply(&draft);
    }
}

impl Form {
    fn open(app: &Rc<App>, prefix: Option<&str>, kind: ItemType) -> Rc<Self> {
        let item = app.main().and_then(|main| main.item(prefix?));
        let vaults: Vec<_> = app.vaults().into_iter().map(|(name, _)| name).collect();
        let places: Vec<_> = std::iter::once("This computer").chain(vaults.iter().map(String::as_str)).collect();
        let is_new = prefix.is_none();
        let title = prefix.map_or_else(|| format!("Add {}", a_noun(kind)), str::to_owned);
        let controls = kit::column(10, &[]);
        let mut inputs = Vec::new();

        let heading = if is_new {
            kit::label(&title, "sh")
        } else {
            let kind = kit::label(kind_text(kind), "path");
            controls.append(&kind);
            kit::wrapped(&title, "nm mono")
        };
        controls.append(&heading);
        let entry = |text: &str, hint: &str| {
            let entry = gtk::Entry::builder().placeholder_text(hint).activates_default(true).hexpand(true).build();
            entry.set_text(text);
            entry
        };
        let name = entry(prefix.unwrap_or_default(), "acme/shop");
        let title_entry = entry(item.as_ref().map_or("", |item| &item.title), "");
        let sites = entry(&item.as_ref().map_or_else(String::new, |item| item.sites.join(" ")), "https://shop.example.com");
        let store = gtk::DropDown::from_strings(&places);
        controls.append(&kit::field(&kit::label("Title", "fl"), &title_entry));
        if is_new {
            controls.append(&kit::field(&kit::label("Name", "fl"), &name));
            if !vaults.is_empty() {
                controls.append(&kit::field(&kit::label("Store in", "fl"), &store));
            }
        }
        if kind == ItemType::Login {
            controls.append(&kit::field(&kit::label("Websites, separated by spaces", "fl"), &sites));
        }
        for entry in [&title_entry, &name, &sites] {
            inputs.push(Input::Line(entry.clone().upcast()));
        }

        for (field, text, shape) in fields(kind) {
            let label = kit::label(text, "fl");
            let line = kit::row(2, &[]);
            let input = if *shape == Shape::Text {
                let view = gtk::TextView::builder().monospace(true).accepts_tab(false).wrap_mode(gtk::WrapMode::WordChar).hexpand(true).build();
                view.update_relation(&[gtk::accessible::Relation::LabelledBy(&[label.upcast_ref()])]);
                label.set_mnemonic_widget(Some(&view));
                let scroller = gtk::ScrolledWindow::builder().min_content_height(96).max_content_height(200).propagate_natural_height(true);
                let scroller = kit::class(scroller.child(&view).hexpand(true).build(), "text");
                line.append(&scroller);
                // A key is as secret as a password, so a stored one shows only on demand.
                let is_stored = prefix.is_some_and(|prefix| app.main().is_some_and(|main| main.has(&format!("{prefix}/{field}"))));
                if *text == "Private key" && is_stored {
                    scroller.set_visible(false);
                    let reveal = kit::button("Show private key", "ghost");
                    let (shown, view) = (scroller.clone(), view.clone());
                    reveal.connect_clicked(move |button| {
                        button.set_visible(false);
                        shown.set_visible(true);
                        view.grab_focus();
                    });
                    line.append(&reveal);
                }
                controls.append(&kit::column(5, &[label.upcast_ref(), line.upcast_ref()]));
                app.guard_value(&view);
                Input::Text(view.buffer())
            } else {
                let input: gtk::Widget = match shape {
                    Shape::Plain => entry("", "").upcast(),
                    _ => kit::password().upcast(),
                };
                let editable = input.clone().dynamic_cast::<gtk::Editable>().expect("an entry is editable");
                let field = kit::field(&label, &input);
                field.remove(&input);
                line.append(&input);
                app.guard_value(&input);
                if *shape == Shape::Generated {
                    line.append(&kit::generate_button(&editable, text));
                }
                field.append(&line);
                controls.append(&field);
                Input::Line(editable)
            };
            if !is_new {
                let copy = kit::icon_button("edit-copy", &format!("Copy the {}", text.to_lowercase()));
                let source: glib::Object = match &input {
                    Input::Line(entry) => entry.clone().upcast(),
                    Input::Text(buffer) => buffer.clone().upcast(),
                };
                source.bind_property("text", &copy, "sensitive").transform_to(|_, text: String| Some(!text.is_empty())).sync_create().build();
                let app = Rc::clone(app);
                copy.connect_clicked(move |_| app.copy(&Secret::new(source.property("text"))));
                line.append(&copy);
            }
            inputs.push(input);
        }

        let check = kit::check();
        controls.append(&check);
        let form = Rc::new(Self {
            app: Rc::clone(app),
            dialog: adw::Dialog::builder().title(&title).build(),
            kind,
            prefix: RefCell::new(prefix.map(str::to_owned)),
            inputs,
            check,
            store,
            store_before_name: Cell::new(None),
            vaults,
            saved: RefCell::default(),
            controls,
            problem: kit::problem(),
            close: kit::button(if is_new { "Cancel" } else { "Close" }, "ghost"),
            save: kit::button(if is_new { "Add" } else { "Save" }, "primary"),
            busy: kit::Busy::new(),
            is_busy: Cell::new(false),
        });
        form.saved.replace(form.snapshot());
        let foot = kit::row(8, &[]);
        if !is_new {
            let delete = kit::button(&format!("Delete {}", noun(kind)), "del");
            let this = Rc::downgrade(&form);
            delete.connect_clicked(move |_| {
                if let Some(this) = this.upgrade() {
                    this.ask_delete();
                }
            });
            foot.append(&delete);
        }
        for part in [kit::spacer().upcast_ref::<gtk::Widget>(), form.close.upcast_ref(), form.save.upcast_ref()] {
            foot.append(part);
        }
        // A long problem wraps in the width of the dialog and does not widen it.
        form.problem.set_max_width_chars(40);
        form.busy.controls(&form.controls);
        kit::fill_dialog(&form.dialog, &kit::column(12, &[form.busy.widget.upcast_ref(), form.controls.upcast_ref()]));
        // The buttons stay in view while the fields scroll.
        if let Some(view) = form.dialog.child().and_downcast::<adw::ToolbarView>() {
            view.add_bottom_bar(&kit::class(kit::column(8, &[form.problem.upcast_ref(), foot.upcast_ref()]), "foot"));
        }
        form.dialog.set_default_widget(Some(&form.save));
        form.connect();
        form.dialog.present(Some(&app.window));
        app.dialog.replace(Some(Rc::clone(&form) as Rc<dyn Editor>));
        if is_new {
            title_entry.grab_focus();
        }
        form.update();
        form
    }

    fn connect(self: &Rc<Self>) {
        for input in &self.inputs {
            let this = Rc::downgrade(self);
            let changed = move || {
                if let Some(this) = this.upgrade() {
                    kit::show_problem(&this.problem, "");
                    if let Input::Line(name) = &this.inputs[NAME] {
                        name.remove_css_class("err");
                    }
                    this.update();
                }
            };
            match input {
                Input::Line(entry) => {
                    entry.connect_changed(move |_| changed());
                }
                Input::Text(buffer) => {
                    buffer.connect_changed(move |_| changed());
                }
            }
        }
        let this = Rc::downgrade(self);
        self.check.connect_toggled(move |check| {
            check.set_inconsistent(false);
            if let Some(this) = this.upgrade() {
                this.update();
            }
        });
        if let Input::Line(name) = &self.inputs[NAME] {
            let this = Rc::downgrade(self);
            name.connect_changed(move |name| {
                if let Some(this) = this.upgrade() {
                    kit::follow_vault(&name.text(), &this.store, &this.vaults, &this.store_before_name);
                }
            });
        }
        let this = Rc::downgrade(self);
        self.close.connect_clicked(move |_| {
            let Some(this) = this.upgrade() else { return };
            // "Discard" on a stored item says what it does, so it does not ask.
            if this.prefix.borrow().is_some() && this.is_changed() && !this.is_busy.get() {
                this.dialog.force_close();
            } else {
                this.dialog.close();
            }
        });
        let this = Rc::downgrade(self);
        self.dialog.connect_close_attempt(move |_| {
            let Some(this) = this.upgrade() else { return };
            if this.is_busy.get() {
                return;
            }
            let alert = kit::alert("Discard the changes?", "What you typed is not in the vault yet.", "Discard");
            alert.set_response_label("cancel", "Keep editing");
            alert.set_response_appearance("ok", adw::ResponseAppearance::Destructive);
            let dialog = this.dialog.clone();
            alert.connect_response(Some("ok"), move |_, _| dialog.force_close());
            alert.present(Some(&this.dialog));
        });
        let this = Rc::downgrade(self);
        self.save.connect_clicked(move |_| {
            let Some(this) = this.upgrade() else { return };
            let emptied = this.emptied();
            if emptied.is_empty() {
                return this.check_sites();
            }
            let body = format!("Saving deletes: {}. Commands that name a deleted field will fail. There is no undo.", emptied.join(", "));
            let alert = kit::alert("Delete what you emptied?", &body, "Save and delete");
            alert.set_response_appearance("ok", adw::ResponseAppearance::Destructive);
            let form = Rc::clone(&this);
            alert.connect_response(Some("ok"), move |_, _| Rc::clone(&form).check_sites());
            alert.present(Some(&this.dialog));
        });
        let this = Rc::downgrade(self);
        self.dialog.connect_closed(move |_| {
            let Some(this) = this.upgrade() else { return };
            this.app.closed_editor(Rc::as_ptr(&this).cast());
        });
    }

    /// The fields that a save would delete. A save that empties all of them is refused instead.
    fn emptied(&self) -> Vec<&'static str> {
        let (saved, typed) = (self.saved.borrow(), self.snapshot());
        if typed[FIELDS..self.inputs.len()].iter().all(|value| value.is_empty()) {
            return Vec::new();
        }
        let fields = fields(self.kind).iter().enumerate();
        fields.filter(|(at, _)| !saved[FIELDS + at].is_empty() && typed[FIELDS + at].is_empty()).map(|(_, (_, text, _))| *text).collect()
    }

    fn check_sites(self: Rc<Self>) {
        let is_login_moved = self.kind == ItemType::Login && self.prefix.borrow().is_some() && self.saved.borrow()[SITES] != self.snapshot()[SITES];
        if is_login_moved {
            // The websites decide where a login may be filled.
            let form = Rc::clone(&self);
            self.app.confirm("Changing the websites of a login needs your master password.", move || Rc::clone(&form).submit());
        } else {
            self.submit();
        }
    }

    fn snapshot(&self) -> Vec<Secret> {
        let mut texts: Vec<_> = self.inputs.iter().map(Input::text).collect();
        let check = if self.check.is_inconsistent() {
            "mixed"
        } else if self.check.is_active() {
            "checked"
        } else {
            ""
        };
        texts.push(Secret::new(check.into()));
        texts
    }

    fn is_changed(&self) -> bool {
        *self.saved.borrow() != self.snapshot()
    }

    fn update(&self) {
        let is_changed = self.is_changed();
        self.dialog.set_can_close(!is_changed && !self.is_busy.get());
        self.save.set_sensitive(is_changed && !self.is_busy.get() && self.controls.get_sensitive());
        self.close.set_sensitive(!self.is_busy.get());
        // The vault keeps the mark on the fields, so a stored item without any has nowhere to keep it.
        let is_bare = self.prefix.borrow().is_some() && self.inputs[FIELDS..].iter().all(|input| input.text().is_empty());
        self.check.set_sensitive(!is_bare);
        if self.prefix.borrow().is_some() {
            self.close.set_label(if is_changed { "Discard" } else { "Close" });
        }
    }

    /// Puts what the User had typed over what the vault holds.
    fn apply(&self, draft: &Draft) {
        for (at, input) in self.inputs.iter().enumerate() {
            if draft.typed[at] != draft.saved[at] {
                input.set(&draft.typed[at]);
            }
        }
        let at = self.inputs.len();
        if draft.typed[at] != draft.saved[at] {
            self.check.set_active(draft.typed[at].as_str() == "checked");
            self.check.set_inconsistent(draft.typed[at].as_str() == "mixed");
        }
        self.update();
    }

    fn load(self: &Rc<Self>, draft: Option<Draft>) {
        self.controls.set_sensitive(false);
        let this = Rc::clone(self);
        glib::spawn_future_local(async move {
            let prefix = this.prefix.borrow().clone().unwrap_or_default();
            let Some(main) = this.app.main() else { return };
            let mut failed = None;
            let mut marks = Vec::new();
            for (at, (field, ..)) in fields(this.kind).iter().enumerate() {
                let path = format!("{prefix}/{field}");
                if !main.has(&path) {
                    continue;
                }
                match window::value(&this.app, &path).await {
                    Ok(value) => this.inputs[FIELDS + at].set(&value),
                    Err(error) => failed = Some(error),
                }
                marks.push(main.reprompt(&path));
            }
            // The box is mixed when only some fields ask, and ticking it then marks all of them.
            this.check.set_active(!marks.is_empty() && !marks.contains(&false));
            this.check.set_inconsistent(marks.contains(&true) && marks.contains(&false));
            this.saved.replace(this.snapshot());
            // Saving a form that lacks a field could lose it, so then it stays off.
            this.controls.set_sensitive(failed.is_none());
            match draft {
                Some(draft) => this.apply(&draft),
                None => this.update(),
            }
            match failed {
                Some(error) => this.fail(&error),
                None => {
                    this.close.grab_focus();
                }
            }
        });
    }

    fn fail(&self, error: &Error) {
        kit::show_problem(&self.problem, &kit::sentence(&error.message));
        let is_name = ["Enter a name", "A name takes", "already holds secrets"].iter().any(|text| error.message.contains(text));
        if is_name
            && self.prefix.borrow().is_none()
            && let Input::Line(name) = &self.inputs[NAME]
        {
            name.add_css_class("err");
            name.grab_focus();
        } else {
            self.close.grab_focus();
        }
    }

    fn submit(self: Rc<Self>) {
        if self.is_busy.replace(true) {
            return;
        }
        kit::show_problem(&self.problem, "");
        self.update();
        glib::spawn_future_local(async move {
            let result = self.busy.run("Saving…", self.store_item()).await;
            self.is_busy.set(false);
            self.update();
            // A save that stopped halfway has stored some of it.
            self.app.reload();
            match result {
                Ok(prefix) => {
                    self.dialog.force_close();
                    self.app.toast(&format!("Saved {prefix}"));
                }
                Err(error) => self.fail(&error),
            }
        });
    }

    async fn store_item(&self) -> Result<String> {
        let typed = self.snapshot();
        let stored = self.prefix.borrow().clone();
        let prefix = match &stored {
            Some(prefix) => prefix.clone(),
            None => {
                let name = typed[NAME].trim().trim_end_matches('/').to_owned();
                if name.is_empty() {
                    return Err(Error::needs_fix("Enter a name, such as shop or acme/prod"));
                }
                if vault::check_prefix(&name).is_err() {
                    return Err(Error::needs_fix(
                        "A name takes letters, digits, dots, hyphens and underscores, with / between parts, such as acme/my-wifi",
                    ));
                }
                let vault = (self.store.selected() as usize).checked_sub(1).and_then(|at| self.vaults.get(at));
                match vault {
                    Some(vault) if !name.starts_with(&format!("{vault}/")) => format!("{vault}/{name}"),
                    _ => name,
                }
            }
        };
        // A stored record without secrets can change its title and websites.
        let is_emptied = |values: &[Secret]| values[FIELDS..self.inputs.len()].iter().all(|value| value.is_empty());
        if is_emptied(&typed) && (stored.is_none() || !is_emptied(&self.saved.borrow())) {
            return Err(Error::needs_fix(format!("Fill in at least one field of the {}", noun(self.kind))));
        }
        if stored.is_none() && self.app.main().is_some_and(|main| main.holds(&prefix)) {
            return Err(Error::needs_fix(format!("{prefix} already holds secrets. Open it in the list, or choose another name")));
        }
        let changed = |at: usize| typed[at] != self.saved.borrow()[at];
        if stored.is_none() || changed(TITLE) || changed(SITES) {
            // Untouched websites stay as stored, so a title edit cannot rewrite them.
            let sites = (stored.is_none() || changed(SITES)).then(|| typed[SITES].split_whitespace().map(str::to_owned).collect());
            let change = ItemChange { kind: Some(self.kind), title: Some(typed[TITLE].trim().to_owned()), sites };
            self.app.send(|password| Request::SaveItem { prefix: prefix.clone(), change, password }).await?;
            // A retry after a failed field saves into this item.
            self.prefix.replace(Some(prefix.clone()));
            let mut saved = self.saved.borrow_mut();
            (saved[TITLE], saved[SITES]) = (typed[TITLE].clone(), typed[SITES].clone());
            if let Input::Line(name) = &self.inputs[NAME]
                && let Some(name) = name.dynamic_cast_ref::<gtk::Widget>()
            {
                name.set_sensitive(false);
            }
            self.store.set_sensitive(false);
        }
        let check = self.inputs.len();
        let (is_checked, is_marked) = (self.check.is_active(), changed(check));
        for (at, (field, ..)) in fields(self.kind).iter().enumerate() {
            let at = FIELDS + at;
            let name = format!("{prefix}/{field}");
            let is_new = self.saved.borrow()[at].is_empty();
            let value = changed(at).then(|| typed[at].clone());
            let save = |password| {
                let reprompt = (is_new || is_marked).then_some(is_checked);
                Request::Save { name: name.clone(), value: value.clone(), mode: None, reprompt, password, new_password: None }
            };
            let reply = match (is_new, typed[at].is_empty()) {
                (true, true) => continue,
                (false, true) => self.app.send(|password| Request::Remove { name: name.clone(), password }).await?,
                (true, false) => self.app.store_new(save).await?,
                (false, false) if value.is_some() || is_marked => self.app.send(save).await?,
                (false, false) => continue,
            };
            if !matches!(reply, Reply::Done | Reply::Replaced) {
                return Err(Error::needs_fix(format!("{name} already exists. Open it in the list to change it")));
            }
            let mut saved = self.saved.borrow_mut();
            saved[at] = typed[at].clone();
            // A save that stops here leaves the fields with different marks, so a retry marks all.
            if is_marked {
                saved[check] = Secret::new("mixed".into());
            }
        }
        Ok(prefix)
    }

    fn ask_delete(self: &Rc<Self>) {
        let prefix = self.prefix.borrow().clone().unwrap_or_default();
        let body = "Its fields are deleted. Commands that name them will fail. There is no undo.";
        let response = format!("Delete {}", noun(self.kind));
        let alert = kit::alert(&format!("Delete {prefix}?"), body, &response);
        alert.set_response_appearance("ok", adw::ResponseAppearance::Destructive);
        let this = Rc::clone(self);
        alert.connect_response(Some("ok"), move |_, _| {
            if this.is_busy.replace(true) {
                return;
            }
            this.update();
            let (this, prefix) = (Rc::clone(&this), prefix.clone());
            glib::spawn_future_local(async move {
                let remove = async {
                    for (field, ..) in fields(this.kind) {
                        let name = format!("{prefix}/{field}");
                        if this.app.main().is_some_and(|main| main.has(&name)) {
                            this.app.send(|password| Request::Remove { name, password }).await?;
                        }
                    }
                    this.app.send(|password| Request::RemoveItem { prefix: prefix.clone(), password }).await
                };
                let result = this.busy.run("Deleting…", remove).await;
                this.is_busy.set(false);
                this.update();
                this.app.reload();
                match result {
                    Ok(_) => {
                        this.dialog.force_close();
                        this.app.toast(&format!("Deleted {prefix}"));
                    }
                    Err(error) => this.fail(&error),
                }
            });
        });
        alert.present(Some(&self.dialog));
    }
}

impl Editor for Form {
    fn unsaved(&self) -> Option<Edit> {
        self.is_changed().then(|| {
            Edit::Item(Draft {
                prefix: self.prefix.borrow().clone(),
                kind: self.kind,
                saved: self.saved.borrow().clone(),
                typed: self.snapshot(),
                store: self.store.selected(),
            })
        })
    }
}
