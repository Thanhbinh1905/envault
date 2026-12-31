//! Small widgets with the look of envault.

use std::cell::Cell;

use adw::prelude::*;
use envault::{
    error,
    error::Error,
    files,
    ipc::{Secret, SyncState},
    vault::{self, Mode},
};
use gtk::{gdk, glib, pango};

/// The exit code of envault for a wrong password.
pub const REFUSED: u8 = 77;

const STYLE: &str = include_str!("../data/style.css");
const DARK: &str = include_str!("../data/dark.css");
const LIGHT: &str = include_str!("../data/light.css");
const ICON: &[u8] = include_bytes!("../data/io.github.thanhbinh1905.envault.png");

/// Above `gtk.css` of the User, because a theme there replaces the colors of single widgets.
const PRIORITY: u32 = gtk::STYLE_PROVIDER_PRIORITY_USER + 100;

pub const MODES: [Mode; 4] = [Mode::Always, Mode::Once, Mode::Never, Mode::Blocked];

pub fn mode_text(mode: Mode) -> &'static str {
    match mode {
        Mode::Always => "Always ask",
        Mode::Once => "Ask once",
        Mode::Never => "Never ask",
        Mode::Blocked => "Blocked",
    }
}

pub fn state_text(state: SyncState) -> &'static str {
    match state {
        SyncState::Current => "Up to date",
        SyncState::Offline => "Offline",
        SyncState::NewPassword => "Password changed",
        SyncState::Refused => "Changes refused",
        SyncState::Removed => "Removed from server",
    }
}

/// What the state means for the User, who can change nothing in this vault until it ends.
pub fn state_note(state: SyncState) -> Option<&'static str> {
    Some(match state {
        SyncState::Current => return None,
        SyncState::Offline => "The server didn’t answer. You can use this computer’s copy, but not change it.",
        SyncState::NewPassword => "The vault’s password changed. Enter the new one to open it.",
        SyncState::Refused => {
            "The server lost history that this computer saw, or the vault is damaged. envault keeps the last good copy and refuses changes. Fix the server, or disconnect."
        }
        SyncState::Removed => "The server removed this computer. Connect again with a new link, or disconnect.",
    })
}

pub const APPEARANCES: [&str; 3] = ["System", "Light", "Dark"];

/// A file next to the vault, because the popup needs the choice while the vault is locked.
fn appearance_path() -> error::Result<std::path::PathBuf> {
    Ok(files::vault_path()?.with_file_name("appearance"))
}

pub fn appearance() -> usize {
    let stored = appearance_path().and_then(|path| files::read_optional(&path));
    let is_stored = |name: &&str| matches!(&stored, Ok(Some(text)) if text == name.as_bytes());
    APPEARANCES.iter().position(is_stored).unwrap_or(0)
}

pub fn show_appearance(at: usize) {
    use adw::ColorScheme::{Default, ForceDark, ForceLight};
    adw::StyleManager::default().set_color_scheme([Default, ForceLight, ForceDark][at]);
}

pub fn save_appearance(at: usize) -> error::Result<()> {
    if at != appearance() {
        let path = appearance_path()?;
        let stored = files::replace(&path, APPEARANCES[at].as_bytes());
        stored.map_err(|error| Error::file("write", &path, error))?;
    }
    Ok(())
}

pub fn load_style() {
    let provider = gtk::CssProvider::new();
    provider.connect_parsing_error(|_, section, error| {
        eprintln!("envault-gui: style {}: {error}", section.to_str());
    });
    if let Some(display) = gdk::Display::default() {
        gtk::style_context_add_provider_for_display(&display, &provider, PRIORITY);
    }
    // A field that gets the focus must not offer its value to the next key.
    if let Some(settings) = gtk::Settings::default() {
        settings.set_gtk_entry_select_on_focus(false);
    }
    let load = move |manager: &adw::StyleManager| {
        let colors = if manager.is_dark() { DARK } else { LIGHT };
        provider.load_from_string(&format!("{colors}{STYLE}"));
    };
    show_appearance(appearance());
    let manager = adw::StyleManager::default();
    load(&manager);
    manager.connect_dark_notify(load);
}

pub fn class<W: IsA<gtk::Widget>>(widget: W, classes: &str) -> W {
    for class in classes.split_whitespace() {
        widget.add_css_class(class);
    }
    widget
}

pub fn label(text: &str, classes: &str) -> gtk::Label {
    class(gtk::Label::builder().label(text).xalign(0.0).build(), classes)
}

/// Breaks long words instead of cutting them, and adds no hyphen that is not in the text.
pub fn wrapped(text: &str, classes: &str) -> gtk::Label {
    let label = label(text, classes);
    label.set_wrap(true);
    label.set_wrap_mode(pango::WrapMode::WordChar);
    label.set_natural_wrap_mode(gtk::NaturalWrapMode::None);
    let attributes = pango::AttrList::new();
    attributes.insert(pango::AttrInt::new_insert_hyphens(false));
    label.set_attributes(Some(&attributes));
    label
}

pub fn row(gap: i32, children: &[&gtk::Widget]) -> gtk::Box {
    line(gtk::Orientation::Horizontal, gap, children)
}

pub fn column(gap: i32, children: &[&gtk::Widget]) -> gtk::Box {
    line(gtk::Orientation::Vertical, gap, children)
}

fn line(orientation: gtk::Orientation, gap: i32, children: &[&gtk::Widget]) -> gtk::Box {
    let line = gtk::Box::new(orientation, gap);
    for child in children {
        line.append(*child);
    }
    line
}

#[derive(Clone)]
pub struct Busy {
    pub widget: gtk::Box,
    spinner: gtk::Spinner,
    label: gtk::Label,
    controls: glib::WeakRef<gtk::Widget>,
}

impl Busy {
    pub fn new() -> Self {
        let spinner = gtk::Spinner::new();
        let label = label("", "");
        let widget = row(6, &[spinner.upcast_ref(), label.upcast_ref()]);
        spinner.set_visible(false);
        label.set_visible(false);
        Self { widget, spinner, label, controls: glib::WeakRef::new() }
    }

    pub fn controls(&self, widget: &impl IsA<gtk::Widget>) {
        self.controls.set(Some(widget.upcast_ref()));
    }

    pub async fn run<T>(&self, text: &str, task: impl std::future::Future<Output = T>) -> T {
        self.set(true, text);
        let result = task.await;
        self.set(false, "");
        result
    }

    pub fn set(&self, active: bool, text: &str) {
        if let Some(controls) = self.controls.upgrade() {
            controls.set_sensitive(!active);
        }
        self.spinner.set_visible(active);
        self.spinner.set_spinning(active);
        self.label.set_label(text);
        self.label.set_visible(active);
    }
}

pub fn spacer() -> gtk::Box {
    gtk::Box::builder().hexpand(true).build()
}

pub fn button(text: &str, classes: &str) -> gtk::Button {
    let button = gtk::Button::builder().label(text);
    class(button.valign(gtk::Align::Center).build(), classes)
}

pub fn icon_button(icon: &str, name: &str) -> gtk::Button {
    let button = gtk::Button::builder().icon_name(format!("{icon}-symbolic")).valign(gtk::Align::Center).build();
    set_name(&button, name);
    class(button, "flat")
}

/// Names a button that shows only an icon, for the pointer and for a screen reader.
pub fn set_name(button: &gtk::Button, name: &str) {
    button.set_tooltip_text(Some(name));
    button.update_property(&[gtk::accessible::Property::Label(name)]);
}

pub fn logo(size: i32) -> gtk::Image {
    let image = gtk::Image::builder().pixel_size(size);
    let image = image.halign(gtk::Align::Center).build();
    if let Ok(texture) = gdk::Texture::from_bytes(&glib::Bytes::from_static(ICON)) {
        image.set_paintable(Some(&texture));
    }
    image
}

pub fn field(name: &gtk::Label, input: &impl IsA<gtk::Widget>) -> gtk::Box {
    let input = input.upcast_ref::<gtk::Widget>();
    name.set_mnemonic_widget(Some(input));
    input.update_relation(&[gtk::accessible::Relation::LabelledBy(&[name.upcast_ref()])]);
    column(5, &[name.upcast_ref(), input])
}

pub fn password() -> gtk::PasswordEntry {
    let entry = gtk::PasswordEntry::builder().show_peek_icon(true);
    entry.activates_default(true).hexpand(true).build()
}

/// For a window that closes too soon to clear the clipboard later.
pub fn refuse_copy(entry: &gtk::PasswordEntry) {
    if let Some(text) = entry.delegate().and_downcast::<gtk::Text>() {
        for signal in ["copy-clipboard", "cut-clipboard"] {
            text.connect_local(signal, false, move |values| {
                values[0].get::<gtk::Text>().ok()?.stop_signal_emission_by_name(signal);
                None
            });
        }
    }
}

/// Lets the User type a wrong password again without clearing it first.
pub fn retry(entry: &gtk::PasswordEntry) {
    entry.grab_focus();
    entry.select_region(0, -1);
}

pub fn text(entry: &impl IsA<gtk::Editable>) -> Secret {
    Secret::new(entry.text().into())
}

/// Fills the field with a new random value, which stays masked.
pub fn generate_button(entry: &impl IsA<gtk::Editable>, what: &str) -> gtk::Button {
    let button = button("Generate", "ghost");
    set_name(&button, &format!("Generate the {}: 32 letters and digits", what.to_lowercase()));
    let entry = entry.clone().upcast::<gtk::Editable>();
    entry.bind_property("sensitive", &button, "sensitive").sync_create().build();
    button.connect_clicked(move |_| {
        if let Ok(value) = vault::generate() {
            entry.set_text(&value);
        }
    });
    button
}

pub fn check() -> gtk::CheckButton {
    let label = wrapped("Ask for the master password before showing or copying", "");
    let check = gtk::CheckButton::builder().child(&label).build();
    check.update_relation(&[gtk::accessible::Relation::LabelledBy(&[label.upcast_ref()])]);
    check
}

/// A name that starts with a vault's goes there, so "Store in" says so. It returns to the
/// User's choice when the name no longer does.
pub fn follow_vault(name: &str, store: &gtk::DropDown, vaults: &[String], before: &Cell<Option<u32>>) {
    let first = name.trim().split_once('/').map(|(first, _)| first);
    let at = vaults.iter().position(|vault| Some(vault.as_str()) == first);
    if let Some(at) = at {
        before.set(before.get().or(Some(store.selected())));
        store.set_selected(at as u32 + 1);
    } else if let Some(before) = before.take() {
        store.set_selected(before);
    }
    store.set_sensitive(at.is_none());
}

pub fn problem() -> gtk::Label {
    let label = wrapped("", "errt");
    label.set_visible(false);
    label
}

/// Keeps a name such as `acme/my-wifi` on one line.
fn unbroken(text: &str) -> String {
    let mut joined = String::with_capacity(text.len());
    let mut letters = text.chars().peekable();
    let mut before = ' ';
    while let Some(letter) = letters.next() {
        joined.push(letter);
        if matches!(letter, '/' | '-') && !before.is_whitespace() && letters.peek().is_some_and(|next| !next.is_whitespace()) {
            joined.push('\u{2060}');
        }
        before = letter;
    }
    joined
}

pub fn show_problem(label: &gtk::Label, text: &str) {
    label.set_label(&unbroken(text));
    label.set_visible(!text.is_empty());
    if !text.is_empty() {
        label.announce(text, gtk::AccessibleAnnouncementPriority::High);
    }
}

pub fn password_problem(error: &Error) -> String {
    if error.code == REFUSED {
        return "Wrong password.".to_owned();
    }
    sentence(&error.message)
}

/// `the vault is locked` as a sentence of its own. Backticks mark a command in a terminal, and
/// quotes do so here.
pub fn sentence(text: &str) -> String {
    let mut quotes = ['“', '”'].into_iter().cycle();
    let quoted = |letter| {
        if letter == '`' { quotes.next() } else { Some(letter) }
    };
    let text: String = text.chars().filter_map(quoted).collect();
    let end = if text.ends_with('.') { "" } else { "." };
    // A secret name, or a vault name before a colon, keeps its case.
    let starts_with_name = text.split(' ').next().is_some_and(|word| word.contains('/') || word.ends_with(':'));
    if starts_with_name {
        return format!("{text}{end}");
    }
    let mut letters = text.chars();
    let first = letters.next().into_iter().flat_map(char::to_uppercase);
    format!("{}{}{end}", first.collect::<String>(), letters.as_str())
}

pub fn alert(heading: &str, body: &str, response: &str) -> adw::AlertDialog {
    let alert = adw::AlertDialog::new(Some(heading), Some(body));
    alert.add_response("cancel", "Cancel");
    alert.add_response("ok", response);
    alert.set_response_appearance("ok", adw::ResponseAppearance::Suggested);
    alert.set_default_response(Some("cancel"));
    alert.set_close_response("cancel");
    alert
}

/// Puts the content under a close button. Enter in a field presses the default button.
pub fn fill_dialog(dialog: &adw::Dialog, body: &gtk::Box) -> adw::ToolbarView {
    body.set_margin_top(2);
    body.set_margin_bottom(24);
    body.set_margin_start(26);
    body.set_margin_end(26);
    body.set_width_request(408);
    // A dialog with a fixed size would hide its buttons below a new problem line.
    dialog.set_follows_content_size(true);
    let scroller = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).propagate_natural_height(true).child(body).build();
    let view = adw::ToolbarView::builder().content(&scroller).build();
    view.add_top_bar(&adw::HeaderBar::builder().show_title(false).build());
    // The toasts of the window would be behind a tall dialog. These show over the empty header.
    // Their overlay lies beside the view, because one around it would take Escape from the dialog.
    let toasts = adw::ToastOverlay::new();
    toasts.set_valign(gtk::Align::Start);
    let layers = gtk::Overlay::new();
    layers.set_child(Some(&view));
    layers.add_overlay(&toasts);
    layers.set_measure_overlay(&toasts, false);
    dialog.set_child(Some(&layers));
    class(dialog.clone(), "sec");
    view
}
