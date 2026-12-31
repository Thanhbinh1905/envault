//! "Import from Bitwarden": the file, the vault it goes to, and what to do after.

use std::{cell::Cell, fs::File, path::PathBuf, rc::Rc};

use adw::prelude::*;
use envault::{
    ipc::{Reply, Request, Secret, printable},
    vault::bitwarden::{self, Export},
};
use gtk::{gdk, gio, glib};

use crate::{app::App, daemon, kit, settings, setup};

const HERE: &str = "This computer";

/// `onboarding` is the dialog that the button is in, which comes back if nothing was imported.
pub fn button(app: &Rc<App>, onboarding: Option<&adw::Dialog>) -> (gtk::Button, gtk::Label) {
    let button = kit::button("Import from Bitwarden", "ghost");
    let (app, onboarding) = (Rc::clone(app), onboarding.map(|dialog| dialog.downgrade()));
    button.connect_clicked(move |button| {
        let sheet = onboarding.as_ref().and_then(glib::WeakRef::upgrade);
        choose(&app, button, sheet);
    });
    (button, kit::wrapped("Choose the .json export, not .json (Encrypted).", "dim caption"))
}

fn choose(app: &Rc<App>, button: &gtk::Button, onboarding: Option<adw::Dialog>) {
    button.set_sensitive(false);
    let (app, button) = (Rc::clone(app), button.clone());
    glib::spawn_future_local(async move {
        let picked = picker().open_future(Some(&app.window)).await;
        button.set_sensitive(true);
        if !app.is_signed_in() || !button.is_mapped() {
            return;
        }
        button.grab_focus();
        let path = match picked {
            Ok(file) => file.path(),
            Err(error) if settings::dialog_cancelled(&error) => return,
            Err(_) => return app.toast("Couldn't open the file picker."),
        };
        let Some(path) = path else {
            return app.toast("Choose a file on this computer.");
        };
        read(&app, path, button, onboarding).await;
    });
}

fn picker() -> gtk::FileDialog {
    let json = gtk::FileFilter::new();
    json.set_name(Some("Bitwarden exports (*.json)"));
    json.add_suffix("json");
    let all = gtk::FileFilter::new();
    all.set_name(Some("All files"));
    all.add_pattern("*");
    let filters = gio::ListStore::builder().item_type(gtk::FileFilter::static_type()).build();
    filters.append(&json);
    filters.append(&all);
    let picker = gtk::FileDialog::builder().title("Choose the unencrypted .json export").build();
    picker.set_filters(Some(&filters));
    picker.set_default_filter(Some(&json));
    picker
}

async fn read(app: &Rc<App>, path: PathBuf, button: gtk::Button, onboarding: Option<adw::Dialog>) {
    let name = path.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let read = daemon::blocking(move || {
        let file = File::open(&path).map_err(|error| envault::error::Error::file("read", &path, error))?;
        bitwarden::read(file)
    })
    .await;
    match read {
        Ok((export, found)) if !found.is_empty() => {
            if let Some(sheet) = &onboarding {
                sheet.force_close();
            }
            confirm(app, &name, export, &found, onboarding.is_some());
        }
        Err(error) => refuse(app, &kit::sentence(&error.message), &[], button, onboarding),
        Ok((_, found)) => refuse(app, "This export holds nothing that envault keeps.", found.skipped(), button, onboarding),
    }
}

/// Says why the file cannot be imported, and offers to choose another.
fn refuse(app: &Rc<App>, problem: &str, skipped: &[(String, String)], button: gtk::Button, onboarding: Option<adw::Dialog>) {
    let dialog = adw::Dialog::builder().title("Can’t import this file").build();
    let heading = kit::wrapped("Can’t import this file", "sh");
    let form = kit::column(16, &[heading.upcast_ref(), kit::wrapped(problem, "").upcast_ref()]);
    let lines = skipped_lines(skipped);
    let lists: Vec<_> = (!lines.is_empty()).then(|| List::new("Skipped", &lines)).into_iter().collect();
    for list in &lists {
        form.append(&list.block);
    }
    let cancel = kit::button("Cancel", "ghost");
    setup::close_on_click(&cancel, &dialog);
    let again = kit::button("Choose another file", "primary");
    let actions = kit::row(8, &[kit::spacer().upcast_ref(), cancel.upcast_ref(), again.upcast_ref()]);
    if !lists.is_empty() {
        actions.prepend(&copy_button(app, &lists));
    }
    form.append(&actions);
    let (this, sheet) = (Rc::clone(app), dialog.downgrade());
    again.connect_clicked(move |_| {
        if let Some(sheet) = sheet.upgrade() {
            sheet.force_close();
        }
        choose(&this, &button, onboarding.clone());
    });
    kit::fill_dialog(&dialog, &form);
    dialog.set_default_widget(Some(&again));
    dialog.present(Some(&app.window));
    again.grab_focus();
    fit(app, &form, lists);
}

fn skipped_lines(skipped: &[(String, String)]) -> Vec<String> {
    skipped.iter().map(|(name, reason)| format!("{}: {reason}", printable(name))).collect()
}

/// A counted list of names, in a box with a scrollbar that the keys can use.
struct List {
    block: gtk::Box,
    scroller: gtk::ScrolledWindow,
    label: gtk::Label,
    text: String,
}

impl List {
    fn new(title: &str, lines: &[String]) -> Self {
        let title = format!("{title} ({})", lines.len());
        let label = kit::wrapped(&lines.join("\n"), "dim");
        label.set_valign(gtk::Align::Start);
        // It takes the focus, so that the keys can scroll a long list.
        let scroller = gtk::ScrolledWindow::builder()
            .hscrollbar_policy(gtk::PolicyType::Never)
            .overlay_scrolling(false)
            .propagate_natural_height(true)
            .focusable(true)
            .child(&label)
            .build();
        let scroller = kit::class(scroller, "skipped");
        // GTK scrolls on Ctrl with the arrows only; the arrows alone would leave the list.
        let keys = gtk::EventControllerKey::new();
        let (adjustment, text) = (scroller.vadjustment(), label.clone());
        keys.connect_key_pressed(move |_, key, _, _| {
            let line = f64::from(line_height(&text));
            let by = match key {
                gdk::Key::Up => -line,
                gdk::Key::Down => line,
                gdk::Key::Page_Up => -adjustment.page_size(),
                gdk::Key::Page_Down => adjustment.page_size(),
                _ => return glib::Propagation::Proceed,
            };
            adjustment.set_value(adjustment.value() + by);
            glib::Propagation::Stop
        });
        scroller.add_controller(keys);
        scroller.update_property(&[gtk::accessible::Property::Label(&title)]);
        let block = kit::column(5, &[kit::label(&title, "fl").upcast_ref(), scroller.upcast_ref()]);
        let text = format!("{title}\n{}", lines.join("\n"));
        Self { block, scroller, label, text }
    }
}

fn line_height(label: &gtk::Label) -> i32 {
    label.create_pango_layout(Some("x")).pixel_size().1.max(1)
}

/// Gives the lists the height that the window has left, in whole lines.
fn fit(app: &Rc<App>, form: &gtk::Box, lists: Vec<List>) {
    /// The header of a dialog and the space around it.
    const AROUND: i32 = 110;
    let (window, form) = (app.window.clone(), form.clone());
    glib::idle_add_local_once(move || {
        let width = form.width().max(form.width_request());
        let tall = |list: &List| list.label.measure(gtk::Orientation::Vertical, width).1;
        let shown: i32 = lists.iter().map(|list| list.scroller.measure(gtk::Orientation::Vertical, width).1).sum();
        let mut free = window.height() - AROUND - (form.measure(gtk::Orientation::Vertical, width).1 - shown);
        for (at, list) in lists.iter().enumerate() {
            let line = line_height(&list.label);
            // Each later list keeps room for three lines.
            let later = 3 * line * (lists.len() - at - 1) as i32;
            let height = ((free - later) / line).max(3) * line;
            if tall(list) > height {
                list.scroller.set_min_content_height(height);
                list.scroller.set_max_content_height(height);
            } else {
                // A scrollbar that is not needed still asks for its own height.
                list.scroller.set_vscrollbar_policy(gtk::PolicyType::Never);
            }
            free -= height.min(tall(list));
        }
    });
}

/// Copies what the lists show, which is names and reasons and never a value.
fn copy_button(app: &Rc<App>, lists: &[List]) -> gtk::Button {
    let text = lists.iter().map(|list| list.text.as_str()).collect::<Vec<_>>().join("\n\n");
    let copy = kit::button("Copy list", "ghost");
    let window = app.window.clone();
    copy.connect_clicked(move |copy| {
        window.clipboard().set_text(&text);
        copy.set_label("Copied");
    });
    copy
}

fn items(count: usize) -> String {
    if count == 1 { "1 item".to_owned() } else { format!("{count} items") }
}

fn confirm(app: &Rc<App>, file: &str, export: Secret, found: &Export, onboarding: bool) {
    let dialog = adw::Dialog::builder().title("Import from Bitwarden").build();
    let heading = kit::label("Import from Bitwarden", "sh");
    let about = kit::wrapped(&format!("{} to import from this file:", items(found.len())), "");
    let name = kit::wrapped(file, "mono");
    let states = app.vaults();
    let names: Vec<_> = std::iter::once(HERE).chain(states.iter().map(|(name, _)| name.as_str())).collect();
    let store = gtk::DropDown::from_strings(&names);
    let field = kit::field(&kit::label("Store in", "fl"), &store);
    field.set_visible(!states.is_empty());
    let note = kit::wrapped("envault only reads the file. Nothing in your vault is replaced.", "dim");
    let problem = kit::problem();
    let cancel = kit::button("Cancel", "ghost");
    setup::close_on_click(&cancel, &dialog);
    let import = kit::button("Import", "primary");
    let actions = kit::row(8, &[kit::spacer().upcast_ref(), cancel.upcast_ref(), import.upcast_ref()]);
    let form = kit::column(
        16,
        &[
            heading.upcast_ref(),
            kit::column(4, &[about.upcast_ref(), name.upcast_ref()]).upcast_ref(),
            field.upcast_ref(),
            note.upcast_ref(),
            problem.upcast_ref(),
            actions.upcast_ref(),
        ],
    );
    let busy = setup::busy_form(&dialog, &form);
    dialog.set_default_widget(Some(&import));
    // Says before Import what would refuse it. The daemon checks again.
    let check = {
        let (problem, states) = (problem.clone(), states.clone());
        move |store: &gtk::DropDown| {
            let chosen = (store.selected() as usize).checked_sub(1).and_then(|at| states.get(at));
            let trouble = chosen.and_then(|(name, state)| Some(format!("{name}: {}", kit::state_note(*state)?)));
            kit::show_problem(&problem, &trouble.unwrap_or_default());
        }
    };
    store.connect_selected_notify(check);
    let imported = Rc::new(Cell::new(false));
    if onboarding {
        let (this, imported) = (Rc::clone(app), Rc::clone(&imported));
        dialog.connect_closed(move |_| {
            if !imported.get() && this.is_signed_in() {
                setup::add_secrets(&this);
            }
        });
    }
    let (this, sheet, file) = (Rc::clone(app), dialog.downgrade(), file.to_owned());
    import.connect_clicked(move |import| {
        let Some(sheet) = sheet.upgrade() else { return };
        if !import.is_sensitive() {
            return;
        }
        let to = (store.selected() as usize).checked_sub(1).and_then(|at| states.get(at)).map(|(name, _)| name.clone());
        kit::show_problem(&problem, "");
        busy.set(true, "Importing…");
        sheet.set_can_close(false);
        let (app, export, busy, problem, imported, store) =
            (Rc::clone(&this), export.clone(), busy.clone(), problem.clone(), Rc::clone(&imported), store.clone());
        let file = file.clone();
        glib::spawn_future_local(async move {
            let place = to.clone();
            let result = app.send(|password| Request::ImportBitwarden { export, to, password }).await;
            busy.set(false, "");
            sheet.set_can_close(true);
            app.reload();
            let error = match result {
                Ok(reply @ Reply::BitwardenImported { .. }) => {
                    imported.set(true);
                    sheet.force_close();
                    return show_result(&app, place.as_deref(), &file, reply);
                }
                Ok(_) => "envault couldn’t import this file.".to_owned(),
                Err(error) => kit::sentence(&error.message),
            };
            // The controls that were off lost the focus, without which Escape does nothing.
            if !store.grab_focus() {
                sheet.child_focus(gtk::DirectionType::TabForward);
            }
            kit::show_problem(&problem, &error);
        });
    });
    dialog.present(Some(&app.window));
    if field.get_visible() {
        field.child_focus(gtk::DirectionType::TabForward);
    } else {
        import.grab_focus();
    }
}

/// What came in, what did not, and how to know that the vault can be trusted with it.
fn show_result(app: &Rc<App>, to: Option<&str>, file: &str, reply: Reply) {
    let Reply::BitwardenImported { items: added, secrets, unchanged, conflicts, skipped } = reply else {
        return;
    };
    let place = to.unwrap_or("this computer");
    let dialog = adw::Dialog::builder().title("Import from Bitwarden").build();
    let title = match (added, conflicts.len()) {
        (0, 0) => "Nothing new to import",
        (0, _) => "envault kept its own values",
        _ => "Imported from Bitwarden",
    };
    let heading = kit::wrapped(title, "sh");
    let form = kit::column(16, &[heading.upcast_ref()]);
    let mut summary = Vec::new();
    if added > 0 {
        let noun = if secrets == 1 { "secret" } else { "secrets" };
        summary.push(format!("{} ({secrets} {noun}) went to {place}. Logins and notes are blocked for commands.", items(added)));
    }
    if unchanged > 0 {
        let verb = if unchanged == 1 { "was" } else { "were" };
        summary.push(format!("{} {verb} already there.", items(unchanged)));
    }
    if !summary.is_empty() {
        form.append(&kit::wrapped(&summary.join(" "), ""));
    }
    let mut lists = Vec::new();
    if !conflicts.is_empty() {
        let names: Vec<_> = conflicts.iter().map(|name| printable(name).to_string()).collect();
        let list = List::new("Other values in Bitwarden", &names);
        let note = kit::wrapped("envault kept its own values for these items. Change them here if Bitwarden is right.", "");
        list.block.insert_child_after(&note, list.block.first_child().as_ref());
        lists.push(list);
    }
    if !skipped.is_empty() {
        lists.push(List::new("Skipped", &skipped_lines(&skipped)));
    }
    for list in &lists {
        form.append(&list.block);
    }
    let steps: &[&str] = if to.is_some() {
        &["On another computer connected to this server, open a few of these secrets."]
    } else {
        &[
            "Back up this vault to a USB stick or another place that a spare computer or a new user account can open.",
            "There, choose Restore a backup file, open that file with the same master password, and open a few secrets. Don’t try it over this vault.",
        ]
    };
    let delete = format!("Delete {file} and empty the Trash. The file holds every value in plain text.");
    let steps = steps.iter().copied().chain([delete.as_str(), "Keep Bitwarden for a month, until you no longer need it."]);
    let list = kit::column(6, &[kit::label("Before you rely on envault", "fl").upcast_ref()]);
    for (at, step) in steps.enumerate() {
        let number = kit::label(&format!("{}.", at + 1), "dim");
        number.set_valign(gtk::Align::Start);
        number.set_width_chars(2);
        let text = kit::wrapped(step, "");
        text.set_hexpand(true);
        list.append(&kit::row(8, &[number.upcast_ref(), text.upcast_ref()]));
    }
    form.append(&list);
    let backup = kit::button("Back up now", "ghost");
    backup.set_visible(to.is_none());
    let done = kit::button("Done", "primary");
    setup::close_on_click(&done, &dialog);
    let actions = kit::row(8, &[kit::spacer().upcast_ref(), backup.upcast_ref(), done.upcast_ref()]);
    if !lists.is_empty() {
        actions.prepend(&copy_button(app, &lists));
    }
    form.append(&actions);
    let this = Rc::clone(app);
    backup.connect_clicked(move |_| settings::backup_vault(&this));
    kit::fill_dialog(&dialog, &form);
    dialog.set_default_widget(Some(&done));
    dialog.present(Some(&app.window));
    done.grab_focus();
    fit(app, &form, lists);
}
