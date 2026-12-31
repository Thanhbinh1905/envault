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
pub fn button(app: &Rc<App>, onboarding: Option<&adw::Dialog>) -> gtk::Button {
    let button = kit::button("Import from Bitwarden", "ghost");
    let (app, onboarding) = (Rc::clone(app), onboarding.map(|dialog| dialog.downgrade()));
    button.connect_clicked(move |button| {
        let sheet = onboarding.as_ref().and_then(glib::WeakRef::upgrade);
        choose(&app, button, sheet);
    });
    button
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
    let picker = gtk::FileDialog::builder().title("Choose a Bitwarden export").build();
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
    if !skipped.is_empty() {
        form.append(&skipped_list(skipped));
    }
    let cancel = kit::button("Cancel", "ghost");
    setup::close_on_click(&cancel, &dialog);
    let again = kit::button("Choose another file", "primary");
    form.append(&kit::row(8, &[kit::spacer().upcast_ref(), cancel.upcast_ref(), again.upcast_ref()]));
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
}

/// The names that stay behind, and why, in a box that the keys can scroll.
fn skipped_list(skipped: &[(String, String)]) -> gtk::Box {
    let lines: Vec<_> = skipped.iter().map(|(name, reason)| format!("{}: {reason}", printable(name))).collect();
    let list = kit::wrapped(&lines.join("\n"), "dim");
    list.set_valign(gtk::Align::Start);
    // It takes the focus, so that the keys can scroll a long list.
    let scroller = gtk::ScrolledWindow::builder()
        .hscrollbar_policy(gtk::PolicyType::Never)
        .propagate_natural_height(true)
        .max_content_height(130)
        .focusable(true)
        .child(&list)
        .build();
    let scroller = kit::class(scroller, "skipped");
    // GTK scrolls on Ctrl with the arrows only; the arrows alone would leave the list.
    let keys = gtk::EventControllerKey::new();
    let adjustment = scroller.vadjustment();
    keys.connect_key_pressed(move |_, key, _, _| {
        let by = match key {
            gdk::Key::Up => -adjustment.step_increment(),
            gdk::Key::Down => adjustment.step_increment(),
            gdk::Key::Page_Up => -adjustment.page_increment(),
            gdk::Key::Page_Down => adjustment.page_increment(),
            _ => return glib::Propagation::Proceed,
        };
        adjustment.set_value(adjustment.value() + by);
        glib::Propagation::Stop
    });
    scroller.add_controller(keys);
    scroller.update_property(&[gtk::accessible::Property::Label("Skipped")]);
    kit::column(5, &[kit::label("Skipped", "fl").upcast_ref(), scroller.upcast_ref()])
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
    let (this, sheet) = (Rc::clone(app), dialog.downgrade());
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
                    return show_result(&app, place.as_deref(), reply);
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
fn show_result(app: &Rc<App>, to: Option<&str>, reply: Reply) {
    let Reply::BitwardenImported { items: added, secrets, unchanged, skipped } = reply else {
        return;
    };
    let place = to.unwrap_or("this computer");
    let dialog = adw::Dialog::builder().title("Import from Bitwarden").build();
    let heading = kit::wrapped(if added == 0 { "Nothing new to import" } else { "Imported from Bitwarden" }, "sh");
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
    if !skipped.is_empty() {
        form.append(&skipped_list(&skipped));
    }
    let steps: &[&str] = if to.is_some() {
        &["On another computer connected to this server, open a few of these secrets."]
    } else {
        &[
            "Back up this vault.",
            "On a spare computer or a new user account, choose Restore a backup file and open a few secrets. Don’t try it over this vault.",
        ]
    };
    let steps = steps
        .iter()
        .copied()
        .chain(["Delete the export file. It holds every value in plain text.", "Keep Bitwarden for a month, until you no longer need it."]);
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
    form.append(&kit::row(8, &[kit::spacer().upcast_ref(), backup.upcast_ref(), done.upcast_ref()]));
    let this = Rc::clone(app);
    backup.connect_clicked(move |_| settings::backup_vault(&this));
    kit::fill_dialog(&dialog, &form);
    dialog.set_default_widget(Some(&done));
    dialog.present(Some(&app.window));
    done.grab_focus();
}
