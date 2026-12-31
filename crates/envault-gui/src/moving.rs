//! "Move to…": one secret, or every secret of a prefix, goes to another vault.

use std::rc::Rc;

use adw::prelude::*;
use envault::ipc::{Reply, Request};
use gtk::glib;

use crate::{app::App, kit, setup};

pub fn show(app: &Rc<App>, what: &str) {
    let vaults: Vec<_> = app.vaults().into_iter().map(|(name, _)| name).collect();
    let from = vaults.iter().find(|name| what.split('/').next() == Some(name.as_str()));
    // `None` is this computer.
    let targets: Vec<Option<String>> = std::iter::once(None).chain(vaults.iter().cloned().map(Some)).filter(|target| target.as_ref() != from).collect();
    let names: Vec<_> = targets.iter().map(|target| target.as_deref().unwrap_or("This computer")).collect();
    let list = gtk::DropDown::from_strings(&names);
    let dialog = adw::Dialog::builder().title("Move to…").build();
    let is_prefix = what.ends_with('/');
    let heading = kit::wrapped(&format!("Move {what}"), "sh");
    let field = kit::field(&kit::label("Move to", "fl"), &list);
    let preview = kit::wrapped("", "dim");
    let warning = if is_prefix {
        "Commands and envault.toml files that use the old names need the new ones."
    } else {
        "Commands and envault.toml files that use the old name need the new one."
    };
    let problem = kit::problem();
    let cancel = kit::button("Cancel", "ghost");
    setup::close_on_click(&cancel, &dialog);
    let move_it = kit::button("Move", "primary");
    let actions = kit::row(8, &[kit::spacer().upcast_ref(), cancel.upcast_ref(), move_it.upcast_ref()]);
    let form = kit::column(
        16,
        &[
            heading.upcast_ref(),
            field.upcast_ref(),
            preview.upcast_ref(),
            kit::wrapped(warning, "dim caption").upcast_ref(),
            problem.upcast_ref(),
            actions.upcast_ref(),
        ],
    );
    let busy = setup::busy_form(&dialog, &form);
    dialog.set_default_widget(Some(&move_it));

    let bare = match from {
        Some(from) => what.strip_prefix(from.as_str()).and_then(|rest| rest.strip_prefix('/')).unwrap_or(what),
        None => what.strip_prefix("default/").unwrap_or(what),
    }
    .to_owned();
    let show_preview = {
        let (preview, targets, move_it) = (preview.clone(), targets.clone(), move_it.downgrade());
        let (states, problem, from) = (app.vaults(), problem.clone(), from.cloned());
        let what = what.to_owned();
        move |list: &gtk::DropDown| {
            let new = match &targets[list.selected() as usize] {
                Some(vault) => format!("{vault}/{bare}"),
                None if bare.is_empty() => "names without a vault".to_owned(),
                None => envault::vault::full_name(&bare),
            };
            preview.set_label(&if is_prefix { format!("Its secrets move to {new}") } else { format!("{what} becomes {new}") });
            // Says before Move what would refuse it. The daemon checks again.
            let trouble = [from.as_ref(), targets[list.selected() as usize].as_ref()].into_iter().flatten().find_map(|vault| {
                let (_, state) = states.iter().find(|(name, _)| name == vault)?;
                Some(format!("{vault}: {}", kit::state_note(*state)?))
            });
            if let Some(move_it) = move_it.upgrade() {
                move_it.set_sensitive(trouble.is_none());
            }
            kit::show_problem(&problem, &trouble.unwrap_or_default());
        }
    };
    show_preview(&list);
    list.connect_selected_notify(show_preview);

    let (this, sheet, what, chosen) = (Rc::clone(app), dialog.downgrade(), what.to_owned(), list.clone());
    move_it.connect_clicked(move |_| {
        let Some(sheet) = sheet.upgrade() else { return };
        kit::show_problem(&problem, "");
        busy.set(true, "Moving…");
        sheet.set_can_close(false);
        let to = targets[chosen.selected() as usize].clone();
        let (app, what, busy, problem, chosen) = (Rc::clone(&this), what.clone(), busy.clone(), problem.clone(), chosen.clone());
        glib::spawn_future_local(async move {
            let place = to.clone().unwrap_or_else(|| "this computer".to_owned());
            let result = app.send(|password| Request::Move { what, to, password }).await;
            busy.set(false, "");
            sheet.set_can_close(true);
            app.reload();
            // The controls that were off lost the focus, without which Escape does nothing.
            chosen.grab_focus();
            match result {
                Ok(Reply::Moved(count)) => {
                    sheet.force_close();
                    let noun = if count == 1 { "secret" } else { "secrets" };
                    app.toast(&format!("Moved {count} {noun} to {place}"));
                }
                Ok(_) => kit::show_problem(&problem, "envault couldn’t move this."),
                Err(error) => kit::show_problem(&problem, &kit::sentence(&error.message)),
            }
        });
    });
    dialog.present(Some(&app.window));
    list.grab_focus();
}
