//! The screens before the User is signed in.

use std::rc::Rc;

use adw::prelude::*;
use gtk::glib;

use crate::{
    app::{App, Edit},
    connect, daemon, kit, settings, setup,
};

const LOGO: i32 = 64;

pub fn password(app: &Rc<App>, heading: Option<&gtk::Label>, kept: Option<&Edit>) -> gtk::Widget {
    let entry = app.password_box();
    let problem = kit::problem();
    let action = match kept {
        Some(_) => "Sign in and continue editing",
        None => "Sign in",
    };
    let button = kit::button(action, "primary");
    let field = kit::field(&kit::label("Master password", "fl"), &entry);
    field.append(&problem);
    let restore = kit::button("Restore a backup", "ghost");
    let this = Rc::clone(app);
    restore.connect_clicked(move |_| settings::restore_vault(&this));
    let form = kit::column(16, &[kit::logo(LOGO).upcast_ref()]);
    if let Some(heading) = heading {
        let texts = kit::column(4, &[heading.upcast_ref()]);
        if let Some(notice) = app.restore_notice() {
            texts.append(&centered(&notice.text, "dim"));
            if let Some(warning) = notice.warning {
                texts.append(&centered(&warning, "errt"));
            }
        }
        if let Some(edit) = kept {
            let text = format!("Your unsaved edit to {} is kept in this window.", edit.title());
            texts.append(&centered(&text, "dim"));
        }
        form.append(&texts);
    }
    form.append(&field);
    form.append(&button);
    form.append(&restore);
    if kept.is_some() {
        let discard = kit::button("Discard the edit", "link");
        let app = Rc::clone(app);
        discard.connect_clicked(move |_| app.discard_kept());
        form.append(&discard);
    }

    let app = Rc::clone(app);
    let input = entry.clone();
    let by_pointer = button.clone();
    let submit = Rc::new(move || {
        if !button.is_sensitive() || input.text().is_empty() {
            return;
        }
        button.set_sensitive(false);
        button.set_label("Signing in…");
        let (app, input) = (Rc::clone(&app), input.clone());
        let (button, problem) = (button.clone(), problem.clone());
        glib::spawn_future_local(async move {
            if let Err(error) = app.sign_in(kit::text(&input)).await {
                button.set_sensitive(true);
                button.set_label(action);
                kit::class(input.clone(), "err");
                kit::show_problem(&problem, &kit::password_problem(&error));
                kit::retry(&input);
            }
        });
    });
    let by_key = Rc::clone(&submit);
    entry.connect_activate(move |_| by_key());
    by_pointer.connect_clicked(move |_| submit());
    entry.connect_map(|entry| {
        entry.grab_focus();
    });
    screen(&form)
}

pub fn no_vault(app: &Rc<App>) -> gtk::Widget {
    let button = kit::button("New vault on this computer", "primary");
    let this = Rc::clone(app);
    button.connect_clicked(move |_| setup::create(&this));
    let server = kit::button("Connect to my server", "ghost");
    let this = Rc::clone(app);
    server.connect_clicked(move |_| connect::show(&this));
    let restore = kit::button("Restore a backup file", "ghost");
    let this = Rc::clone(app);
    restore.connect_clicked(move |_| settings::restore_first_vault(&this));
    let heading = heading("Where is your vault?");
    connect::resume(app);
    screen(&kit::column(16, &[kit::logo(LOGO).upcast_ref(), heading.upcast_ref(), button.upcast_ref(), server.upcast_ref(), restore.upcast_ref()]))
}

pub fn unreachable(app: &Rc<App>, problem: &str) -> gtk::Widget {
    let button = kit::button("Try again", "primary");
    let this = Rc::clone(app);
    button.connect_clicked(move |_| this.show_start(false));
    let detail = centered(&kit::sentence(problem), "dim");
    screen(&kit::column(
        14,
        &[kit::logo(LOGO).upcast_ref(), heading("The envault daemon does not answer").upcast_ref(), detail.upcast_ref(), button.upcast_ref()],
    ))
}

/// The daemon must be installed again, for a vault that exists.
pub fn not_installed(app: &Rc<App>) -> gtk::Widget {
    let button = kit::button("Install the daemon", "primary");
    let problem = kit::problem();
    let (this, shown) = (Rc::clone(app), problem.clone());
    button.connect_clicked(move |button| {
        button.set_sensitive(false);
        let (this, shown, button) = (Rc::clone(&this), shown.clone(), button.clone());
        glib::spawn_future_local(async move {
            match daemon::ensure_installed().await {
                Ok(()) => this.show_start(false),
                Err(error) => {
                    button.set_sensitive(true);
                    kit::show_problem(&shown, &kit::sentence(&error.message));
                }
            }
        });
    });
    screen(&kit::column(
        16,
        &[kit::logo(LOGO).upcast_ref(), heading("The envault daemon is not installed").upcast_ref(), button.upcast_ref(), problem.upcast_ref()],
    ))
}

pub fn heading(text: &str) -> gtk::Label {
    centered(text, "sh")
}

fn centered(text: &str, classes: &str) -> gtk::Label {
    let label = kit::wrapped(text, classes);
    label.set_xalign(0.5);
    label.set_justify(gtk::Justification::Center);
    label.set_max_width_chars(36);
    label
}

fn screen(form: &gtk::Box) -> gtk::Widget {
    let form = kit::class(form.clone(), "signin");
    let clamp = adw::Clamp::builder().maximum_size(400).tightening_threshold(330).child(&form).build();
    clamp.set_valign(gtk::Align::Center);
    clamp.set_margin_start(24);
    clamp.set_margin_end(24);
    clamp.set_margin_top(16);
    clamp.set_margin_bottom(48);
    let scroller = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).child(&clamp).build();
    let view = adw::ToolbarView::builder().content(&scroller).build();
    view.add_top_bar(&adw::HeaderBar::builder().show_title(false).build());
    view.upcast()
}
