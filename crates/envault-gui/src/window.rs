//! The main view: the sidebar, the list of secrets and the settings.

use std::{cell::RefCell, collections::BTreeMap, rc::Rc};

use adw::prelude::*;
use envault::{
    error::{Error, Result},
    ipc::{Reply, Request, Secret},
    mapping::Mapping,
    vault::{self, Item, Mode},
};
use gtk::{gio, glib, pango};

use crate::{
    app::App,
    kit,
    secret::Dialog,
    settings::Page as SettingsPage,
    setup,
    tree::{self, Kind, Node},
};

pub struct Main {
    app: Rc<App>,
    bin: adw::BreakpointBin,
    split: adw::OverlaySplitView,
    pages: gtk::Stack,
    search: gtk::Entry,
    fold: gtk::Button,
    list: gtk::ListView,
    scroller: gtk::ScrolledWindow,
    /// The list, or the note that nothing matches.
    results: gtk::Stack,
    nothing: gtk::Label,
    settings: Rc<SettingsPage>,
    settings_indicator: gtk::Label,
    secrets: RefCell<Vec<(String, Mode)>>,
    held: RefCell<Vec<Mapping>>,
    items: RefCell<BTreeMap<String, Item>>,
    rows: RefCell<Option<gtk::TreeListModel>>,
}

impl Main {
    pub fn new(app: &Rc<App>) -> Rc<Self> {
        let split =
            adw::OverlaySplitView::builder().show_sidebar(false).min_sidebar_width(186.0).max_sidebar_width(210.0).sidebar_width_fraction(0.22).build();
        let search = gtk::Entry::builder()
            .placeholder_text("Search")
            .primary_icon_name("edit-find-symbolic")
            .width_request(170)
            .width_chars(8)
            .margin_start(12)
            .build();
        search.update_property(&[gtk::accessible::Property::Label("Search")]);
        let list = gtk::ListView::builder().single_click_activate(true).build();
        list.update_property(&[gtk::accessible::Property::Label("Secrets by prefix")]);
        let scroller = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).child(&kit::class(list.clone(), "tree")).build();
        let main = Rc::new(Self {
            app: Rc::clone(app),
            bin: adw::BreakpointBin::builder().width_request(520).height_request(300).child(&split).build(),
            split,
            pages: gtk::Stack::new(),
            search: kit::class(search, "search"),
            fold: kit::class(kit::icon_button("pan-up", "Collapse all"), "header-action"),
            list,
            scroller,
            results: gtk::Stack::new(),
            nothing: kit::label("", "dim"),
            settings: SettingsPage::new(app),
            settings_indicator: {
                let indicator = kit::label("!", "backup-mark");
                indicator.set_visible(false);
                indicator.update_property(&[gtk::accessible::Property::Label("Backup needed")]);
                indicator
            },
            secrets: RefCell::default(),
            held: RefCell::default(),
            items: RefCell::default(),
            rows: RefCell::default(),
        });
        main.build();
        main
    }

    pub fn widget(&self) -> &gtk::Widget {
        self.bin.upcast_ref()
    }

    pub fn saving_settings(&self) -> bool {
        !self.settings.controls.is_sensitive()
    }

    pub fn focus(&self) {
        self.search.grab_focus();
    }

    fn build(self: &Rc<Self>) {
        let clear = kit::button("Clear search", "link");
        clear.set_halign(gtk::Align::Center);
        let search = self.search.clone();
        clear.connect_clicked(move |_| search.set_text(""));
        self.nothing.set_xalign(0.5);
        let no_secrets = kit::label("The vault holds no secrets", "dim");
        no_secrets.set_xalign(0.5);
        let nothing = kit::column(4, &[self.nothing.upcast_ref(), clear.upcast_ref()]);
        nothing.set_valign(gtk::Align::Center);
        let (import, hint) = setup::import_action(&self.app, None);
        import.set_halign(gtk::Align::Center);
        hint.set_justify(gtk::Justification::Center);
        let empty = kit::column(8, &[no_secrets.upcast_ref(), import.upcast_ref(), hint.upcast_ref()]);
        empty.set_halign(gtk::Align::Center);
        empty.set_valign(gtk::Align::Center);
        self.results.add_named(&empty, Some("empty"));
        self.results.add_named(&self.scroller, Some("list"));
        self.results.add_named(&nothing, Some("nothing"));
        self.pages.add_named(&self.results, Some("Secrets"));
        self.pages.add_named(self.settings.widget(), Some("Settings"));

        let title = kit::label("Secrets", "ttl");
        let content = adw::ToolbarView::builder().content(&self.pages).build();
        content.add_top_bar(&self.header(&title));
        self.split.set_content(Some(&content));
        let sidebar = self.sidebar(&title);
        self.settings.controls.bind_property("sensitive", &sidebar, "sensitive").sync_create().build();
        self.split.set_sidebar(Some(&sidebar));

        self.list.set_factory(Some(&self.factory()));
        let main = Rc::downgrade(self);
        self.list.connect_activate(move |_, position| {
            let Some(main) = main.upgrade() else { return };
            let rows = main.rows.borrow().clone();
            let Some(row) = rows.and_then(|rows| rows.row(position)) else {
                return;
            };
            if row.is_expandable() {
                row.set_expanded(!row.is_expanded());
            } else if let Some(node) = node(&row) {
                Dialog::show(&main.app, &node.path, main.mode(&node.path), &main.held(&node.path));
            }
        });
        let app = Rc::clone(&self.app);
        let action = gtk::CallbackAction::new(move |list, _| {
            let line = list.focus_child().and_then(|row| row.first_child());
            let row = line.and_then(|line| line.first_child()).and_downcast::<gtk::TreeExpander>();
            match row.and_then(|row| node(&row.list_row()?)) {
                Some(node) if matches!(node.kind, Kind::Secret(_)) => app.copy_name(&node.path),
                _ => return glib::Propagation::Proceed,
            }
            glib::Propagation::Stop
        });
        let trigger = gtk::ShortcutTrigger::parse_string("<Control>c");
        let keys = gtk::ShortcutController::new();
        keys.add_shortcut(gtk::Shortcut::new(trigger, Some(action)));
        self.list.add_controller(keys);
        let main = Rc::downgrade(self);
        self.search.connect_changed(move |_| {
            if let Some(main) = main.upgrade() {
                main.fill(false);
            }
        });
    }

    fn header(self: &Rc<Self>, title: &gtk::Label) -> adw::HeaderBar {
        let toggle = kit::icon_button("sidebar-show", "Show the sidebar");
        let mark = kit::label("!", "backup-mark header-mark");
        mark.set_visible(false);
        mark.set_can_target(false);
        mark.set_halign(gtk::Align::End);
        mark.set_valign(gtk::Align::Start);
        mark.set_margin_top(3);
        mark.set_margin_end(3);
        mark.update_property(&[gtk::accessible::Property::Label("Backup needed")]);
        self.settings_indicator.bind_property("visible", &mark, "visible").sync_create().build();
        let toggle_wrap = gtk::Overlay::new();
        toggle_wrap.set_child(Some(&toggle));
        toggle_wrap.add_overlay(&mark);
        let split = self.split.clone();
        toggle.connect_clicked(move |_| split.set_show_sidebar(!split.shows_sidebar()));
        let button = toggle.clone();
        self.split.connect_show_sidebar_notify(move |split| {
            let verb = if split.shows_sidebar() { "Hide" } else { "Show" };
            kit::set_name(&button, &format!("{verb} the sidebar"));
        });
        let lock = kit::class(kit::icon_button("system-lock-screen", "Lock the vault"), "header-action");
        let app = Rc::clone(&self.app);
        lock.connect_clicked(move |_| {
            let app = Rc::clone(&app);
            glib::spawn_future_local(async move { app.lock().await });
        });
        let add = kit::class(kit::icon_button("list-add", "Add secret"), "primary header-action");
        let app = Rc::clone(&self.app);
        add.connect_clicked(move |_| Dialog::add(&app));
        let main = Rc::downgrade(self);
        self.fold.connect_clicked(move |_| {
            if let Some(main) = main.upgrade() {
                main.fold_all();
            }
        });

        let header = adw::HeaderBar::builder().show_title(false).show_start_title_buttons(false).build();
        header.pack_start(&toggle_wrap);
        header.pack_start(title);
        header.pack_start(&self.search);
        header.pack_end(&lock);
        header.pack_end(&add);
        header.pack_end(&self.fold);
        for button in [&toggle, &lock] {
            self.settings.controls.bind_property("sensitive", button, "sensitive").sync_create().build();
        }
        for (widget, name) in [(self.search.upcast_ref::<gtk::Widget>(), "visible"), (add.upcast_ref(), "visible")] {
            let pages = &self.pages;
            pages.bind_property("visible-child-name", widget, name).transform_to(|_, page: &str| Some(page == "Secrets")).sync_create().build();
        }
        let main = Rc::downgrade(self);
        self.pages.connect_visible_child_name_notify(move |_| {
            if let Some(main) = main.upgrade() {
                main.show_fold();
            }
        });

        let limit = adw::BreakpointCondition::new_length(adw::BreakpointConditionLengthType::MaxWidth, 640.0, adw::LengthUnit::Px);
        let narrow = adw::Breakpoint::new(limit);
        narrow.add_setter(&self.split, "collapsed", Some(&true.to_value()));
        narrow.add_setter(&self.search, "width-request", Some(&90.to_value()));
        self.bin.add_breakpoint(narrow);
        header
    }

    fn sidebar(self: &Rc<Self>, title: &gtk::Label) -> adw::ToolbarView {
        // GTK can change the focused row when the sidebar reappears after a resize.
        let tabs = gtk::ListBox::builder().selection_mode(gtk::SelectionMode::None).margin_top(6).build();
        for (icon, name) in [("dialog-password", "Secrets"), ("emblem-system", "Settings")] {
            let image = gtk::Image::from_icon_name(&format!("{icon}-symbolic"));
            let label = kit::label(name, "");
            label.set_hexpand(true);
            let tab = if name == "Settings" {
                kit::row(11, &[image.upcast_ref(), label.upcast_ref(), self.settings_indicator.upcast_ref()])
            } else {
                kit::row(11, &[image.upcast_ref(), label.upcast_ref()])
            };
            let row = gtk::ListBoxRow::builder().child(&tab).build();
            row.update_state(&[gtk::accessible::State::Selected(Some(name == "Secrets"))]);
            if name == "Secrets" {
                row.add_css_class("current");
            }
            tabs.append(&row);
        }
        let (main, title) = (Rc::downgrade(self), title.clone());
        tabs.connect_row_activated(move |tabs, row| {
            let Some(main) = main.upgrade() else { return };
            for index in 0..2 {
                if let Some(tab) = tabs.row_at_index(index) {
                    let current = index == row.index();
                    if current {
                        tab.add_css_class("current");
                    } else {
                        tab.remove_css_class("current");
                    }
                    tab.update_state(&[gtk::accessible::State::Selected(Some(current))]);
                }
            }
            let page = ["Secrets", "Settings"][row.index().clamp(0, 1) as usize];
            main.pages.set_visible_child_name(page);
            title.set_label(page);
            if main.split.is_collapsed() {
                main.split.set_show_sidebar(false);
            }
        });

        let brand = kit::row(9, &[kit::logo(26).upcast_ref(), kit::label("envault", "ttl").upcast_ref()]);
        brand.set_margin_start(12);
        let header = adw::HeaderBar::builder().show_title(false).show_start_title_buttons(false).show_end_title_buttons(false).build();
        header.pack_start(&brand);
        let sidebar = adw::ToolbarView::builder().content(&tabs).build();
        sidebar.add_top_bar(&header);
        kit::class(sidebar, "side")
    }

    /// Reads the vault through the daemon and shows what changed.
    pub async fn load(self: &Rc<Self>) -> Result<()> {
        let app = &self.app;
        let Reply::Names(secrets) = app.send(|password| Request::ListAll { password }).await? else {
            return Err(Error::version_mismatch());
        };
        let Reply::Approvals { held, .. } = app.send(|_| Request::Approvals).await? else {
            return Err(Error::version_mismatch());
        };
        let Reply::Items(items) = app.send(|password| Request::Items { password }).await? else {
            return Err(Error::version_mismatch());
        };
        self.items.replace(items);
        self.settings.load().await?;
        self.settings_indicator.set_visible(!secrets.is_empty() && self.settings.backup_is_stale());
        let is_same = *self.secrets.borrow() == secrets && *self.held.borrow() == held;
        if is_same && self.rows.borrow().is_some() {
            return Ok(());
        }
        self.secrets.replace(secrets);
        self.held.replace(held);
        self.fill(true);
        Ok(())
    }

    pub fn secret_count(&self) -> usize {
        self.secrets.borrow().len()
    }

    pub fn held(&self, path: &str) -> Vec<Mapping> {
        let held = self.held.borrow();
        let held = held.iter().filter(|mapping| mapping.secret == path);
        held.cloned().collect()
    }

    pub fn new_mode(&self, path: &str) -> Mode {
        let items = self.items.borrow();
        let item = items.get(vault::split_name(path).0);
        item.map_or(Mode::Always, |item| item.kind.new_mode())
    }

    pub fn mode(&self, path: &str) -> Mode {
        let secrets = self.secrets.borrow();
        let found = secrets.iter().find(|(name, _)| name == path);
        found.map_or(Mode::Always, |(_, mode)| *mode)
    }

    fn fill(self: &Rc<Self>, keep_place: bool) {
        let wanted = self.search.text();
        let wanted = wanted.trim();
        let nodes = if wanted.is_empty() {
            self.list.remove_css_class("flat");
            tree::build(&self.secrets.borrow())
        } else {
            self.list.add_css_class("flat");
            tree::find(&self.secrets.borrow(), wanted)
        };
        let page = if !nodes.is_empty() {
            "list"
        } else if wanted.is_empty() {
            "empty"
        } else {
            "nothing"
        };
        self.results.set_visible_child_name(page);
        self.nothing.set_label(&format!("No secret matches “{wanted}”"));

        let place = self.scroller.vadjustment();
        let top = place.value();
        let rows = gtk::TreeListModel::new(store(&nodes), false, false, |item| match &node_of(item)?.kind {
            Kind::Prefix { nodes, .. } => Some(store(nodes).upcast()),
            Kind::Secret(_) => None,
        });
        let mut position = 0;
        while let Some(row) = rows.row(position) {
            self.open_row(&row);
            position += 1;
        }
        self.list.set_model(Some(&gtk::NoSelection::new(Some(rows.clone()))));
        self.rows.replace(Some(rows));
        self.show_fold();
        if keep_place {
            glib::idle_add_local_once(move || place.set_value(top));
        }
    }

    /// Opens a prefix unless the User closed it.
    fn open_row(&self, row: &gtk::TreeListRow) {
        let is_closed = node(row).is_some_and(|node| self.app.closed.borrow().contains(&node.path));
        if row.is_expandable() && !is_closed {
            row.set_expanded(true);
        }
    }

    fn opened_or_closed(&self, row: &gtk::TreeListRow) {
        let Some(node) = node(row) else { return };
        if row.is_expanded() {
            self.app.closed.borrow_mut().remove(&node.path);
            let mut child = 0;
            while let Some(row) = row.child_row(child) {
                self.open_row(&row);
                child += 1;
            }
        } else {
            self.app.closed.borrow_mut().insert(node.path.clone());
        }
        self.show_fold();
    }

    fn fold_all(self: &Rc<Self>) {
        let is_open = self.app.closed.borrow().is_empty();
        self.app.closed.borrow_mut().clear();
        if is_open {
            let mut open = tree::build(&self.secrets.borrow());
            while let Some(node) = open.pop() {
                if let Kind::Prefix { nodes, .. } = &node.kind {
                    self.app.closed.borrow_mut().insert(node.path.clone());
                    open.extend(nodes.iter().cloned());
                }
            }
        }
        self.fill(false);
    }

    fn show_fold(&self) {
        let is_open = self.app.closed.borrow().is_empty();
        let (text, icon) = if is_open { ("Collapse all", "pan-up-symbolic") } else { ("Expand all", "pan-down-symbolic") };
        self.fold.set_icon_name(icon);
        kit::set_name(&self.fold, text);
        let is_tree = self.search.text().trim().is_empty() && !self.secrets.borrow().is_empty();
        let is_list = self.pages.visible_child_name().as_deref() == Some("Secrets");
        self.fold.set_visible(is_tree && is_list);
    }

    fn factory(self: &Rc<Self>) -> gtk::SignalListItemFactory {
        let factory = gtk::SignalListItemFactory::new();
        let watched = Rc::new(RefCell::new(std::collections::HashMap::new()));
        let (main, handlers) = (Rc::downgrade(self), Rc::clone(&watched));
        factory.connect_bind(move |_, item| {
            let Some(main) = main.upgrade() else { return };
            let Some((item, row)) = parts(item) else {
                return;
            };
            let Some(node) = node(&row) else { return };
            let expander = gtk::TreeExpander::new();
            expander.set_list_row(Some(&row));
            item.set_child(Some(&main.line(&node, &expander)));
            if row.is_expandable() {
                let main = Rc::downgrade(&main);
                let handler = row.connect_expanded_notify(move |row| {
                    if let Some(main) = main.upgrade() {
                        main.opened_or_closed(row);
                    }
                });
                handlers.borrow_mut().insert(item, (row, handler));
            }
        });
        factory.connect_unbind(move |_, item| {
            let Some(item) = item.downcast_ref::<gtk::ListItem>() else {
                return;
            };
            if let Some((row, handler)) = watched.borrow_mut().remove(item) {
                row.disconnect(handler);
            }
            item.set_child(None::<&gtk::Widget>);
        });
        factory
    }

    fn line(self: &Rc<Self>, node: &Rc<Node>, expander: &gtk::TreeExpander) -> gtk::Box {
        // GTK's TreeExpander passes Tab to its child only when focus enters.
        let line = kit::row(6, &[expander.upcast_ref()]);
        match &node.kind {
            Kind::Prefix { count, .. } => {
                expander.set_child(Some(&kit::row(9, &[kit::label(&node.name, "pfx").upcast_ref(), kit::label(&count.to_string(), "n").upcast_ref()])))
            }
            Kind::Secret(mode) => {
                expander.set_hexpand(true);
                expander.set_focusable(false);
                let name = kit::label(&node.name, "mono strong");
                if !self.search.text().trim().is_empty() {
                    let prefix = node.path.strip_suffix(&node.name).unwrap_or_default();
                    let light = format!("<span weight=\"normal\" alpha=\"72%\">{prefix}</span>");
                    name.set_markup(&format!("{light}{}", node.name));
                }
                // The name takes the width that is left, and the tooltip holds all of it.
                name.set_ellipsize(pango::EllipsizeMode::Middle);
                name.set_width_chars(8);
                let state =
                    if self.held(&node.path).is_empty() { kit::label(kit::mode_text(*mode), "mode") } else { kit::label("Allowed until lock", "okw") };
                let ui = gtk::Builder::from_string(include_str!("../data/copy-actions.ui"));
                let named = ui.object::<gtk::Button>("name").expect("name button");
                named.set_child(Some(&name));
                kit::set_name(&named, &format!("Copy the name {} (Ctrl+C)", node.path));
                let (app, path) = (Rc::clone(&self.app), node.path.clone());
                named.connect_clicked(move |_| app.copy_name(&path));
                let copy = ui.object::<gtk::Button>("value").expect("value button");
                kit::set_name(&copy, &format!("Copy the value of {}", node.path));
                let (main, path) = (Rc::downgrade(self), node.path.clone());
                copy.connect_clicked(move |_| {
                    if let Some(main) = main.upgrade() {
                        main.copy(path.clone());
                    }
                });
                expander.set_child(ui.object::<gtk::Box>("title").as_ref());
                line.append(&state);
                line.append(&ui.object::<gtk::Box>("actions").expect("copy actions"));
            }
        }
        line.set_tooltip_text(Some(&node.path));
        line
    }

    fn copy(&self, path: String) {
        let app = Rc::clone(&self.app);
        glib::spawn_future_local(async move {
            match value(&app, &path).await {
                Ok(value) => app.copy(&value),
                Err(error) => app.toast(&kit::sentence(&error.message)),
            }
        });
    }
}

pub async fn value(app: &Rc<App>, path: &str) -> Result<Secret> {
    let show = |password| Request::Show { name: path.to_owned(), password };
    match app.send(show).await? {
        Reply::Value(value) => Ok(value),
        _ => Err(Error::version_mismatch()),
    }
}

fn parts(item: &glib::Object) -> Option<(gtk::ListItem, gtk::TreeListRow)> {
    let item = item.downcast_ref::<gtk::ListItem>()?;
    Some((item.clone(), item.item()?.downcast().ok()?))
}

fn store(nodes: &[Rc<Node>]) -> gio::ListStore {
    let items = nodes.iter().map(|node| glib::BoxedAnyObject::new(Rc::clone(node)));
    items.collect()
}

fn node(row: &gtk::TreeListRow) -> Option<Rc<Node>> {
    node_of(&row.item()?)
}

fn node_of(item: &glib::Object) -> Option<Rc<Node>> {
    let item = item.downcast_ref::<glib::BoxedAnyObject>()?;
    Some(Rc::clone(&item.borrow::<Rc<Node>>()))
}
