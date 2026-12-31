//! The main view: the sidebar, the list of secrets and the settings.

use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

use adw::prelude::*;
use envault::{
    error::{Error, Result},
    ipc::{Reply, Request, Secret, SyncState},
    mapping::Mapping,
    vault::{self, Item, ItemType, Mode},
};
use gtk::{gio, glib, pango};

use crate::{
    app::App,
    bitwarden, connect, item, kit, moving,
    secret::Dialog,
    server,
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
    /// Shown while no vault holds a secret, below the vault rows.
    empty: gtk::Box,
    no_secrets: gtk::Label,
    add_first: gtk::Button,
    nothing: gtk::Label,
    settings: Rc<SettingsPage>,
    settings_indicator: gtk::Label,
    secrets: RefCell<Vec<(String, Mode)>>,
    held: RefCell<Vec<Mapping>>,
    vaults: RefCell<Vec<(String, SyncState)>>,
    /// The vaults that already asked for their new password.
    asked: RefCell<BTreeSet<String>>,
    server: Rc<server::Page>,
    tabs: gtk::ListBox,
    title: gtk::Label,
    items: RefCell<BTreeMap<String, Item>>,
    /// The secrets that ask for the master password before the app shows or copies them.
    marked: RefCell<BTreeSet<String>>,
    /// The type that the list shows: `None` is all, `Some(None)` plain secrets.
    kind: Cell<Option<Option<ItemType>>>,
    kinds: gtk::Box,
    add_kind: gtk::Button,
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
            empty: kit::column(8, &[]),
            no_secrets: kit::label("", "dim"),
            add_first: kit::button("Add a secret", "ghost"),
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
            vaults: RefCell::default(),
            asked: RefCell::default(),
            server: server::Page::new(app),
            // GTK can change the focused row when the sidebar reappears after a resize.
            tabs: gtk::ListBox::builder().selection_mode(gtk::SelectionMode::None).margin_top(6).build(),
            title: kit::label("Secrets", "ttl"),
            items: RefCell::default(),
            marked: RefCell::default(),
            kind: Cell::default(),
            kinds: kit::class(kit::row(3, &[]), "modes kinds"),
            add_kind: kit::button("", "ghost"),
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
        self.no_secrets.set_xalign(0.5);
        self.add_first.set_halign(gtk::Align::Center);
        let app = Rc::clone(&self.app);
        self.add_first.connect_clicked(move |_| Dialog::add(&app));
        // Clearing the search can leave a type that holds nothing.
        self.add_kind.set_halign(gtk::Align::Center);
        self.search.bind_property("text", &clear, "visible").transform_to(|_, text: String| Some(!text.trim().is_empty())).sync_create().build();
        self.search.bind_property("text", &self.add_kind, "visible").transform_to(|_, text: String| Some(text.trim().is_empty())).sync_create().build();
        let nothing = kit::column(4, &[self.nothing.upcast_ref(), clear.upcast_ref(), self.add_kind.upcast_ref()]);
        nothing.set_valign(gtk::Align::Center);
        let (import, hint) = setup::import_action(&self.app, None);
        import.set_halign(gtk::Align::Center);
        hint.set_justify(gtk::Justification::Center);
        let (from_bitwarden, bitwarden_hint) = bitwarden::button(&self.app, None);
        from_bitwarden.set_halign(gtk::Align::Center);
        bitwarden_hint.set_justify(gtk::Justification::Center);
        bitwarden_hint.set_halign(gtk::Align::Center);
        for part in [
            self.no_secrets.upcast_ref::<gtk::Widget>(),
            self.add_first.upcast_ref(),
            import.upcast_ref(),
            hint.upcast_ref(),
            from_bitwarden.upcast_ref(),
            bitwarden_hint.upcast_ref(),
        ] {
            self.empty.append(part);
        }
        self.empty.set_halign(gtk::Align::Center);
        self.empty.set_valign(gtk::Align::Center);
        self.scroller.set_propagate_natural_height(true);
        self.results.add_named(&kit::column(0, &[self.scroller.upcast_ref(), self.empty.upcast_ref()]), Some("list"));
        self.results.add_named(&nothing, Some("nothing"));
        self.results.set_vexpand(true);
        self.pages.add_named(&kit::column(0, &[self.kind_bar().upcast_ref(), self.results.upcast_ref()]), Some("Secrets"));
        self.pages.add_named(self.settings.widget(), Some("Settings"));

        self.pages.add_named(self.server.widget(), Some("Server"));
        let title = self.title.clone();
        let content = adw::ToolbarView::builder().content(&self.pages).build();
        content.add_top_bar(&self.header(&title));
        self.split.set_content(Some(&content));
        let sidebar = self.sidebar();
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
            } else if let Some(node) = node(&row)
                && matches!(node.kind, Kind::Secret(_))
            {
                // An empty vault row is not expandable either.
                let (opened, path) = (Rc::clone(&main), node.path.clone());
                let show = move || Dialog::show(&opened.app, &path, opened.mode(&path), &opened.held(&path));
                main.guard(&node.path, &format!("{} asks for your master password.", node.path), show);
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
        let menu = gio::Menu::new();
        menu.append(Some("Secret"), Some("app.add-secret"));
        for kind in item::KINDS {
            menu.append(Some(item::kind_text(kind)), Some(&format!("app.add-{}", kind.name())));
        }
        let add = gtk::MenuButton::builder().icon_name("list-add-symbolic").menu_model(&menu).valign(gtk::Align::Center).tooltip_text("Add").build();
        add.update_property(&[gtk::accessible::Property::Label("Add")]);
        let add = kit::class(add, "primary header-action");
        let main = Rc::downgrade(self);
        self.fold.connect_clicked(move |_| {
            if let Some(main) = main.upgrade() {
                main.fold_all();
            }
        });

        let header = adw::HeaderBar::builder().show_title(false).show_start_title_buttons(false).build();
        header.pack_start(&toggle_wrap);
        // A server's page opens from its row in the tree, so it needs the way back.
        let back = kit::class(kit::icon_button("go-previous", "Back to Secrets"), "header-action");
        let main = Rc::downgrade(self);
        back.connect_clicked(move |_| {
            if let Some(main) = main.upgrade() {
                main.go("Secrets", "Secrets");
            }
        });
        let pages = &self.pages;
        pages.bind_property("visible-child-name", &back, "visible").transform_to(|_, page: &str| Some(page == "Server")).sync_create().build();
        header.pack_start(&back);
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

    fn sidebar(self: &Rc<Self>) -> adw::ToolbarView {
        let tabs = self.tabs.clone();
        self.show_tabs();
        let main = Rc::downgrade(self);
        tabs.connect_row_activated(move |_, row| {
            let Some(main) = main.upgrade() else { return };
            let name = row.widget_name();
            match row.index() {
                0 => main.go("Secrets", "Secrets"),
                1 => main.go("Settings", "Settings"),
                _ => main.show_server(&name),
            }
        });

        let brand = kit::row(9, &[kit::logo(26).upcast_ref(), kit::label("envault", "ttl").upcast_ref()]);
        brand.set_margin_start(12);
        let header = adw::HeaderBar::builder().show_title(false).show_start_title_buttons(false).show_end_title_buttons(false).build();
        header.pack_start(&brand);
        let scroller = gtk::ScrolledWindow::builder().hscrollbar_policy(gtk::PolicyType::Never).child(&tabs).build();
        let sidebar = adw::ToolbarView::builder().content(&scroller).build();
        sidebar.add_top_bar(&header);
        kit::class(sidebar, "side")
    }

    /// Secrets, Settings, then one page for each server vault.
    fn show_tabs(&self) {
        let names: Vec<_> = self.vaults.borrow().iter().map(|(name, _)| name.clone()).collect();
        while let Some(row) = self.tabs.row_at_index(0) {
            self.tabs.remove(&row);
        }
        let fixed = [("dialog-password", "Secrets"), ("emblem-system", "Settings")];
        let servers = names.iter().map(|name| ("network-server", name.as_str()));
        for (icon, name) in fixed.into_iter().chain(servers) {
            let image = gtk::Image::from_icon_name(&format!("{icon}-symbolic"));
            let label = kit::label(name, "");
            label.set_hexpand(true);
            label.set_ellipsize(pango::EllipsizeMode::End);
            let tab = kit::row(11, &[image.upcast_ref(), label.upcast_ref()]);
            if name == "Settings" && self.settings_indicator.parent().is_none() {
                tab.append(&self.settings_indicator);
            }
            let row = gtk::ListBoxRow::builder().child(&tab).name(name).build();
            self.tabs.append(&row);
        }
        self.mark_tab();
    }

    fn mark_tab(&self) {
        let page = self.pages.visible_child_name();
        let server = self.server.name();
        let mut index = 0;
        while let Some(row) = self.tabs.row_at_index(index) {
            let current = match page.as_deref() {
                Some("Server") => index > 1 && row.widget_name() == server,
                Some("Settings") => index == 1,
                _ => index == 0,
            };
            if current {
                row.add_css_class("current");
            } else {
                row.remove_css_class("current");
            }
            row.update_state(&[gtk::accessible::State::Selected(Some(current))]);
            index += 1;
        }
    }

    fn go(&self, page: &str, title: &str) {
        self.pages.set_visible_child_name(page);
        self.title.set_label(title);
        // Only a server's name can be long enough to give way to the controls.
        let is_server = page == "Server";
        self.title.set_ellipsize(if is_server { pango::EllipsizeMode::End } else { pango::EllipsizeMode::None });
        self.title.set_tooltip_text(is_server.then_some(title));
        self.mark_tab();
        if self.split.is_collapsed() {
            self.split.set_show_sidebar(false);
        }
    }

    pub fn show_server(&self, name: &str) {
        self.server.show(name);
        self.go("Server", name);
    }

    pub fn vaults(&self) -> Vec<(String, SyncState)> {
        self.vaults.borrow().clone()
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
        let Reply::SyncStatus(vaults) = app.send(|_| Request::SyncStatus { wait: false }).await? else {
            return Err(Error::version_mismatch());
        };
        let vaults: Vec<_> = vaults.into_iter().collect();
        let Reply::Items { items, reprompt } = app.send(|password| Request::Items { password }).await? else {
            return Err(Error::version_mismatch());
        };
        let has_same_items = *self.items.borrow() == items;
        self.items.replace(items);
        self.marked.replace(reprompt);
        self.settings.load().await?;
        // Only the local vault needs a backup, the server keeps the history of the others.
        self.settings_indicator.set_visible(local_count(&secrets, &vaults) > 0 && self.settings.backup_is_stale());
        let has_same_vaults = *self.vaults.borrow() == vaults;
        let is_same = has_same_vaults && has_same_items && *self.secrets.borrow() == secrets && *self.held.borrow() == held;
        if is_same && self.rows.borrow().is_some() {
            return Ok(());
        }
        self.secrets.replace(secrets);
        self.held.replace(held);
        self.vaults.replace(vaults);
        if !has_same_vaults {
            self.show_vaults();
        }
        self.fill(true);
        // After the rebuild, which reports a row that goes away as closed.
        let secrets = self.secrets.borrow();
        self.app.closed.borrow_mut().retain(|path| secrets.iter().any(|(name, _)| name.starts_with(path.as_str())));
        drop(secrets);
        self.show_fold();
        Ok(())
    }

    fn show_vaults(self: &Rc<Self>) {
        let vaults = self.vaults();
        self.show_tabs();
        if self.pages.visible_child_name().as_deref() == Some("Server") {
            let name = self.server.name();
            if vaults.iter().any(|(vault, _)| *vault == name) {
                self.server.show(&name);
            } else {
                self.go("Secrets", "Secrets");
            }
        }
        for (name, state) in vaults {
            if state == SyncState::NewPassword && self.asked.borrow_mut().insert(name.clone()) {
                connect::new_password(&self.app, &name);
            }
        }
    }

    /// The daemon checks each server after an unlock, which can take a few seconds.
    pub fn load_checked(self: &Rc<Self>) {
        let app = Rc::clone(&self.app);
        glib::spawn_future_local(async move {
            if app.send(|_| Request::SyncStatus { wait: true }).await.is_ok() {
                app.reload();
            }
        });
    }

    /// The secrets of this computer's own vault, which a restore replaces.
    pub fn secret_count(&self) -> usize {
        local_count(&self.secrets.borrow(), &self.vaults.borrow())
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

    pub fn item(&self, prefix: &str) -> Option<Item> {
        self.items.borrow().get(prefix).cloned()
    }

    pub fn has(&self, path: &str) -> bool {
        self.secrets.borrow().iter().any(|(name, _)| name == path)
    }

    /// Whether a prefix is an item or has secrets directly under it.
    pub fn holds(&self, prefix: &str) -> bool {
        self.items.borrow().contains_key(prefix) || self.secrets.borrow().iter().any(|(name, _)| vault::split_name(name).0 == prefix)
    }

    pub fn reprompt(&self, path: &str) -> bool {
        self.marked.borrow().contains(path)
    }

    /// Runs `then`, after the master password if the secret asks for it.
    fn guard(&self, path: &str, reason: &str, then: impl Fn() + 'static) {
        if self.reprompt(path) {
            self.app.confirm(reason, then);
        } else {
            then();
        }
    }

    fn kind_bar(self: &Rc<Self>) -> gtk::Box {
        let kinds = [(None, "All"), (Some(None), "Secret")];
        let kinds = kinds.into_iter().chain(item::KINDS.map(|kind| (Some(Some(kind)), item::kind_text(kind))));
        let mut first: Option<gtk::ToggleButton> = None;
        for (kind, text) in kinds {
            let button = gtk::ToggleButton::builder().label(text).hexpand(true).active(first.is_none()).build();
            button.set_group(first.as_ref());
            let main = Rc::downgrade(self);
            button.connect_toggled(move |button| {
                if button.is_active()
                    && let Some(main) = main.upgrade()
                {
                    main.kind.set(kind);
                    main.fill(false);
                }
            });
            self.kinds.append(&button);
            first.get_or_insert(button);
        }
        self.kinds.set_homogeneous(true);
        self.kinds.clone()
    }

    fn chosen(&self) -> (Vec<(String, Mode)>, Vec<String>) {
        let items = self.items.borrow();
        let kind = self.kind.get();
        let is_chosen = |prefix: &str| kind.is_none_or(|kind| items.get(prefix).map(|item| item.kind) == kind);
        let secrets = self.secrets.borrow().iter().filter(|(name, _)| is_chosen(vault::split_name(name).0)).cloned().collect();
        let prefixes = items.keys().filter(|prefix| is_chosen(prefix)).cloned().collect();
        (secrets, prefixes)
    }

    fn tree(&self) -> Vec<Rc<Node>> {
        let (secrets, items) = self.chosen();
        let items: Vec<_> = items.iter().map(String::as_str).collect();
        tree::vaults(&secrets, &items, &self.vaults.borrow())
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
            self.tree()
        } else {
            self.list.add_css_class("flat");
            tree::find(&self.chosen().0, wanted)
        };
        let kind = self.kind.get();
        let holds_nothing = self.secrets.borrow().is_empty() && self.items.borrow().is_empty();
        self.kinds.set_visible(!holds_nothing);
        // A hidden filter must not stay on. Choosing All fills the list again.
        if holds_nothing
            && kind.is_some()
            && let Some(all) = self.kinds.first_child().and_downcast::<gtk::ToggleButton>()
        {
            return all.set_active(true);
        }
        let page = if !nodes.is_empty() || wanted.is_empty() && kind.is_none() { "list" } else { "nothing" };
        // A vault that waits for its password may hold secrets.
        let is_closed = self.vaults.borrow().iter().any(|(_, state)| *state == SyncState::NewPassword);
        let is_empty = wanted.is_empty() && holds_nothing && !is_closed;
        let has_vaults = !self.vaults.borrow().is_empty();
        self.no_secrets.set_label(if has_vaults { "No secrets yet" } else { "The vault holds no secrets" });
        self.add_first.set_visible(has_vaults);
        self.empty.set_visible(is_empty);
        self.empty.set_vexpand(is_empty);
        self.scroller.set_visible(!nodes.is_empty());
        self.scroller.set_vexpand(!is_empty);
        self.results.set_visible_child_name(page);
        let noun = kind.map_or("secret", |kind| kind.map_or("secret", item::noun));
        self.nothing.set_label(&if wanted.is_empty() { format!("No {noun}s yet") } else { format!("No {noun} matches “{wanted}”") });
        self.add_kind.set_label(&format!("Add {}", kind.flatten().map_or_else(|| "a secret".to_owned(), item::a_noun)));
        self.add_kind.set_action_name(Some(&format!("app.add-{}", kind.flatten().map_or("secret", ItemType::name))));

        let place = self.scroller.vadjustment();
        let top = place.value();
        let rows = gtk::TreeListModel::new(store(&nodes), false, false, |item| Some(store(node_of(item)?.children()?).upcast()));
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
            let mut open = self.tree();
            while let Some(node) = open.pop() {
                if let Some(nodes) = node.children() {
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
        let is_tree = self.search.text().trim().is_empty() && !(self.secrets.borrow().is_empty() && self.vaults.borrow().is_empty());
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
            Kind::Vault { state, count, .. } => {
                let name = heading(&node.name);
                name.set_tooltip_text(Some(&node.name));
                let number = kit::label(&count.to_string(), "n");
                // A vault that could not be opened is not known to hold nothing.
                number.set_visible(*count > 0 || state.is_none_or(|state| state == SyncState::Current));
                expander.set_child(Some(&kit::row(9, &[name.upcast_ref(), number.upcast_ref()])));
                expander.set_hexpand(true);
                line.add_css_class("vault");
                if let Some(state) = state {
                    self.vault_controls(&line, &node.name, *state);
                }
            }
            Kind::Prefix { count, .. } => {
                expander.set_child(Some(&kit::row(9, &[heading(&node.name).upcast_ref(), kit::label(&count.to_string(), "n").upcast_ref()])));
                expander.set_hexpand(true);
                let prefix = node.path.trim_end_matches('/');
                if let Some(item) = self.item(prefix) {
                    let kind = kit::label(item::kind_text(item.kind), "mode");
                    // A shortened name ends right before it, next to the count.
                    kind.set_margin_start(8);
                    line.append(&kind);
                    let button = kit::button("Open", "link");
                    kit::set_name(&button, &format!("Open the {} {prefix}", item::noun(item.kind)));
                    button.set_focus_on_click(false);
                    let (main, prefix) = (Rc::downgrade(self), prefix.to_owned());
                    button.connect_clicked(move |_| {
                        if let Some(main) = main.upgrade() {
                            main.open_item(&prefix);
                        }
                    });
                    line.append(&button);
                }
                if !self.vaults.borrow().is_empty() && *count > 0 {
                    let button = kit::button("Move to…", "link");
                    kit::set_name(&button, &format!("Move every secret of {} to another vault", node.path));
                    button.set_focus_on_click(false);
                    let (app, path) = (Rc::clone(&self.app), node.path.clone());
                    button.connect_clicked(move |_| moving::show(&app, &path));
                    line.append(&button);
                }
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
        // A vault row has its own tooltips, on its name and its state.
        if !matches!(node.kind, Kind::Vault { .. }) {
            line.set_tooltip_text(Some(&node.path));
        }
        line
    }

    fn vault_controls(self: &Rc<Self>, line: &gtk::Box, name: &str, state: SyncState) {
        if state != SyncState::Current {
            // A button, so that the keyboard reaches the explanation on the vault's page.
            let text = kit::button(kit::state_text(state), "link errt");
            text.set_tooltip_text(kit::state_note(state));
            let (main, name) = (Rc::downgrade(self), name.to_owned());
            text.connect_clicked(move |_| {
                if let Some(main) = main.upgrade() {
                    main.show_server(&name);
                }
            });
            line.append(&text);
        }
        if state == SyncState::NewPassword {
            let enter = kit::button("Enter password", "link");
            let (app, name) = (Rc::clone(&self.app), name.to_owned());
            enter.connect_clicked(move |_| connect::new_password(&app, &name));
            line.append(&enter);
        }
        let settings = kit::icon_button("emblem-system", &format!("Settings of {name}"));
        let (main, name) = (Rc::downgrade(self), name.to_owned());
        settings.connect_clicked(move |_| {
            if let Some(main) = main.upgrade() {
                main.show_server(&name);
            }
        });
        line.append(&settings);
    }

    fn open_item(self: &Rc<Self>, prefix: &str) {
        let marked = self.marked.borrow().iter().any(|name| vault::split_name(name).0 == prefix);
        if marked {
            let (app, opened) = (Rc::clone(&self.app), prefix.to_owned());
            self.app.confirm(&format!("{prefix} asks for your master password."), move || item::show(&app, &opened));
        } else {
            item::show(&self.app, prefix);
        }
    }

    fn copy(&self, path: String) {
        let app = Rc::clone(&self.app);
        let reason = format!("Copying {path} asks for your master password.");
        self.guard(&path.clone(), &reason, move || {
            let (app, path) = (Rc::clone(&app), path.clone());
            glib::spawn_future_local(async move {
                match value(&app, &path).await {
                    Ok(value) => app.copy(&value),
                    Err(error) => app.toast(&kit::sentence(&error.message)),
                }
            });
        });
    }
}

fn local_count(secrets: &[(String, Mode)], vaults: &[(String, SyncState)]) -> usize {
    let is_local = |(path, _): &&(String, Mode)| !vaults.iter().any(|(vault, _)| path.split('/').next() == Some(vault));
    secrets.iter().filter(is_local).count()
}

/// A name that gives way to the controls beside it.
fn heading(text: &str) -> gtk::Label {
    let label = kit::label(text, "pfx");
    label.set_ellipsize(pango::EllipsizeMode::End);
    label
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
