use crate::vault::{EncryptedVault, PasswordEntry, SaveStatus, Vault, VaultData, VaultDirectory};
use ratatui::{
    crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span, Text},
    widgets::{Block, Cell, Paragraph, Row, Table, TableState, Wrap},
    DefaultTerminal, Frame,
};
use std::{borrow::Cow, io, time::Duration};
use zeroize::Zeroizing;

const FIELD_LABELS: [&str; 4] = ["Service", "Email", "Username", "Password"];
const MIN_COLUMNS: u16 = 44;
const MIN_ROWS: u16 = 18;
const ACCENT: Style = Style::new().fg(Color::Cyan).add_modifier(Modifier::BOLD);
const KEY_STYLE: Style = Style::new()
    .fg(Color::Black)
    .bg(Color::LightCyan)
    .add_modifier(Modifier::BOLD);

type Shortcut = (&'static str, &'static str);

pub fn run(
    terminal: &mut DefaultTerminal,
    directory: &VaultDirectory,
    encrypted: Option<EncryptedVault>,
) -> io::Result<()> {
    let mut session = match encrypted {
        Some(encrypted) => Session::Unlock {
            encrypted,
            input: Input::default(),
            error: String::new(),
        },
        None => Session::Setup(Setup::default()),
    };

    let mut area = terminal.draw(|frame| session.draw(frame))?.area;
    loop {
        if !event::poll(Duration::from_millis(250))? {
            // A size change can happen before the terminal event reader is listening.
            if terminal.size()? != area.as_size() {
                area = terminal.draw(|frame| session.draw(frame))?.area;
            }
            continue;
        }
        match event::read()? {
            Event::Key(key) if key.kind != KeyEventKind::Release => {
                if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
                    return Ok(());
                }
                if area.width < MIN_COLUMNS || area.height < MIN_ROWS {
                    continue;
                }
                if !session.handle_key(key, directory) {
                    return Ok(());
                }
            }
            Event::Paste(text) => {
                let text = Zeroizing::new(text);
                if area.width >= MIN_COLUMNS && area.height >= MIN_ROWS {
                    session.paste(&text);
                }
            }
            _ => {}
        }
        area = terminal.draw(|frame| session.draw(frame))?.area;
    }
}

enum Session {
    Unlock {
        encrypted: EncryptedVault,
        input: Input,
        error: String,
    },
    Setup(Setup),
    Open(Box<OpenSession>),
}

impl Session {
    fn handle_key(&mut self, key: KeyEvent, directory: &VaultDirectory) -> bool {
        let opened = match self {
            Self::Setup(setup) => {
                if key.code == KeyCode::Esc {
                    return false;
                }
                setup.handle_key(key, directory)
            }
            Self::Unlock {
                encrypted,
                input,
                error,
            } => match key.code {
                KeyCode::Esc => return false,
                KeyCode::Enter => {
                    let unlocked = encrypted.unlock(input.value());
                    *input = Input::default();
                    match unlocked {
                        Ok(vault) => Some(OpenSession::new(vault, directory, None)),
                        Err(cause) => {
                            *error = cause.to_string();
                            None
                        }
                    }
                }
                _ => {
                    input.handle_key(key);
                    None
                }
            },
            Self::Open(open) => return open.handle_key(key, directory),
        };
        if let Some(opened) = opened {
            *self = Self::Open(Box::new(opened));
        }
        true
    }

    fn paste(&mut self, text: &str) {
        match self {
            Self::Setup(setup) => setup.active_input().insert(text),
            Self::Unlock { input, .. } => input.insert(text),
            Self::Open(open) => match &mut open.screen {
                Screen::Form(form) => form.fields[form.focus].insert(text),
                Screen::Browse if open.searching => {
                    open.search.insert(text);
                    open.table.select(Some(0));
                }
                _ => {}
            },
        }
    }

    fn draw(&mut self, frame: &mut Frame) {
        let area = frame.area();
        if area.width < MIN_COLUMNS || area.height < MIN_ROWS {
            message(
                frame,
                area,
                "Resize the terminal to at least 44 × 18.\nCtrl+C quits.",
            );
            return;
        }
        let shortcuts = shortcut_lines(self.shortcuts(), area.width);
        let [header, body, status, controls] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Min(0),
            Constraint::Length(2),
            Constraint::Length(shortcuts.len() as u16),
        ])
        .areas(area);
        frame.render_widget(Paragraph::new("Password Manager").style(ACCENT), header);
        let notice = match self {
            Self::Setup(setup) => {
                setup.draw(frame, body);
                setup.error.as_str()
            }
            Self::Unlock { input, error, .. } => {
                render_input(
                    frame,
                    Rect { height: 3, ..body },
                    "Master passphrase",
                    input,
                    true,
                    true,
                );
                error.as_str()
            }
            Self::Open(open) => {
                open.draw(frame, body);
                open.notice.as_str()
            }
        };
        message(frame, status, notice);
        frame.render_widget(Paragraph::new(Text::from(shortcuts)), controls);
    }

    fn shortcuts(&self) -> &'static [Shortcut] {
        match self {
            Self::Setup(setup) if setup.confirming => &[
                ("Enter", "Create vault"),
                ("Tab", "Switch field"),
                ("Ctrl+U", "Clear field"),
                ("Esc", "Quit setup"),
            ],
            Self::Setup(_) => &[
                ("Enter", "Go to confirmation"),
                ("Tab", "Switch field"),
                ("Ctrl+U", "Clear field"),
                ("Esc", "Quit setup"),
            ],
            Self::Unlock { .. } => &[
                ("Enter", "Unlock vault"),
                ("Ctrl+U", "Clear passphrase"),
                ("Esc", "Quit"),
            ],
            Self::Open(open) => open.shortcuts(),
        }
    }
}

#[derive(Default)]
struct Setup {
    passphrase: Input,
    confirmation: Input,
    confirming: bool,
    error: String,
}

impl Setup {
    fn active_input(&mut self) -> &mut Input {
        if self.confirming {
            &mut self.confirmation
        } else {
            &mut self.passphrase
        }
    }

    fn handle_key(&mut self, key: KeyEvent, directory: &VaultDirectory) -> Option<OpenSession> {
        match key.code {
            KeyCode::Tab | KeyCode::BackTab => self.confirming = !self.confirming,
            KeyCode::Enter if !self.confirming => self.confirming = true,
            KeyCode::Enter => {
                let passphrase = self.passphrase.value();
                if passphrase.trim().is_empty() {
                    self.error = "Enter a master passphrase.".into();
                    self.confirming = false;
                } else if passphrase != self.confirmation.value() {
                    self.error = "The passphrases differ.".into();
                    self.confirmation = Input::default();
                } else {
                    match Vault::create(directory, passphrase) {
                        Ok((vault, status)) => {
                            return Some(OpenSession::new(vault, directory, Some(status)));
                        }
                        Err(error) => self.error = format!("Could not create the vault. {error}"),
                    }
                }
            }
            _ => self.active_input().handle_key(key),
        }
        None
    }

    fn draw(&self, frame: &mut Frame, area: Rect) {
        let [help, first, second, _] = Layout::vertical([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(0),
        ])
        .areas(area);
        message(
            frame,
            help,
            "Create an encrypted vault. Choose a long master passphrase and keep it somewhere safe.",
        );
        render_input(
            frame,
            first,
            "Master passphrase",
            &self.passphrase,
            !self.confirming,
            true,
        );
        render_input(
            frame,
            second,
            "Confirm passphrase",
            &self.confirmation,
            self.confirming,
            true,
        );
    }
}

struct OpenSession {
    vault: Vault,
    screen: Screen,
    search: Input,
    searching: bool,
    table: TableState,
    notice: String,
}

enum Screen {
    Browse,
    Form(EntryForm),
    Reveal(usize),
    Delete(usize),
    Import {
        entries: Vec<PasswordEntry>,
        skip_header: bool,
    },
}

impl OpenSession {
    fn new(vault: Vault, directory: &VaultDirectory, created: Option<SaveStatus>) -> Self {
        let notice = match created {
            Some(SaveStatus::DirectorySyncFailed(error)) => sync_warning(error),
            _ if !vault.data().legacy_imported => match directory.legacy_exists() {
                Ok(true) => "Legacy passwords.json found. Press i to review an import.".into(),
                Ok(false) => String::new(),
                Err(error) => format!("Could not check for legacy entries. {error}"),
            },
            _ => String::new(),
        };
        Self {
            vault,
            screen: Screen::Browse,
            search: Input::default(),
            searching: false,
            table: TableState::default().with_selected(Some(0)),
            notice,
        }
    }

    fn matching_entries(&self) -> Vec<usize> {
        let query = self.search.value().to_lowercase();
        self.vault
            .data()
            .entries
            .iter()
            .enumerate()
            .filter(|(_, entry)| {
                query.is_empty()
                    || [&entry.service, &entry.email, &entry.username]
                        .iter()
                        .any(|value| value.to_lowercase().contains(&query))
            })
            .map(|(index, _)| index)
            .collect()
    }

    fn handle_key(&mut self, key: KeyEvent, directory: &VaultDirectory) -> bool {
        let current = std::mem::replace(&mut self.screen, Screen::Browse);
        self.screen = match current {
            Screen::Browse => {
                if key.code == KeyCode::Char('q') && !self.searching {
                    return false;
                }
                self.browse_key(key, directory)
            }
            Screen::Form(mut form) => match key.code {
                KeyCode::Esc => Screen::Browse,
                KeyCode::Enter => {
                    let mut candidate = self.vault.data().clone();
                    let entry = form.entry();
                    let message = match form.index {
                        Some(index) => {
                            candidate.entries[index] = entry;
                            "Entry updated."
                        }
                        None => {
                            candidate.entries.push(entry);
                            "Entry added."
                        }
                    };
                    if self.commit(directory, candidate, message) {
                        Screen::Browse
                    } else {
                        Screen::Form(form)
                    }
                }
                _ => {
                    form.handle_key(key);
                    Screen::Form(form)
                }
            },
            Screen::Reveal(index) => match key.code {
                KeyCode::Enter | KeyCode::Esc => Screen::Browse,
                _ => Screen::Reveal(index),
            },
            Screen::Delete(index) => match key.code {
                KeyCode::Esc => Screen::Browse,
                KeyCode::Enter => {
                    let mut candidate = self.vault.data().clone();
                    candidate.entries.remove(index);
                    if self.commit(directory, candidate, "Entry deleted.") {
                        Screen::Browse
                    } else {
                        Screen::Delete(index)
                    }
                }
                _ => Screen::Delete(index),
            },
            Screen::Import {
                entries,
                mut skip_header,
            } => match key.code {
                KeyCode::Esc => Screen::Browse,
                KeyCode::Enter => {
                    let mut candidate = self.vault.data().clone();
                    let count = entries.len() - usize::from(skip_header);
                    candidate
                        .entries
                        .extend(entries.iter().skip(usize::from(skip_header)).cloned());
                    candidate.legacy_imported = true;
                    let message =
                        format!("Imported {count} entries. The legacy file is still plaintext.");
                    if self.commit(directory, candidate, &message) {
                        Screen::Browse
                    } else {
                        Screen::Import {
                            entries,
                            skip_header,
                        }
                    }
                }
                _ => {
                    if key.code == KeyCode::Char(' ') && has_legacy_header(&entries) {
                        skip_header = !skip_header;
                    }
                    Screen::Import {
                        entries,
                        skip_header,
                    }
                }
            },
        };
        true
    }

    fn browse_key(&mut self, key: KeyEvent, directory: &VaultDirectory) -> Screen {
        if self.searching {
            match key.code {
                KeyCode::Enter => self.searching = false,
                KeyCode::Esc => {
                    self.searching = false;
                    self.search = Input::default();
                }
                _ => self.search.handle_key(key),
            }
            self.table.select(Some(0));
            return Screen::Browse;
        }

        let matching = self.matching_entries();
        let selection = self.table.selected().unwrap_or(0);
        match key.code {
            KeyCode::Up => self.table.select(Some(selection.saturating_sub(1))),
            KeyCode::Down => self
                .table
                .select(Some((selection + 1).min(matching.len().saturating_sub(1)))),
            KeyCode::Home => self.table.select(Some(0)),
            KeyCode::End => self.table.select(Some(matching.len().saturating_sub(1))),
            KeyCode::Char('s' | '/') => self.searching = true,
            KeyCode::Esc => {
                self.search = Input::default();
                self.table.select(Some(0));
            }
            KeyCode::Char('a') => return Screen::Form(EntryForm::new(None)),
            KeyCode::Char('i') => return self.review_import(directory),
            KeyCode::Char('e') | KeyCode::Char('d') | KeyCode::Enter => {
                if let Some(&index) = matching.get(selection) {
                    return match key.code {
                        KeyCode::Char('e') => Screen::Form(EntryForm::new(Some((
                            index,
                            &self.vault.data().entries[index],
                        )))),
                        KeyCode::Char('d') => Screen::Delete(index),
                        _ => Screen::Reveal(index),
                    };
                }
            }
            _ => {}
        }
        Screen::Browse
    }

    fn review_import(&mut self, directory: &VaultDirectory) -> Screen {
        if self.vault.data().legacy_imported {
            self.notice = "This vault has already imported passwords.json.".into();
            return Screen::Browse;
        }
        match directory.read_legacy() {
            Ok(Some(entries)) => Screen::Import {
                entries,
                skip_header: false,
            },
            Ok(None) => {
                self.notice = "No legacy passwords.json found.".into();
                Screen::Browse
            }
            Err(error) => {
                self.notice = format!("Could not read the legacy file. {error}");
                Screen::Browse
            }
        }
    }

    fn commit(&mut self, directory: &VaultDirectory, data: VaultData, message: &str) -> bool {
        self.notice = match self.vault.commit(directory, data) {
            Ok(SaveStatus::Synced) => message.into(),
            Ok(SaveStatus::DirectorySyncFailed(error)) => sync_warning(error),
            Err(error) => {
                self.notice = format!("Could not save the vault. {error}");
                return false;
            }
        };
        let last = self.matching_entries().len().saturating_sub(1);
        self.table
            .select(Some(self.table.selected().unwrap_or(0).min(last)));
        true
    }

    fn draw(&mut self, frame: &mut Frame, area: Rect) {
        match &self.screen {
            Screen::Browse => self.draw_list(frame, area),
            Screen::Form(form) => form.draw(frame, area),
            Screen::Reveal(index) | Screen::Delete(index) => {
                let entry = &self.vault.data().entries[*index];
                let mut lines = vec![
                    Line::from(format!("Service  {}", visible(&entry.service))),
                    Line::from(format!("Email    {}", visible(&entry.email))),
                    Line::from(format!("Username {}", visible(&entry.username))),
                ];
                let title = if matches!(self.screen, Screen::Reveal(_)) {
                    lines.push(Line::from("Password").style(ACCENT));
                    lines.push(Line::from(visible(&entry.password)));
                    "Selected entry"
                } else {
                    "Delete this entry?"
                };
                frame.render_widget(
                    Paragraph::new(Text::from(lines))
                        .block(Block::bordered().title(title))
                        .wrap(Wrap { trim: false }),
                    area,
                );
            }
            Screen::Import {
                entries,
                skip_header,
            } => {
                let count = entries.len() - usize::from(*skip_header);
                let mut text = format!("Import {count} entries from passwords.json?");
                if has_legacy_header(entries) {
                    let choice = if *skip_header { "skipped" } else { "kept" };
                    text.push_str(&format!(
                        "\n\nThe first row matches the old column header and will be {choice}."
                    ));
                }
                message(frame, area, &text);
            }
        }
    }

    fn draw_list(&mut self, frame: &mut Frame, area: Rect) {
        let [search_area, table_area] =
            Layout::vertical([Constraint::Length(3), Constraint::Min(0)]).areas(area);
        render_input(
            frame,
            search_area,
            "Search",
            &self.search,
            self.searching,
            false,
        );
        let matching = self.matching_entries();
        if matching.is_empty() {
            let label = if self.vault.data().entries.is_empty() {
                "The vault is empty. Press a to add an entry."
            } else {
                "No matching entries."
            };
            message(frame, table_area, label);
            return;
        }
        let rows = matching.into_iter().map(|index| {
            let entry = &self.vault.data().entries[index];
            Row::new(
                [&entry.service, &entry.email, &entry.username]
                    .map(|value| Cell::new(Line::from(visible(value)))),
            )
        });
        let table = Table::new(
            rows,
            [
                Constraint::Fill(1),
                Constraint::Fill(2),
                Constraint::Fill(1),
            ],
        )
        .header(Row::new(["Service", "Email", "Username"]).style(ACCENT))
        .block(Block::bordered().title("Entries"))
        .row_highlight_style(Style::new().add_modifier(Modifier::REVERSED))
        .highlight_symbol("> ");
        frame.render_stateful_widget(table, table_area, &mut self.table);
    }

    fn shortcuts(&self) -> &'static [Shortcut] {
        match &self.screen {
            Screen::Browse if self.searching => {
                &[("Enter", "Apply search"), ("Esc", "Clear search")]
            }
            Screen::Browse => &[
                ("↑ ↓", "Select entry"),
                ("s or /", "Search entries"),
                ("a", "Add entry"),
                ("e", "Edit entry"),
                ("d", "Review deletion"),
                ("Enter", "Show password"),
                ("i", "Import old entries"),
                ("q", "Quit"),
            ],
            Screen::Form(_) => &[
                ("Tab / Shift+Tab", "Switch field"),
                ("Enter", "Save"),
                ("Ctrl+U", "Clear field"),
                ("Esc", "Cancel"),
            ],
            Screen::Reveal(_) => &[("Esc / Enter", "Hide password")],
            Screen::Delete(_) => &[("Enter", "Confirm deletion"), ("Esc", "Keep entry")],
            Screen::Import {
                entries,
                skip_header,
            } if has_legacy_header(entries) => {
                if *skip_header {
                    &[
                        ("Enter", "Import entries"),
                        ("Space", "Keep header row"),
                        ("Esc", "Cancel import"),
                    ]
                } else {
                    &[
                        ("Enter", "Import entries"),
                        ("Space", "Skip header row"),
                        ("Esc", "Cancel import"),
                    ]
                }
            }
            Screen::Import { .. } => &[("Enter", "Import entries"), ("Esc", "Cancel import")],
        }
    }
}

fn shortcut_lines(shortcuts: &[Shortcut], width: u16) -> Vec<Line<'static>> {
    let mut lines = Vec::new();
    let mut line = Line::default();
    let mut used = 0;
    for &(key, action) in shortcuts {
        let key = Span::styled(format!(" {key} "), KEY_STYLE);
        let action = Span::raw(action);
        let pair_width = key.width() + 1 + action.width();
        if used > 0 && used + 2 + pair_width > usize::from(width) {
            lines.push(std::mem::take(&mut line));
            used = 0;
        }
        if used > 0 {
            line.spans.push(Span::raw("  "));
            used += 2;
        }
        line.spans.extend([key, Span::raw(" "), action]);
        used += pair_width;
    }
    lines.push(line);
    lines
}

fn has_legacy_header(entries: &[PasswordEntry]) -> bool {
    entries.first().is_some_and(PasswordEntry::is_legacy_header)
}

fn sync_warning(error: io::Error) -> String {
    format!("Vault updated, but could not sync its directory. {error}")
}

struct EntryForm {
    index: Option<usize>,
    fields: [Input; 4],
    focus: usize,
}

impl EntryForm {
    fn new(selection: Option<(usize, &PasswordEntry)>) -> Self {
        let (index, fields) = match selection {
            Some((index, entry)) => (
                Some(index),
                [
                    &entry.service,
                    &entry.email,
                    &entry.username,
                    &entry.password,
                ]
                .map(|value| Input::new(value.clone())),
            ),
            None => (None, std::array::from_fn(|_| Input::default())),
        };
        Self {
            index,
            fields,
            focus: 0,
        }
    }

    fn entry(&self) -> PasswordEntry {
        PasswordEntry {
            service: self.fields[0].value().into(),
            email: self.fields[1].value().into(),
            username: self.fields[2].value().into(),
            password: self.fields[3].value().into(),
        }
    }

    fn handle_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Tab => self.focus = (self.focus + 1) % self.fields.len(),
            KeyCode::BackTab => {
                self.focus = (self.focus + self.fields.len() - 1) % self.fields.len()
            }
            _ => self.fields[self.focus].handle_key(key),
        }
    }

    fn draw(&self, frame: &mut Frame, area: Rect) {
        let [title, service, email, username, password, _] = Layout::vertical([
            Constraint::Length(1),
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(0),
        ])
        .areas(area);
        let title_text = if self.index.is_some() {
            "Edit entry"
        } else {
            "Add entry"
        };
        frame.render_widget(Paragraph::new(title_text).style(ACCENT), title);
        for (index, field_area) in [service, email, username, password].into_iter().enumerate() {
            render_input(
                frame,
                field_area,
                FIELD_LABELS[index],
                &self.fields[index],
                self.focus == index,
                index == 3,
            );
        }
    }
}

#[derive(Default)]
struct Input {
    text: Zeroizing<String>,
    cursor: usize,
}

impl Input {
    fn new(text: String) -> Self {
        let cursor = text.len();
        Self {
            text: Zeroizing::new(text),
            cursor,
        }
    }

    fn value(&self) -> &str {
        &self.text
    }

    fn previous(&self) -> usize {
        self.text[..self.cursor]
            .char_indices()
            .next_back()
            .map_or(0, |(index, _)| index)
    }

    fn next(&self) -> usize {
        self.cursor
            + self.text[self.cursor..]
                .chars()
                .next()
                .map_or(0, char::len_utf8)
    }

    fn insert(&mut self, text: &str) {
        self.text.insert_str(self.cursor, text);
        self.cursor += text.len();
    }

    fn handle_key(&mut self, key: KeyEvent) {
        match key.code {
            KeyCode::Char('u') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                *self = Self::default();
            }
            KeyCode::Left => self.cursor = self.previous(),
            KeyCode::Right => self.cursor = self.next(),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = self.text.len(),
            KeyCode::Backspace => {
                let start = self.previous();
                self.text.drain(start..self.cursor);
                self.cursor = start;
            }
            KeyCode::Delete => {
                let end = self.next();
                self.text.drain(self.cursor..end);
            }
            KeyCode::Char(character)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
                    && !character.is_control() =>
            {
                self.text.insert(self.cursor, character);
                self.cursor += character.len_utf8();
            }
            _ => {}
        }
    }
}

fn render_input(
    frame: &mut Frame,
    area: Rect,
    title: &str,
    input: &Input,
    focused: bool,
    masked: bool,
) {
    let mut block = Block::bordered().title(title);
    if focused {
        block = block.border_style(ACCENT);
    }
    let inner = block.inner(area);
    let (text, cursor) = if masked {
        (
            Cow::Owned("*".repeat(input.value().chars().count())),
            input.value()[..input.cursor].chars().count(),
        )
    } else {
        (
            visible(input.value()),
            Line::from(visible(&input.value()[..input.cursor])).width(),
        )
    };
    let last_column = inner.width.saturating_sub(1);
    let offset = cursor
        .saturating_sub(usize::from(last_column))
        .min(usize::from(u16::MAX)) as u16;
    frame.render_widget(
        Paragraph::new(Line::from(text))
            .block(block)
            .scroll((0, offset)),
        area,
    );
    if focused && inner.width > 0 && inner.height > 0 {
        let column = cursor
            .saturating_sub(usize::from(offset))
            .min(usize::from(last_column));
        frame.set_cursor_position((inner.x + column as u16, inner.y));
    }
}

fn visible(text: &str) -> Cow<'_, str> {
    if !text.chars().any(char::is_control) {
        return Cow::Borrowed(text);
    }
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_control() {
            escaped.extend(character.escape_default());
        } else {
            escaped.push(character);
        }
    }
    Cow::Owned(escaped)
}

fn message(frame: &mut Frame, area: Rect, text: &str) {
    frame.render_widget(Paragraph::new(text).wrap(Wrap { trim: false }), area);
}
