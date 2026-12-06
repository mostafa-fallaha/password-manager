mod app;
mod vault;

use ratatui::crossterm::{
    event::{DisableBracketedPaste, EnableBracketedPaste},
    execute,
};
use std::{
    io::{self, IsTerminal},
    process::ExitCode,
};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("password_manager: {error}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> io::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(io::Error::other("An interactive terminal is required."));
    }

    let home =
        dirs::home_dir().ok_or_else(|| io::Error::other("Could not find your home directory."))?;
    let directory = vault::VaultDirectory::open(home.join(".password_manager"))?;
    let encrypted = directory.read_encrypted()?;

    let mut terminal = match ratatui::try_init() {
        Ok(terminal) => terminal,
        Err(error) => {
            ratatui::restore();
            return Err(error);
        }
    };
    let result = execute!(terminal.backend_mut(), EnableBracketedPaste)
        .and_then(|()| app::run(&mut terminal, &directory, encrypted));
    let disable_paste = execute!(terminal.backend_mut(), DisableBracketedPaste);
    let restore = ratatui::try_restore();
    let show_cursor = terminal.show_cursor();
    result.and(disable_paste).and(restore).and(show_cursor)
}
