# TUI Password Manager

An offline Rust password manager for Linux terminals. It stores credentials in a local encrypted vault and supports searching, adding, editing, and deleting entries.

## Install

With Rust 1.89 or newer, run this from the repository root.

```sh
cargo install --locked --path .
password_manager
```

On first launch, enter and confirm a master passphrase. Keep the passphrase somewhere safe. The app needs it to decrypt the vault, and there is no recovery key.

## Keyboard controls

| Key | Action |
| --- | --- |
| ↑ / ↓ | Select an entry |
| `s` or `/` | Focus search and type to filter by service, email, or username. Enter applies the filter and Esc clears it. |
| `a` / `e` | Add or edit an entry. Tab switches fields, Ctrl+U clears the focused field, and Enter saves. |
| Enter | Reveal the selected entry's password. Enter or Esc hides it. |
| `d` | Review the selected entry for deletion. Enter confirms and Esc cancels. |
| `i` | Review the legacy JSON import |
| `q` or Ctrl+C | Quit. Ctrl+C also works from a form or locked screen. |

The encrypted vault is saved after each confirmed change in `~/.password_manager/vault.enc`. For backups, copy that file while the app is closed. The vault uses Argon2id to derive a key and XChaCha20-Poly1305 to authenticate and encrypt the entries.

## Import from the old version

1. Create or unlock the encrypted vault, then press `i`. The app reads `~/.password_manager/passwords.json` and shows how many entries it can import.
2. If the first row matches the old placeholder header, press Space to skip it or leave it selected for import. Press Enter to confirm.
3. Quit, unlock the vault again, and check the imported entries. Once verified, you can remove the original plaintext file with `rm -- "$HOME/.password_manager/passwords.json"`. Copies of that file in backups are also plaintext.

Each vault can import the legacy file once. The import preserves separate accounts with the same service name and leaves the original JSON available for recovery.

## Development checks

```sh
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo build --locked
python3 tests/ui_smoke.py
```

The smoke test uses a Linux pseudo-terminal and an isolated temporary home directory.
