# SecureKeyDB

A desktop application for storing cryptographic key material in a local encrypted database.  
Built with Python, PySide6, and the `cryptography` library.

---

## Features

- **AES-256-GCM encryption** – every database file is fully encrypted at rest; no plaintext key material is ever written to disk.
- **PBKDF2-HMAC-SHA256 key derivation** – 600,000 iterations by default, with the iteration count stored inside the file so older databases opened on newer builds continue to work.
- **Authenticated encryption** – the file magic and version bytes are used as Additional Authenticated Data (AAD), so any tampering with the header is detected and rejected.
- **Backward-compatible file format** – can read both the current compact binary `.ckdb` format and the earlier JSON-wrapper prototype format.
- **Per-record fields** – Index, CKR #, Key ID (hex), Algorithm (RC4 / DES-OFB / AES256), Key (hex), and free-text Notes.
- **Dark-themed Qt UI** – clean, high-contrast interface that works on Windows, macOS, and Linux.
- **Windows taskbar/title-bar icon** – uses the embedded EXE resource when running as a PyInstaller bundle; falls back to the `.ico` file on disk during development.

---

## Screenshots

> _Add screenshots here once the application is running._

---

## Requirements

| Dependency | Version |
|---|---|
| Python | 3.10+ |
| PySide6 | 6.x |
| cryptography | 41+ |

Install runtime dependencies:

```bash
pip install PySide6 cryptography
```

Install build dependencies (only needed to produce the `.exe`):

```bash
pip install pyinstaller
```

---

## Running from source

```bash
python crypto_key_storage_qt.py
```

The icon file `DatabaseProject.ico` must be in the same directory as the script when running from source.

---

## Building the Windows executable

A PyInstaller spec file (`SecureKeyDB.spec`) is included in the repository.  
It produces a **single-file** `.exe` with:

- `DatabaseProject.ico` embedded as the Windows application icon.
- The icon bundled inside the executable so it can be displayed at runtime.

### Windows

```bat
build.bat
```

Or manually:

```bat
pyinstaller SecureKeyDB.spec
```

### Linux / macOS

```bash
bash build.sh
```

Or manually:

```bash
pyinstaller SecureKeyDB.spec
```

The finished executable is placed in `dist/SecureKeyDB.exe` (Windows) or `dist/SecureKeyDB` (Linux/macOS).

---

## File format

`.ckdb` files use a compact binary layout:

| Offset | Size | Description |
|--------|------|-------------|
| 0 – 4 | 5 bytes | Magic: `CKDB1` |
| 5 | 1 byte | Format version (currently `1`) |
| 6 – 9 | 4 bytes | PBKDF2 iteration count (big-endian uint32) |
| 10 | 1 byte | Salt length in bytes |
| 11 | 1 byte | Nonce length in bytes |
| 12 … | *salt_len* bytes | Random salt |
| next … | *nonce_len* bytes | Random nonce |
| rest | variable | AES-256-GCM ciphertext + 16-byte authentication tag |

The plaintext is a compact JSON object containing all key records.  
The magic bytes + version byte are used as AES-GCM Additional Authenticated Data (AAD).

---

## Security notes

- Passwords must be **at least 8 characters**; longer and more complex passwords provide stronger protection.
- The database password is never stored; losing it means the file cannot be decrypted.
- RC4 and DES-OFB are offered as algorithm labels for documenting legacy keys but are **not** used to encrypt the database itself – the database is always protected with AES-256-GCM.
- Salt and nonce are generated with `os.urandom`, which uses the operating system's cryptographically secure RNG.

---

## License

_Add your license here._
