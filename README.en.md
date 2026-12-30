# WinForensicReporter (WFR) – "SZIMAT"

[🇭🇺 Magyar](README.md) · 🇬🇧 English

A portable (run-from-USB) Windows live-examination and reporting tool for professional digital forensic examiners.
It is meant for fast preliminary examination, both on site (e.g. during a search) and off site, and for documenting that the
examiner went through the machine methodically and reproducibly. **It does not replace a full storage examination or disk imaging.**

- **Technology:** C#, .NET 10 LTS, WPF (`src/WFR.App`) plus a UI-independent collector/reporting library (`src/WFR.Core`); Windows x64, self-contained, folder-based release.
- **Output:** per-module JSON with SHA-256, a hash-chained audit log (not cryptographically authenticated), an HTML report, and a
  **password-protected AES-256 PDF** holding the sensitive findings (Wi-Fi/browser passwords, PowerShell command blocks, etc.), protected with a password chosen by the examiner.
- **Design principles:** minimal footprint on the examined machine (temporary copies go only into the case directory, never into the machine's `%TEMP%`), low hardware requirements, Hungarian and English UI and reports (selectable).

## What does WFR do?

On a live, running Windows 11 machine it performs a fast, documented preliminary survey, for example during a search. It serves two purposes:

1. **Speed:** the examiner gets the machine's main traces without manual digging.
2. **Documentation:** the audit log and the report show that the examiner went through the machine methodically, according to a given
   version of the WFR profile. This does **not** mean the machine was examined exhaustively: WFR only reports what the profile
   actually attempted and reached.

It does not create disk images, perform memory forensics, or trace blockchain activity.

### How a run works

1. The examiner enters a case ID and their name, selects the output location, and enters an encryption password twice
   (at least 8 characters, with lower case, upper case and a digit; enforced by `PasswordPolicy`).
2. `CaseRunner` creates the case directory, including a `tmp` folder for temporary copies.
3. The hash-chained audit log starts; the start and end of every module are recorded.
4. The collectors run one after another. If a collector fails, that module gets an "Error" status and the remaining modules still run.
5. Each module's result is written to its own JSON file together with a SHA-256 hash.
6. If there are sensitive findings, the password-protected, AES-256-encrypted PDF is produced.
7. The HTML report is generated, the audit log is closed, and `manifest.json` is written with the file hashes.
8. If the run is interrupted (e.g. the USB drive is pulled) but the output is still writable, WFR writes a separately named
   `RESZLEGES-NEM-VEGLEGES-osszesito.json` ("partial, not final summary") that cannot be mistaken for the final manifest.

### Collector modules

| Module | What it collects |
|---|---|
| System and hardware | Windows version, host name, time zone, CPU, GPU, RAM, disks and volumes, motherboard and disk serial numbers, MAC addresses (WMI) |
| Security software | antivirus and firewall status; flags when antivirus interfered with the WFR run |
| Users | local accounts, profile paths |
| Processes and services | PID, name, path, state |
| Network | adapters, IP, DNS, gateway, active connections |
| Wi-Fi history | saved networks and saved Wi-Fi passwords (native WLAN API) |
| Installed applications | full list from the installation registry |
| USB and recent use | previously connected USB devices, Recent/LNK files, Recycle Bin metadata |
| Browsers | Chromium-based browsers (Edge, Chrome, Brave, Vivaldi, Opera, Opera GX) and Firefox: history, downloads, cookies, decryption of saved passwords |
| Communication | presence of e-mail clients and chat applications (not message content); webmail recognised from browsing history is reported only as a possible indicator |
| Remote access | traces of RDP, AnyDesk, TeamViewer and similar tools |
| Storage/sync | mapped network drives, NAS traces, cloud storage clients |
| Crypto & Wallet Triage | see below |
| Registry and event log | autostart, UserAssist, RecentDocs, services, selected event logs (the Security log is deliberately excluded) |

Each module records its own status (success, partial, no access, not run, error) and finding count.
Anything that could not be read because of missing privileges is stated explicitly in the report.

### Crypto & Wallet Triage

- Looks for traces of known wallet applications (Bitcoin Core, Electrum, Exodus, Ledger Live, Trezor Suite) and wallet file names such as `wallet.dat`.
- Recognises wallet extensions in the Chrome, Edge, Brave, Vivaldi, Opera and Firefox profiles.
- Runs a limited text search in Desktop, Documents and Downloads: crypto addresses (Bitcoin, Ethereum, Litecoin, Monero, Tron)
  with format validation, seed phrases (BIP-39, the official 2048-word English list) and Bitcoin WIF private keys. Default limits: 2 MB file size, 500 files.
- Looks for browsing history related to exchanges and blockchain services.
- Rates confidence on three independent axes (application installation, extension presence, wallet file recognition) and deliberately never merges them into a single conclusion.
- It never opens a wallet, queries balances, or analyses transactions. A format match is an indicator, not proof of ownership or of any financial activity.

### Handling of sensitive data

- The full values of browser passwords, Wi-Fi keys, seed phrases and private keys go **only** into `erzekeny-talalatok.pdf`:
  AES-256 encryption (PdfSharp, PDF 2.0, V5) with the examiner's password.
- The HTML report and the audit log contain only the fact, type, source and count (e.g. "Chrome saved passwords: 47").
- The password is never written to the case directory or the log. There is no "forgot password" feature, by design.
- Chrome/Edge passwords are protected by DPAPI, so typically only those of the currently logged-in user can be decrypted; the report states this limitation.

### Evidence and audit handling

- **Hash-chained audit log:** every line contains the hash of the previous line, so accidental corruption and naive after-the-fact edits are detectable. This is not cryptographic authentication.
- **Evidence:** every output file has a SHA-256 hash, recorded in `manifest.json`.
- **Minimal footprint:** consistent copies of locked browser databases and any other temporary files go into the case directory's `tmp` folder (`ScratchDirectory`); WFR does not write to the examined machine's `%TEMP%`.
- **Hardware:** the target is the Windows 11 minimum requirements; collectors avoid loading large databases fully into memory.

### What WFR deliberately does not do

No disk imaging, memory forensics, online balance lookups, transaction analysis, automatic wallet unlocking, database server, or AI.
The WinPE-based offline mode was removed from the current scope; chapter 12 of the project plan covers it only as a feasibility study.

## Build and release

```powershell
dotnet build WinForensicReporter.sln
dotnet test tests/WFR.Core.Tests   # xUnit tests: PasswordPolicy, audit log hash chain, SensitivePdfWriter text wrapping
.\Build-Release.ps1 -Zip      # self-contained release folder under publish\ (plus a versioned zip)
```

## Folders

| Folder | Contents |
|---|---|
| `src/WFR.App` | WPF user interface |
| `src/WFR.Core` | collectors, rules, evidence and audit handling, reporting |
| `tests/WFR.Core.Tests` | xUnit test project |
| `Config`, `Templates` | rule set (`rules.json`), HTML report template |
| `LICENSES` | licences of third-party dependencies |
| `tools/sandbox` | Windows Sandbox test environment templates |

## Warning

This tool extracts passwords and key material from the examined machine. Use it only with lawful, proper authorisation
(e.g. in an official proceeding). Antivirus products may flag it as suspicious.

## Licence

[Apache License 2.0](LICENSE), Copyright 2026 Bálint Szabolcs. Licences of third-party components: `LICENSES/`.
