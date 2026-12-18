# ANGEL

A silent, always-on, low-resource Windows security agent. **Alert-only**: ANGEL never deletes,
quarantines, kills, or changes anything — it shows a red alert and opens the Windows viewers so you
decide. Every watcher has an ON/OFF toggle.

## What it watches

- **Backdoor ports** — programs that open TCP/UDP ports the network can reach (deep-view inspector of every open port).
- **Remote desktop** — RDP and remote-control tools.
- **Clipboard hijack** — a background program swapping a copied crypto address or bank account (IBAN).
- **Token / wallet theft** — strangers reading browser sessions, Discord/Telegram logins, or crypto wallets.
- **New accounts, silent execution, persistence, extensions, DNS/proxy, suspicious network.**

Judgement is **behaviour-based**, not signature-only: an unsigned program that does nothing is fine;
the red flags are risky locations, fake system names, launch chains (dropper → payload → persistence),
and programs that go after many sensitive stores at once.

## Layout

| Crate | What it is |
|-------|------------|
| `core` | shared types, detection rules (unit-tested, no Windows calls), config, protocol |
| `engine` | the SYSTEM service / watcher binary (`angel-engine`) |
| `ui` | tray + pop-up + control panel (`angel-ui`) |
| `setup` | the installer (`angel-setup`) |
| `sim` | harmless attack simulators for testing (no real malware) |

## Build

```powershell
cargo build --release -p angel-engine -p angel-ui
```

Run from source (no install), with no password gate, for development:

```powershell
# engine (hidden)
angel-engine.exe console --data <datadir> --pipes angeltest --open
# panel
angel-ui.exe panel --pipes angeltest --spool <spooldir>
```

Build the installer (fills the embedded payload first):

```powershell
pwsh tools/package.ps1
cargo build --release -p angel-setup
```

## Tests

```powershell
cargo test --release
```

> ANGEL is alert-only by design. It reads the OS's own tables and signatures; it does not capture
> packets, scan the network, or send probes.
