
## 11. Detectors batch 2 (2026-12-17)
- persistence (Run keys, tasks + hidden tasks, services, drivers, Startup folder, IFEO/Sticky-Keys, Winlogon, AppInit, SilentProcessExit), accounts + RDP (new/hidden/$ users, admins, Guest, RDP on, NLA off, port, token filter, blank passwords), silent_exec (live kernel ETW process events with command line; polling fallback).
- Signatures now include Windows catalog signatures (Microsoft files with no embedded signature).
- Sandbox run 11: 56/56 PASS (no false alarms on clean Windows; every attack caught). Unit + engine tests: 58 pass.
- Host read-only scan 90 s: RustDesk (High), 'eye' + 'Arcade Favorites' autostarts (unsigned, AppData/ProgramData, Critical, reported once). 22.8 MB RAM.
- Live demo: sandbox\ANGEL-demo.wsb (12 attacks, 25 s apart; ANGEL stays installed).
