# SmbNinja

**English** | [日本語](README.ja.md)

![icon](src/SmbNinja.ico)

**SmbNinja** is a Windows tool that copies **only changed files** from an SMB share (NAS, Windows Server) to a folder of your choice.

It does **not** use Windows' own SMB stack (mapped drives, `net use`, Credential Manager) at all. SmbNinja contains its own SMB2/SMB3 client: it connects directly to TCP port 445 on the NAS and reads files with the user name and password you configure. It never shares anything itself.

- Single EXE, no installer, no external DLLs
- SMB 2.0.2 / 2.1 / 3.0 / 3.0.2 / 3.1.1
- NTLMv2 authentication, signing (HMAC-SHA256 / AES-CMAC), encryption (AES-128/256-CCM, AES-128/256-GCM)
- Any user name and password per job (independent of the Windows logon user)
- Runs from Task Scheduler or as a Windows service, both work while signed out
- Files deleted on the NAS are not deleted locally; they are moved to `_deleted\<date-time>\`
- Generation backups (a date-time folder per run, keep N generations) against ransomware
- Stealth mode: the network adapter is enabled only while a job runs
- Report e-mail (SMTP / STARTTLS / SSL)
- Languages: English / 日本語 / 한국어 / 简体中文 (more can be added with language files)

> **A note from the author**
> SmbNinja is complete as of v1.0.0. Because of my AI usage limits, I do not plan to keep improving it myself.
> If you need more features, please fork this repository and extend it freely — using an AI assistant is a great way to do it (MIT License).
> Issues and pull requests may not be answered. Thank you for understanding.

## Why its own SMB implementation?

| | Windows SMB | SmbNinja |
|---|---|---|
| Connect to the same server with a different user | Error 1219 | No problem |
| Where credentials are stored | Credential Manager | Settings file (DPAPI-encrypted) |
| Drive letter / visible in Explorer | Yes | No (other apps and ransomware cannot use the connection) |
| "Workstation" / "Server" services stopped | Stops working | Not affected |
| Task Scheduler "Do not store password" | No network access | Works |
| "Client for Microsoft Networks" unbound from the adapter | Stops working | Works (only TCP/IPv4 is needed) |

## Requirements

- Windows 10 / 11, Windows Server 2016 or later (x64; ARM64 can be built with Visual Studio)
- Source: any NAS or Windows Server that supports SMB2 or later (Windows Storage Server, QNAP, TeraStation, LANDISK, Synology, Samba, ...)
- NAS devices that only support SMB1 are not supported

## Quick start

1. Put `SmbNinja.exe` and the `language` folder in a writable folder (e.g. `C:\SmbNinja`). Settings and logs are created next to the EXE, so avoid `Program Files`.
2. Run `SmbNinja.exe`. On first start, choose your language.
3. Click **New**, enter the source (e.g. `\\192.168.0.11\share\accounting`), user name, password and destination folder, then click **Test connection**.
4. **Dry run** logs which files would be copied or moved aside, without writing anything.
5. If everything looks right, click **Save**, then **Run now**.

### Job settings

| Setting | Description |
|---|---|
| Source format | Switch between "UNC path" and "Separate fields". When you switch, the current input is converted automatically |
| UNC path | e.g. `\\192.168.0.11\share\accounting\2026` (the folder part is optional). `//server/share` and `smb://server/share` are accepted too |
| Server | (Separate fields) IP address or DNS name of the NAS. NetBIOS names may not resolve, so an IP address is recommended |
| Port | Usually 445 |
| Share name | e.g. `share` (no leading `\\`) |
| Remote folder | Folder inside the share, e.g. `accounting\2026`. Empty = root of the share |
| User name | NAS user. `DOMAIN\user` is also accepted |
| Password | Encrypted with DPAPI when saved. Type it only when you want to change it |
| Destination folder | Where files are copied. A local or USB disk is recommended. A path starting with `.\` (e.g. `.\backup`) is relative to the folder of SmbNinja.exe; a path starting with `\` (e.g. `\backup`) is on the same drive as the EXE. Choosing a folder inside the EXE folder with **Browse...** converts it to `.\` form automatically |
| Move files deleted on the NAS aside | Files and folders that disappeared from the NAS are moved to `destination\_deleted\<date-time>\` |
| Folder name | Name of the moved-files folder (default `_deleted`) |
| Keep days | How many days moved files are kept. 0 = forever |
| Service interval (min) | Interval for the background service. 0 = no interval runs |
| Daily run times | Fixed times for the background service, e.g. `02:00,12:30` |
| Require encryption | Fail if the connection cannot be encrypted (SMB 3 or later). Even when off, SmbNinja encrypts if the server requires it |
| Generations | 1 or more enables generation backups (see below). 0 = normal differential copy |
| Exclude patterns | Separated by `;`. `*` and `?` are supported. A pattern containing `\` is matched against the whole relative path (e.g. `work\*`) |

## How differences are detected

- Files with the same size and last-write time are treated as unchanged and skipped.
- Files are written to `name.smbninja.tmp` first and renamed when complete, so an interrupted copy never leaves a broken file.
- The last-write time of copied files is set to the same value as on the NAS.
- Items that disappeared from the NAS are moved to a per-run folder such as `_deleted\2026-12-17_154400\<relative path>`.
- For safety, nothing is moved aside when:
  - a folder could not be listed (nothing below it is moved), or
  - the share (or remote folder) is completely empty (treated as a NAS problem).
- Destination files matching an exclude pattern are never touched.
- Symbolic links and junctions are not followed.

## Generation backups

Set **Generations** to 1 or more. Backups then go into generation folders named like `2026-12-18_0750` (year-month-day_hour-minute) inside the destination.

- Every run creates a new generation folder, carries over the previous generation, then copies the differences. Two runs in one day give two generations (only a re-run within the same minute updates the same folder).
- Generations beyond the configured number are deleted automatically, oldest first (with 5, the oldest one pushed out as the 6th is removed).
- Generations are counted per run: hourly runs with 5 generations keep 5 hours; one run a day keeps 5 days.
- If ransomware encrypts files on the NAS, older generation folders still hold the clean files.
- On NTFS the previous generation is carried over with **hard links**. Unchanged files share disk space between generations, so 5 generations use about one generation plus the changes, and the carry-over is instant. Changed files are written as new files, so older generations never change.
- On FAT32 / exFAT (no hard links) the previous generation is copied instead, which takes time and space.
- In generation mode, files deleted on the NAS are simply removed from the new generation (they remain in older generations); `_deleted` is not used.

## Stealth mode (network control)

In **Settings...**, enable "Enable the network adapter only while running, and disable it afterwards" and choose the adapter.

- When a job runs, SmbNinja enables the adapter, waits until it has an IPv4 address, synchronizes, sends the report e-mail and disables the adapter again.
- While the adapter is disabled the PC is effectively unplugged: it cannot be discovered or attacked over the network.
- Administrator rights are required. Use the Windows service, or a scheduled task with "Run with highest privileges".
- When the service starts, it disables the adapter first (so the PC hides again even after an abnormal termination).
- The whole PC loses network access, so this is meant for dedicated backup PCs. Do not use it on a PC you are operating remotely (Remote Desktop etc.).
- If the PC itself is infected (e.g. from a USB stick), malware could re-enable the adapter. This is not complete isolation.

## Report e-mail

In **Settings...**, enter the SMTP server, port, encryption (None / STARTTLS / SSL/TLS), user name, password, sender and recipients. Use **Send test** or `SmbNinja.exe /testmail` to check.

- Choose "Every time" or "Only when there are errors".
- The message contains the result, summary, warnings and errors of each job.
- Gmail, Microsoft 365 and others may require an app password instead of the account password. In Microsoft 365, SMTP AUTH may be disabled by your organization.
- With stealth mode, the e-mail is sent before the network is disabled.

## Scheduling

### Option 1: Windows service (recommended)

1. Set **Service interval** or **Daily run times** for each job and click **Save**.
2. Click **Install & start** and confirm the administrator prompt.
3. The service starts with Windows and runs while you are signed out. When you save the settings, the service reloads them automatically.

- The service runs as `LocalSystem`, so a network (UNC) destination may not be writable. Use a local or USB disk.
- The first run after startup waits 1 minute for the network to come up.

### Option 2: Task Scheduler

1. Click **Task command** to copy `"C:\SmbNinja\SmbNinja.exe" /run "job name"` to the clipboard.
2. Create a task; in Actions set Program to the EXE path and Arguments to `/run "job name"`.
3. In General, choose "Run whether user is logged on or not" to run while signed out. Because SmbNinja does not use Windows credentials, "Do not store password" also works.

The same job never runs twice at the same time (if it is already running in the service, a task or the window, the later one is skipped).

## Portable use (USB drive)

SmbNinja.exe, the settings file and the logs all live in the same folder, so you can run it from a USB drive. With a destination such as `.\backup`, backups stay on the USB drive even if its drive letter changes.

```
E:\SmbNinja\SmbNinja.exe /run "job name"
```

- Saved passwords can only be decrypted on the PC where they were saved (DPAPI). On another PC, open the settings window, re-enter the password and save.
- FAT32 cannot store files larger than 4 GB. Use exFAT or NTFS.

## Command line

```
SmbNinja.exe                      Open the settings window
SmbNinja.exe /run [job ...]        Run once (all enabled jobs if omitted)
SmbNinja.exe /dryrun [job ...]     Log the plan without writing
SmbNinja.exe /test job             Connection test
SmbNinja.exe /list                 List jobs
SmbNinja.exe /encrypt-passwords    Encrypt plain-text passwords in the settings file
SmbNinja.exe /testmail             Send a test report e-mail
SmbNinja.exe /install              Install and start the Windows service (admin)
SmbNinja.exe /uninstall            Stop and remove the Windows service (admin)
Option: /config path               Use another settings file
Exit code: 0=success 1=some errors 2=failed
```

## Files

```
SmbNinja.exe
language\*.lng                  Language files
SmbNinja.ini                    Settings (UTF-8), created when you save
logs\SmbNinja_YYYYMMDD.log      Logs (30 days by default)
```

### Logs and progress

- The window and console show only the start, connection info, warnings, errors and the final summary — not every file (that would be slow with many files).
- While running, progress is shown about once a second: "Copied 123 files / 45 folders / 1.2 GB / elapsed 00:01:23" (status bar in the window; the same line is overwritten in the console).
- To record every copied or moved file in the log file, set `DetailLog=1` in `[General]` of `SmbNinja.ini` (log file only, not on screen).
- **Dry run** lists each planned copy and move.

You can also write the settings file by hand (see `SmbNinja.ini.sample`; Japanese version: `SmbNinja.ini.sample.ja`). Instead of `Server=`, `Share=` and `RemotePath=`, a single `UNC=\\192.168.0.11\share\accounting` line also works. Write passwords as `Password=plain:yourpassword` and run `SmbNinja.exe /encrypt-passwords` to encrypt them.

## Languages

- On first start (no `SmbNinja.ini`), a language selection window appears.
- To change it later, use the **Language** list on the left side of the window. The change applies immediately and is saved as `Language=` in `[General]`. Logs written by the service and tasks use the same language.
- Language files are `language\<code>.lng` (UTF-8). Copy `en.lng` (or `ja.lng`), change `Name=` and translate the values to add a language. Keep format specifiers such as `%s` and `%d` in the same order. `\n` is a newline and `\\` is a backslash.
- English and Japanese are built into the EXE, so they work even without the `language` folder.

## Security notes

- Passwords are protected with machine-scope DPAPI so that both the service (SYSTEM) and signed-in users can read them. **Anyone who can sign in to this PC can decrypt them.** Restrict access to the folder containing `SmbNinja.ini` if needed.
- Passwords cannot be decrypted on another PC; re-enter them there.
- SmbNinja connects read-only (it requests read access only) and never modifies or deletes files on the NAS.
- If authentication fails and the NAS logs you on as a guest (anonymous), SmbNinja treats it as an error.
- SmbNinja does not listen on any port. Only outbound TCP 445 to the NAS is needed (and 53 for DNS if you use host names).

## Limitations

- SMB1, Kerberos authentication, DFS links and guest access are not supported.
- If outbound TCP 445 is blocked by a firewall, allow it.
- Only file contents and timestamps are copied (no ACLs, alternate data streams or extended attributes).
- If the NAS has names that differ only in case, the second one is skipped (Windows cannot store both).

## Building

- **Visual Studio 2026:** open `SmbNinja.sln` and build Release / x64. `bin\x64\Release\SmbNinja.exe` is created (static runtime, runs standalone) and the language files are copied next to it.
- **MinGW-w64 (Linux / WSL):** `sh tools/build-mingw.sh`
- **Linux test build** (command line only): `sh tools/build-posix.sh`

No external libraries are used. All cryptography (MD4, MD5, SHA-256, SHA-512, HMAC, RC4, AES, CMAC, CCM, GCM) is implemented in the source. The only Windows APIs used for security are random number generation (BCryptGenRandom), password protection in the settings file (DPAPI) and TLS for e-mail (SChannel).

Source code comments are written in Japanese.

## Source layout

| File | Contents |
|---|---|
| `src/smb2.*` | SMB2/3 client (negotiate, session, signing, encryption, pipelined reads) |
| `src/ntlm.*` | NTLMv2 authentication (with MIC) |
| `src/crypto.*` | Cryptographic primitives (uses AES-NI / PCLMULQDQ automatically when available) |
| `src/sync.*` | Differential sync engine (moving aside, generations, reconnect, dry run) |
| `src/config.*` / `src/secret.*` | Settings file, DPAPI |
| `src/i18n.*` / `language/*.lng` | Localization and language files |
| `src/netctl.*` | Enabling / disabling the network adapter (SetupAPI) |
| `src/smtp.*` / `src/tls.*` | Report e-mail (SMTP, TLS via SChannel) |
| `src/fsio_*.cpp` | Destination file operations (long paths supported on Windows) |
| `src/gui_win.cpp` / `src/service_win.cpp` / `src/main_win.cpp` | Settings window, service, entry point |

## License

MIT License (see `LICENSE`)

Copyright (c) 2026 Imaha486
