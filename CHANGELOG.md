# Changelog

## v1.0.0 (2026-12-18)

First release.

- Own SMB 2.0.2 / 2.1 / 3.0 / 3.0.2 / 3.1.1 client (NTLMv2, signing, AES-CCM/GCM encryption) — no Windows SMB components needed
- Differential copy with safe temp-file writes, timestamp preservation, reconnect and retry
- Files deleted on the NAS are moved to `_deleted\<date-time>\` (with retention days)
- Generation backups with hard links (`YYYY-MM-DD_hhmm` folders, keep N generations)
- Stealth mode: enable the network adapter only while running
- Report e-mail (SMTP / STARTTLS / SSL)
- Windows service and Task Scheduler support (runs while signed out)
- UNC or separate-field source input, portable `.\` destinations
- Dry run, progress display, optional detailed file log
- Languages: English, Japanese, Korean, Simplified Chinese (language files)
