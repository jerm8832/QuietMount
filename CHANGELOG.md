# Changelog

## Version 0.4 — 2027-01-01

### Added

- **Check for Updates…** in the main menu, with GitHub release notes and a direct Apple Silicon download link when available.
- Optional automatic update checks, at most once every 24 hours between automatic requests. Off by default; downloads and installations remain manual.
- Event-driven reconnection after waking or after a usable network-path change. Eligible automatically managed shares receive a fresh capped retry cycle; manual, paused, authentication-blocked and active shares are not restarted.
- More descriptive menu status icons, retry countdowns calculated when opening the menu, and last-error details.
- Offline tests for numeric release-version comparison, GitHub response parsing, and automatic recovery eligibility.

### Improved

- Native Network.framework TCP connectivity checks replace netcat subprocesses and periodic sleeps. Very short-lived same-server probe reuse reduces repeated work.
- Reuse a single cached mount-table snapshot while reconciling multiple shares.
- Cache original menu bar icon variants, and rebuild the menu only when opened.
- Compile the executable for size with dead-code stripping. Actual app size, startup, CPU and memory improvements need measurement on macOS.

### Retained

- Existing Apple Silicon build target, official icon, bundle identifier, saved shares, SMB browser, Keychain authentication, and configurable retry delays and caps.
- Native frameworks, no third-party dependencies, no telemetry, no continuous network scanning.
- Apple Silicon release only; no Intel binary. The prior 0.3 release remains available in GitHub Releases.
- Built and functionally tested by the project owner on an M5 MacBook Air. Quantitative performance measurements have not yet been recorded.

## Version 0.3 — 2026-12-31

Initial public source release.

### Added in 0.3

- Network share browser for discovered or manually entered SMB servers.
- Disk share enumeration using macOS `smbutil view -N`.
- Mounted and unmounted share indicators.
- Automatic connection field population from the selected folder.
- Optional temporary SMB username for share discovery.
- Cancellable enumeration with a 15-second timeout.
- Offline tests for listing parsing and address validation.
- New official ivory-and-coral interlocking-folders application icon.
- MIT License and public project documentation.

### Core features retained

- Native AppKit menu bar interface.
- Configurable per-share startup delay, retry interval, and maximum attempts.
- Keychain-based authentication through macOS.
- Multiple saved shares, connect now, Finder access, disconnect, pause and resume.
- Mounted-drive picker, Bonjour discovery, and launch at login.
- Apple Silicon source build with local app signing.

### Distribution notes

- Source distribution; run `Build.command` on macOS to build locally.
- Apple-notarized binary not included.
- See `TESTING.txt` for target-Mac validation.
