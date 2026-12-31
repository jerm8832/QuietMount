# Changelog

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
