<p align="center">
  <img src="QuietMount.png" alt="QuietMount interlocking folders app icon" width="144">
</p>

<h1 align="center">QuietMount</h1>
<p align="center"><em>Your network drives. Connected quietly.</em></p>
<p align="center">
  <a href="https://github.com/jerm8832/QuietMount/releases/download/v0.4/QuietMount-0.4-arm64.zip">
    <img src="https://img.shields.io/badge/Download-QuietMount-FF6947?style=for-the-badge&logo=apple&logoColor=white" alt="Download QuietMount for Apple Silicon">
  </a>
</p>
<p align="center">Version 0.4 · macOS 13+ · Apple Silicon · MIT License</p>
<p align="center"><a href="https://github.com/jerm8832/QuietMount/issues/new?title=Feature%20request%3A%20&amp;body=%23%23%20Feature%20request%0A%0A**What%20problem%20would%20this%20solve%3F**%0A%0A%0A**What%20would%20you%20like%20QuietMount%20to%20do%3F**%0A%0A%0A**Additional%20context%20(optional)**%0A%0A">Request a feature</a></p>

QuietMount is a lightweight, native macOS menu bar utility for automatically connecting SMB network shares. It is designed for people who regularly use a NAS, file server, or shared folder and want their drives to reconnect without having to mount them manually after signing in.

QuietMount uses native AppKit, local macOS utilities, and macOS-managed authentication. There is no browser engine, Homebrew dependency, external package, or telemetry.

## What's new in 0.4

QuietMount 0.4 is now available for Apple Silicon Macs.

- **Check for Updates…** opens release notes and offers the official Apple Silicon ZIP if a newer stable GitHub release is published. Optional daily checks are off by default; updates are always installed manually.
- Event-driven reconnects re-arm eligible automatically managed shares after wake or a usable network-path change, respecting per-share retry limits, pause/disconnect, and authentication requirements.
- Native TCP reachability, short-lived per-server probe reuse, cached menu bar artwork, lazy menu construction, and refreshed status/error details reduce unnecessary work. Size-oriented compilation is enabled; performance must be measured on the Mac.
- New offline version, release-parsing, and reconnect-policy tests run in Build.command.

## Download and install

**No compiling required.** [Download QuietMount for Apple Silicon](https://github.com/jerm8832/QuietMount/releases/download/v0.4/QuietMount-0.4-arm64.zip). The [release page](https://github.com/jerm8832/QuietMount/releases/latest) includes release notes and source downloads.

1. Click the download button above to download the ARM64 application ZIP.
2. Extract the ZIP, quit any running QuietMount instance, and move `QuietMount.app` into your Applications folder. Existing configured shares are retained when replacing an older version.
3. Open QuietMount and allow Local Network access if prompted.
4. Look for the QuietMount menu bar icon and choose **Add Network Share** to get started.

**Requirements:** Apple Silicon Mac, macOS 13 (Ventura) or later, and an accessible SMB server on port 445.

The prebuilt application is not Apple-notarized. macOS may display a security warning when it is opened. Only download QuietMount from this project's official repository. If you prefer to build it yourself, follow the [source build instructions](#build-from-source) below.

## Features

- **Automatic SMB connections:** Configure multiple shares, each with a startup delay, retry interval, and maximum number of attempts. In 0.4, wake and usable network-path changes can trigger a new capped retry cycle for eligible shares.
- **Network share browser:** Discover Bonjour SMB servers, enter a server manually, list its available disk shares, and populate connection settings from a chosen folder.
- **Mounted drives:** Identify already mounted SMB shares and add them directly from the menu.
- **Quiet operation:** Background connection attempts use the macOS NetFS framework without presenting a password dialog. Network discovery and share listing occur only when requested.
- **Keychain authentication:** Sign in through Finder and save credentials in macOS Keychain. QuietMount does not store passwords in its settings.
- **Menu bar controls:** Connect, open in Finder, safely disconnect, pause, resume, and optionally launch at login.
- **Native app:** Built using Objective-C and Apple frameworks, with no third-party runtime dependencies.
- **Software update checker (0.4):** Manual checking and optional daily checks; opens the official GitHub download or release page only.

## Screenshot

<p align="center">
  <img src="screenshots/network-share-browser.png" alt="QuietMount Browse Network Shares dialog showing an SMB share with Mounted status" width="560">
</p>

<p align="center"><em>Browse SMB shares and see mounted status at a glance. Screenshot edited to anonymize the server name and remove the desktop background.</em></p>

## Getting started

1. Click the QuietMount menu bar icon and select **Add Network Share**.
2. Choose **Browse Network Shares** to discover SMB servers, or enter a hostname or IP address manually.
3. Click **List Shares** and select a folder. **Use Share** fills in the connection details.
4. If authentication is required, use **Sign In with Finder** and save your credentials to Keychain when offered.
5. Configure your startup delay, retry interval, maximum attempts, and whether the share should connect automatically.
6. Click **Save**. Use **Connect Now** to try immediately.

You can also choose **Mounted Drives** to add a share that is already mounted in Finder.

For detailed instructions, including troubleshooting and retry behavior, see the [user guide](USER-GUIDE.txt).

## Build from source

Building from source requires Apple's Command Line Tools. The build script produces a locally ad-hoc signed application.

The published binary and default source build are ARM64. An optional Intel source build is possible with `ARCH=x86_64 bash Build.command`, but Intel runtime behavior has not been verified and no Intel binary is included in the release.

1. Download or clone the repository:

   ```bash
   git clone https://github.com/jerm8832/QuietMount.git
   cd QuietMount
   ```

   Alternatively, download the source ZIP, extract it, and open its folder.

2. Ensure Apple's Command Line Tools are installed. If needed:

   ```bash
   xcode-select --install
   ```

3. Build the application:

   ```bash
   bash Build.command
   ```

   You may also double-click `Build.command` in Finder if the executable permission is retained. The script runs offline parser and address-validation tests, compiles the app, generates its icon, checks the architecture, and verifies its local signature.

4. Move the resulting `QuietMount.app` into Applications. Quit any previous copy before replacing it.
5. Open QuietMount and allow Local Network access if prompted.

If rebuilding from the same folder, first move the previous `QuietMount.app` out of that folder.

## Privacy and resource usage

QuietMount stores the server, share name, display name, and connection preferences in local macOS settings. It does not store SMB passwords or the optional temporary browsing username in those settings. Credentials are handled by macOS and Keychain.

QuietMount does not continuously scan the network. Bonjour discovery is limited to eight seconds, and on-demand share enumeration uses `smbutil view -N` with a 15-second limit. Mount monitoring uses local volume notifications rather than a repeating polling timer. Failed retries stop at the configured limit. Version 0.4 can start a fresh capped cycle after wake or a usable network-path change (at most one new stopped/idle recovery cycle per eligible share per minute). Explicitly paused, disconnected, manually managed, authentication-blocked, and active shares are not restarted by recovery. Network-path observation is event-driven, not a scan.

Update checking is off by default for automatic checks; a manual check or enabled daily check sends an unauthenticated HTTPS request for public release metadata to GitHub. No share details or credentials are included. No download or installation occurs without an explicit user action. Actual idle CPU and memory measurements vary by system and have not yet been independently benchmarked.

## Known limitations

- Only SMB root shares on standard port 445 are supported. WebDAV, NFS, custom ports, and IPv6 are not currently supported.
- Discovery finds servers that advertise SMB through Bonjour; other servers can be entered manually.
- Some servers do not allow share enumeration without an authenticated session. Manual entry remains available.
- Mounted status is based on the cached macOS mount table. Different hostnames or IP aliases for the same server may not match the existing mount.
- The prebuilt application and source builds are locally signed, not Apple-notarized. macOS privacy and Keychain prompts are controlled by the operating system.

The build includes offline parser, version-comparison, and recovery-policy tests. A stale mount can remain listed until macOS recovers or ejects it; recovery never forcibly unmounts it. Native UI, authentication, discovery, and real SMB connections should be checked on the target Mac using [TESTING.txt](TESTING.txt).

## Project files

| File | Purpose |
| --- | --- |
| `QuietMount.m` | Native menu bar application and connection management |
| `QMShareListing.m` / `.h` | SMB share-list parser and address validation |
| `QuietMount.png` | Official app icon |
| `QMUpdate.m` / `.h` | Offline GitHub release parsing and safe download selection |
| `QMPolicy.c` / `.h` | Portable version comparison and reconnect eligibility |
| `Info.plist` | macOS app bundle metadata |
| `Build.command` | Local macOS build and test script |
| `Tests/` | Offline share-list, update, version and recovery policy tests |

## Feedback and contributions

Have an idea for QuietMount? [Request a feature](https://github.com/jerm8832/QuietMount/issues/new?title=Feature%20request%3A%20&body=%23%23%20Feature%20request%0A%0A**What%20problem%20would%20this%20solve%3F**%0A%0A%0A**What%20would%20you%20like%20QuietMount%20to%20do%3F**%0A%0A%0A**Additional%20context%20(optional)**%0A%0A). Bug reports and improvements are also welcome through [GitHub Issues](https://github.com/jerm8832/QuietMount/issues). When reporting an SMB issue, include your macOS version and the relevant error message, but do not post passwords, personal hostnames, or account details.

See the [changelog](CHANGELOG.md) for release history.

## License

QuietMount is available under the [MIT License](LICENSE).
