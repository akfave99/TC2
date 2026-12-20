# TC2

[Review past iPhone connections](FORENSICS.md)

## Standalone build 0.3.0 (5)

TC2 is a macOS GUI for reviewing phone evidence, saved network captures and local security checks. This source repository excludes installers, scanner downloads, run history and signing credentials. See [installation instructions](macos/INSTALL.txt). The signed GUI includes CPython, Qt, PySide6 and uv. It can launch and import reports offline without a checkout. Scanners and current rules install separately. The development build below has different paths.

The updater stores packages under ~/Library/Application Support/TC2. Weekly updates require opt-in and run on the next launch after seven days. They can upgrade shared Homebrew dependencies. The updater checks upstream cask hashes for osquery and Android tools and the ISDi package digest for its database. The rule archives are fetched via HTTPS and validated with the installed engines when available. Public indicators must parse before activation. The update workflow downloads tools and rules. Providers can observe requests and network addresses. The per-user scanner set changes via an atomic symlink switch after setup passes. One previous set is retained. This rollback protection does not cover Homebrew-managed packages.

### Development workflow

On an Apple Silicon Mac with uv, run `uv venv --python 3.12` then `uv pip install -r requirements.txt`. Run `.venv/bin/python test_gui.py` for an isolated smoke test. No companion monitor is required.

Select a check to see its prerequisites and instructions. Use Setup guide for the upstream instructions. The app checks ~/.local/bin, Homebrew, Wireshark and standard system directories. It never requests root. Run only on authorized systems and use trusted inputs. Optional tools may communicate externally under their own settings. Check scanner access and network exposure before starting ISDi.

- Network connections uses the built-in lsof snapshot. [TShark](https://www.wireshark.org/docs/man-pages/tshark.html) provides bounded live summaries. [osquery](https://osquery.io/) lists startup items.
- Analyze an existing capture with [Suricata](https://docs.suricata.io/), [Zeek](https://docs.zeek.org/) or [Snort 3](https://docs.snort.org/). Configure rules separately. These runs do not install persistent sensors.
- [ISDi](https://pypi.org/project/isdi-scanner/) opens a separate web interface. Import its exported text report. Wazuh, TinyCheck and AndroDR are import only.
- [MVT](https://docs.mvt.re/) requires prior acquisition and indicator preparation. Use a decrypted iPhone backup or an extracted AndroidQF collection. Seek expert review for suspected targeted surveillance.

Each run has a private user folder under ~/Library/Application Support/TC2/Runs with its command, time, status, merged console output or imported file, and any local tool reports. The preview shows the last 96 KB of output. Use Finder for full reports and to remove runs after stopping. These files are unencrypted and may be backed up. No automatic scoring or deduplication is performed. A zero exit status describes process completion only. Interrupted runs may be incomplete.

## Development and distribution

Run the GUI from source with `.venv/bin/python TC2.py`. For a local launcher, install Xcode command line tools and Homebrew Python 3.12 under /opt/homebrew, then run `bash macos/build.sh`. This generates the radar icon from macos/icon.py and replaces the development bundle in the checkout. Keep that launcher beside the environment. The standalone packager needs the generated icon.

Run test_gui.py and test_updates.py with the environment Python. The guided and scanner integration tests also require local scanner installations and rules. Do not include actual reports or device data in commits, screenshots or test fixtures.

## Rights

Original TC2 code is licensed under the [MIT License](LICENSE). Third-party materials retain their own terms. See [packaging notices](macos/licenses/README.txt). Before distributing a binary, review the exact bundled libraries, their notices and corresponding source obligations, including Qt and the Python runtime dependencies. A signed binary exposes the Developer ID identity.

### Rebuild the release

Use the build environment in /private/tmp/TC2-release or set TC2_BUILD. Create a Python 3.12 .venv in that directory with PyInstaller 6.22.3 and PySide6-Essentials 6.12.1. The packaging script uses the development icon and the Apple Silicon Homebrew uv executable. Run macos/package.sh, set TC2_SIGNER to the Developer ID Application identity, then run macos/sign.py with the dist/TC2.app path and macos/disk.sh. Use a fresh staging directory for each disk image. Verify the signed image, create release/ and copy the image into it and run macos/notarize.sh with TC2_PROFILE set to an authenticated notarytool profile. The script submits the DMG to Apple, checks acceptance, staples, validates, checks Gatekeeper and updates SHA256SUMS. Never add credentials to the repository.

This review copy uses a placeholder bundle identifier. Choose a unique identifier before building.
