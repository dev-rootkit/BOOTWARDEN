# 🛡️ BootWarden

**Linux x86-64 boot integrity research focused on EFI bootloader tampering.**

[![Rust](https://img.shields.io/badge/Rust-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![C](https://img.shields.io/badge/C-00599C?logo=c&logoColor=white)](https://en.wikipedia.org/wiki/C_(programming_language))
[![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Assembly](https://img.shields.io/badge/x86--64_Assembly-6E4C13?logo=assemblyscript&logoColor=white)]()
[![EDK II](https://img.shields.io/badge/EDK_II-2C8EBB?logo=uefi&logoColor=white)](https://github.com/tianocore/edk2)
[![QEMU](https://img.shields.io/badge/QEMU-FF6600?logo=qemu&logoColor=white)](https://www.qemu.org/)
[![OVMF](https://img.shields.io/badge/OVMF-4B8BBE?logo=uefi&logoColor=white)](https://github.com/tianocore/edk2)
[![swtpm](https://img.shields.io/badge/swtpm-6A5ACD?logo=trusted&logoColor=white)](https://github.com/stefanberger/swtpm)
[![GDB](https://img.shields.io/badge/GDB-A42E2B?logo=gnu&logoColor=white)](https://www.gnu.org/software/gdb/)
[![Platform](https://img.shields.io/badge/platform-Linux-lightgrey.svg)]()
[![Status](https://img.shields.io/badge/status-pre--alpha-yellow.svg)]()

---

## Overview

For a quick [host status report](docs/POLICY.md#combined-host-status), build with `cargo build --release --locked` and run `target/release/bootwarden status --text` as a regular Linux user.

The [threat model](docs/THREAT_MODEL.md) defines the first Linux scanner. The [Rust CLI](docs/SCANNER.md) compares offline EFI files with a pinned inventory. A changed digest can also indicate a legitimate update. Matching bytes cannot establish what ran in memory.

[bootwarden review](docs/SCANNER.md#review-a-proposed-update) compares a proposed EFI inventory with the pinned baseline before approval.

[bootwarden inspect](docs/INSPECT.md) reads PE headers and section digests from an offline EFI image or directory. Use `scan --inspect` to include these checks in a pinned comparison. Linux users can supply a public certificate for optional signature verification.

The [offline audit](docs/AUDIT.md) produces a standalone HTML report, compares section changes with a pinned prior scan and shows [SBAT generation checks](docs/INSPECT.md#sbat-component-generations).

Run `python3 lab/demo.py` after building the release CLI to see a synthetic report without a VM. Use [foreground observation](docs/AUDIT.md#observe-a-snapshot-directory) to keep a local history across scans.

[bootwarden trust](docs/TRUST.md) inventories visible EFI signature lists and optional certificate fingerprints.

[bootwarden pcr](docs/PCR.md) compares SHA-256 PCRs 4 and 7 with the firmware event log, using live readings or an [offline capture](docs/PCR.md#offline-replay).

[BW-PRE](lab/README.md#uefi-diagnostics) reports the UEFI environment in a disposable QEMU guest.

The [ESP validation suite](lab/README.md#esp-validation) checks for missed file changes and false alarms on inert fixtures.

## Check a release build

On Linux x86-64, use a regular account with Rust, Cargo, a C linker and Python 3.11 or later. Run from the repository root.

```sh
python3 lab/check_release.py
```

This builds the CLI with the committed lockfile, runs the Rust and Python tests in release mode and saves the executable's SHA-256 and the ESP validation results. See [release checks](docs/RELEASE.md) for individual commands, report fields and coverage limits.

Keep the printed `--verify` command separately to [recheck the saved files](docs/RELEASE.md#recheck-saved-files) later without executing the scanner.

### BW-002 / Run the lab

```sh
python3 lab/test_bw002.py
```

Four tests cover matching files, a one-byte change, a simulated permission error and an unavailable baseline. The fixtures contain inert text. No root privileges, live ESP access or external packages are required.


## Planned detection research

[Detection matrix](docs/DETECTION_MATRIX.md) · [Case studies and sources](docs/research/README.md)

The first target is offline EFI System Partition (ESP) comparison against a separately verified manifest. Run [bootwarden policy](docs/POLICY.md) for read-only observations from the running Linux system. Firmware and memory checks remain research questions.

## Planned modes

- **Pre-boot** — explore collecting EFI evidence before the OS handoff.
- **Linux userspace** — compare ESP files and review exported evidence and security policy state.

## Example verdicts

| Result | Meaning in BW-002 |
|---|---|
| `MATCH` | Both SHA-256 digests agree. |
| `CHANGED` | The digests differ. |
| `UNKNOWN` | At least one file could not be read. |
## 🛠️ Planned Tech Stack

| Technology | Purpose |
|---|---|
|  **Rust** | Core engine, CLI, ESP and integrity analysis |
|  **C** | Low-level UEFI components |
|  **Python** | Automation, testing, lab tooling |
|  **x86-64 Assembly** | Machine code analysis and reverse engineering |
|  **EDK II** | UEFI application development |
|  **QEMU + KVM** | Virtualization |
|  **OVMF** | Virtual UEFI firmware |
|  **swtpm** | TPM 2.0 emulation |
|  **GDB** | Debugging |
|  **Ghidra** | Static binary analysis |
|  **GitHub Actions** | CI/CD |
|  **Kali Linux** | Physical test bench |

## Proposed architecture

```mermaid
flowchart TD
    A["Offline ESP snapshot"] --> C["File comparison"]
    B["Approved manifest"] --> C
    C --> D["Findings and coverage"]
    E["Linux policy observations"] --> D
    F["Optional pre-boot evidence"] --> D
```

## Phase 2 / [Kali VM setup](lab/README.md)

QEMU/KVM, OVMF and a software TPM. Debian guest restore observed. See the roadmap for verification limits.

## Status

[Threat model](docs/THREAT_MODEL.md) · [Roadmap](docs/ROADMAP.md) · Linux only. No live bootkit detection or firmware coverage has been validated.
