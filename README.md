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

BootWarden is in Phase 0. The first experiment compares a known file in two temporary directory trees. A changed digest can also indicate a legitimate update. Matching bytes cannot establish what ran in memory.

### BW-002 / Run the lab

```sh
python3 lab/test_bw002.py
```

Four tests cover matching files, a one-byte change, a simulated permission error and an unavailable baseline. The fixtures contain inert text. No root privileges, live ESP access or external packages are required.

**Next contribution:** Add a test for a missing snapshot file. Expect `UNKNOWN` until a complete directory inventory can establish absence.

## Planned detection research

| Module | Proposed evidence | Cases to study |
|---|---|---|
|  **ESP Integrity** | Hashes of files in EFI System Partition vs. baseline; rogue `.efi` files | GRUB tampering, old vulnerable loaders (BlackLotus, BlackX) |
|  **Bootloader Chain** | `shim` and `GRUB2` integrity on disk and in memory; `grub_verifiers_open` | Bootkitty, GRUB verifier patching |
|  **Kernel Image** | In-memory unpacked kernel hash vs. baseline; `module_sig_check` | Bootkitty, Antarctic, in-memory kernel patching |
|  **Boot Services Hooks** | Function pointers in Boot Services Table (`LoadImage`, `StartImage`) | Glupteba, EfiGuard, boot-chain interception |
|  **Secure Boot State** | Secure Boot / Lockdown / `MokSBSStateRT` consistency | Antarctic, Lockdown state manipulation |
|  **MOK / dbx** | Registered MOK list; unrevoked old loaders; dbx state | BlackLotus, BlackX, anomalous MOK |
|  **SPI Flash** | Firmware component hashes (`CORE_DXE`, `CSMCORE`) vs. baseline (where accessible) | CosmicStrand, MoonBounce, LoJax, MosaicRegressor |
|  **LogoFAIL** | Boot logo image integrity in firmware | Bootkitty (CVE-2023-40238) |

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

## Proposed Architecture

```mermaid
flowchart TD
    A["BootWarden"] --> B["Pre-boot UEFI App"]
    A --> C["Post-boot Userspace"]
    A --> D["Report Engine"]
    B --> E["Core Integrity Engine"]
    C --> E
    E --> F["ESP"]
    E --> G["GRUB"]
    E --> H["Kernel"]
    E --> I["Boot Services"]
    E --> J["MOK / dbx"]
    E --> K["Secure Boot State"]
    E --> L["SPI Flash"]
    E --> M["LogoFAIL"]
```

## Status

[Roadmap](docs/ROADMAP.md) · Linux only. No live bootkit detection or firmware coverage has been validated.
