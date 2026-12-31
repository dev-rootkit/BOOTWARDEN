# 🛡️ BootWarden

**Chain-of-trust integrity checker for Linux/Windows boot chains — detects UEFI bootkits and firmware implants.**

[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-000000?logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![C](https://img.shields.io/badge/C-00599C?logo=c&logoColor=white)](https://en.wikipedia.org/wiki/C_(programming_language))
[![Python](https://img.shields.io/badge/Python-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Assembly](https://img.shields.io/badge/x86--64_Assembly-6E4C13?logo=assemblyscript&logoColor=white)]()
[![EDK II](https://img.shields.io/badge/EDK_II-2C8EBB?logo=uefi&logoColor=white)](https://github.com/tianocore/edk2)
[![QEMU](https://img.shields.io/badge/QEMU-FF6600?logo=qemu&logoColor=white)](https://www.qemu.org/)
[![OVMF](https://img.shields.io/badge/OVMF-4B8BBE?logo=uefi&logoColor=white)](https://github.com/tianocore/edk2)
[![swtpm](https://img.shields.io/badge/swtpm-6A5ACD?logo=trusted&logoColor=white)](https://github.com/stefanberger/swtpm)
[![GDB](https://img.shields.io/badge/GDB-A42E2B?logo=gnu&logoColor=white)](https://www.gnu.org/software/gdb/)
[![Ghidra](https://img.shields.io/badge/Ghidra-FF6B6B?logo=nsa&logoColor=white)](https://ghidra-sre.org/)
[![GitHub Actions](https://img.shields.io/badge/GitHub_Actions-2088FF?logo=github-actions&logoColor=white)](https://github.com/features/actions)
[![Kali Linux](https://img.shields.io/badge/Kali_Linux-557C94?logo=kali-linux&logoColor=white)](https://www.kali.org/)
[![Platform](https://img.shields.io/badge/platform-UEFI%20%7C%20Linux%20%7C%20Windows-lightgrey.svg)]()
[![Status](https://img.shields.io/badge/status-active%20development-yellow.svg)]()
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg)]()

---

## 📖 Overview

**BootWarden** verifies each link in the boot chain of trust — from firmware to kernel — and flags signs of compromise associated with publicly documented UEFI bootkits and firmware implants.

It is **not an antivirus**. It is a complementary visibility layer for boot-chain integrity that traditional EDR/XDR often misses.

## 🔍 What It Checks

| Module | What it verifies | Covers |
|---|---|---|
| 🧱 **ESP Integrity** | Hashes of files in EFI System Partition vs. baseline; rogue `.efi` files | GRUB tampering, old vulnerable loaders (BlackLotus, BlackX) |
| 🔗 **Bootloader Chain** | `shim` and `GRUB2` integrity on disk and in memory; `grub_verifiers_open` | Bootkitty, GRUB verifier patching |
| 🧠 **Kernel Image** | In-memory unpacked kernel hash vs. baseline; `module_sig_check` | Bootkitty, Antarctic, in-memory kernel patching |
| 🪝 **Boot Services Hooks** | Function pointers in Boot Services Table (`LoadImage`, `StartImage`) | Glupteba, EfiGuard, boot-chain interception |
| 🔐 **Secure Boot State** | Secure Boot / Lockdown / `MokSBSStateRT` consistency | Antarctic, Lockdown state manipulation |
| 🗝️ **MOK / dbx** | Registered MOK list; unrevoked old loaders; dbx state | BlackLotus, BlackX, anomalous MOK |
| 💾 **SPI Flash** | Firmware component hashes (`CORE_DXE`, `CSMCORE`) vs. baseline (where accessible) | CosmicStrand, MoonBounce, LoJax, MosaicRegressor |
| 🖼️ **LogoFAIL** | Boot logo image integrity in firmware | Bootkitty (CVE-2023-40238) |

## ⚙️ Modes

- **Pre-boot (UEFI application)** — runs before OS handoff; checks ESP, bootloader, and firmware. Can act as a canary: stop or flag boot on failure.
- **Post-boot (userspace)** — runs after OS load; checks in-memory kernel, Boot Services, Lockdown/MOK/dbx state.

## 📊 Output

Structured JSON/HTML report with per-link risk assessment and remediation guidance.

```json
{
  "boot_chain": {
    "esp": { "status": "ok", "hash": "a1b2c3..." },
    "grub": { "status": "ok", "hash": "d4e5f6..." },
    "kernel": { "status": "warn", "hash": "g7h8i9...", "reason": "module_sig_check patched" },
    "boot_services": { "status": "ok" },
    "secure_boot": { "status": "ok", "lockdown": "integrity" },
    "mok": { "status": "ok", "entries": 3 },
    "spi_flash": { "status": "unknown", "reason": "no access" }
  }
}
🛠️ Tech Stack
Technology	Purpose
🦀 Rust	Core engine, CLI, ESP and integrity analysis
⚙️ C	Low-level UEFI components
🐍 Python	Automation, testing, lab tooling
🔩 x86-64 Assembly	Machine code analysis and reverse engineering
🏗️ EDK II	UEFI application development
🖥️ QEMU + KVM	Virtualization
📦 OVMF	Virtual UEFI firmware
🔐 swtpm	TPM 2.0 emulation
🐞 GDB	Debugging
🔬 Ghidra	Static binary analysis
🚀 GitHub Actions	CI/CD
🐉 Kali Linux	Physical test bench
🏗️ Architecture
text
┌─────────────────────────────────────────────────────────────┐
│                        BootWarden                            │
├─────────────────────────────────────────────────────────────┤
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐       │
│  │  Pre-boot    │  │  Post-boot   │  │   Report     │       │
│  │  UEFI App    │  │  Userspace   │  │   Engine     │       │
│  │  (C/EDK II)  │  │  (Rust CLI)  │  │  (JSON/HTML) │       │
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘       │
│         │                 │                 │               │
│  ┌──────▼─────────────────▼─────────────────▼───────┐       │
│  │              Core Integrity Engine               │       │
│  │  ESP · GRUB · Kernel · Boot Services · MOK/dbx  │       │
│  │  Secure Boot State · SPI Flash · LogoFAIL        │       │
│  └──────────────────────────────────────────────────┘       │
└─────────────────────────────────────────────────────────────┘
🚧 Status
Active development. Checks are based on publicly documented bootkit techniques. BootWarden does not replace full EDR/XDR solutions — it supplements them at a layer they often do not cover.
