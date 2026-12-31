# BOOTWARDEN / Roadmap

Linux x86-64 first. [Phase 1 design](THREAT_MODEL.md) is documented. Phase 2 begins with a laboratory restore. The estimated weeks are planning targets.

| Phase | Weeks | Exit criterion |
|---|---|---|
| 0 · Research | 1–2 | Document evidence and blind spots for Bootkitty, Antarctic, Glupteba, CosmicStrand and Thunderstrike. |
| 1 · Threat model | 3 | Define trusted inputs, failure modes and limits for each check. |
| 2 · Laboratory | 4 | Restore a clean QEMU / OVMF / swtpm snapshot. |
| 3 · Integrity scanner | 5 | Rust CLI distinguishes file changes, additions, removals and incomplete scans on a test ESP. |
| 4 · UEFI diagnostics | 6 | Read-only EDK II app reports environment details in a VM. |
| 5 · Measured boot | 7 | Compare event log replay with TPM measurements and report gaps. |
| 6 · Hardening | 8 | Test baseline protection and reversible update approval. |
| 7 · Validation | 9 | Record misses and false alarms on benign fixtures. |
| 8 · Release | 10 | Publish reproducible tests, build instructions and coverage limits. |

## Lab notes

- **BW-001** — Kali Linux, kernel `7.0.12+kali-amd64`. EFI visible, VFAT mounted at `/boot/efi`. Secure Boot and TPM status unverified.
- **BW-002** — [Fixture comparison](../lab/test_bw002.py). The baseline is generated for the test only. Real deployments need a separately verified baseline.
