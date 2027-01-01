# BOOTWARDEN / Roadmap

Linux x86-64 first. [Phase 1 design](THREAT_MODEL.md) is documented. Phase 2 restore observed. Phase 3 lab checks passed on Kali. Phase 4 UEFI diagnostics passed in QEMU on Kali and GitHub Actions. Phase 5 live and offline PCR checks passed on Kali. The estimated weeks are planning targets.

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
| 9 · [PE inspection](INSPECT.md) | | Inspect offline EFI files, section permissions and entry points with bounded reads. |
| 10 · [Signature checks](INSPECT.md#check-a-public-certificate-on-linux) | | Check a disposable diagnostic against matching and unrelated certificates. |
| 11 · [Offline audit](AUDIT.md) | | Review structural flags, SBAT generations and changes between pinned observations. |
| 12 · [Observation](AUDIT.md#observe-a-snapshot-directory) | | Track repeated offline scans and recovery events in a local session. |
| 13 · [Review priorities](AUDIT.md#review-a-saved-guest-comparison) | | Rank evidence for manual review and preserve incomplete results. |

## Lab notes

- **Linux test bench** - The operator reported that the Linux tests ran without errors before Phase 13. Individual guest verdicts and hardware coverage were not recorded in that update.

- **Phases 9–10** - The [Linux job](https://github.com/dev-rootkit/BOOTWARDEN/actions/runs/53149202126) checked the diagnostic from QEMU, its temporary signed copy and an unrelated test certificate. No firmware keys were changed.

- **BW-001** — Kali Linux, kernel `7.0.12+kali-amd64`. EFI visible, VFAT mounted at `/boot/efi`. Secure Boot and TPM status unverified.
- **BW-002** — [Fixture comparison](../lab/test_bw002.py). The baseline is generated for the test only. Real deployments need a separately verified baseline.

- **Phase 2 restore** — Debian 13 on QEMU booted after restoration. The operator’s two console photos showed the same eight EFI paths and visually matching SHA-256 values (four pairs). Both /dev/tpm0 and /dev/tpmrm0 were visible. This records a visual comparison only. No TPM state continuity, Secure Boot policy or file authenticity was established.

- **Phase 3 / BW-ESP** - The operator reported PASS for [the complete exercise](../lab/README.md#verify-change-detection) on Kali. The initial comparison matched eight files. The controlled change yielded six matches, one changed, one missing and one added. The incomplete scan replaced MISSING with UNKNOWN and preserved the other verdicts.

- **Phase 4 / BW-PRE** - The operator confirmed that [UEFI diagnostics](../lab/README.md#uefi-diagnostics) passed in the disposable OVMF guest on Kali with 10 configuration table entries. The [GitHub Actions run](https://github.com/dev-rootkit/BOOTWARDEN/actions/runs/53033826373) reported 11. Both guests produced complete reports. The count alone cannot identify which entries differed.

- **BW-POL** — Initial Linux host run returned five readable observations. Optional hardened profile added for configuration comparison. The operator confirmed four deviations and zero unknown rules on the lab host. This describes the selected configuration profile only.

- **BW-TRUST** — Kali build and partial inventory confirmed. One dbx payload parsed with 222 SHA-256 entries. PK, KEK, db and MokListRT were not visible. No conclusions about revocation freshness or enrollment history. Compact output confirmed on Kali. The EFI variable directory was nonempty and the MOK table path was not visible.

- **Phase 5 / BW-PCR** - The [live and offline comparison](PCR.md#compare-live-and-offline-checks-on-kali) passed on Kali. Both modes reported MATCH for PCR 4 (3 SHA-256 extensions) and PCR 7 (6 SHA-256 extensions). Neither register had missing SHA-256 digests. These counts describe the observed boot only. Synthetic tests cover mismatches, missing digests, absent registers and invalid logs.

- **Phase 6 / BW-ESP** - The operator confirmed PASS on Kali for the [guest export exercise](../lab/README.md#verify-change-detection) covering update, rejection of a mismatched manifest, rejection of a stale catalog and authorized rollback. The verifier operator supplies the [minimum catalog generation](SCANNER.md#reject-stale-catalogs) and approved digest independently of the snapshot.

- **Phase 7 / BW-ESP** - The [benign validation suite](../lab/README.md#esp-validation) passed locally on 11 cases with 8 expected file differences, 13 matches and 3 unknowns. The [guest export mode](../lab/README.md#validate-the-restored-guest-export) passed the same cases on a simulated eight-file export with 8 expected differences, 73 matches and 9 unknowns. Neither run produced a miss or false alarm. These counts describe the fixtures only.

- **Phase 8 / CLI** - The [release checks](RELEASE.md) build with the committed lockfile, run the test suites against the release profile and record executable and report digests. Guest and hardware checks remain separate.
