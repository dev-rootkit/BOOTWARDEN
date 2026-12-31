# Linux detection matrix

[Evidence review](research/README.md) · [Roadmap](ROADMAP.md)

**Decision:** ship an offline ESP comparison first. The current lab checks one pair of files. All controls below are requirements, not released features. P0 is the first deliverable. P1 adds Linux context. P2 requires a separate evidence source or feasibility study.

| ID | Priority / collector | Evidence and decision | Limits and benign explanations |
|---|---|---|---|
| BW-ESP | P0 / Linux, offline | Compare relative paths, file sizes and SHA-256 digests of EFI files against an approved manifest, including shim, GRUB and fallback paths. | Package updates and dual boot change files. A match says nothing about execution. |
| BW-POL | P1 / Linux, read-only | Record SecureBoot, SetupMode, shim validation state where exposed, kernel lockdown and module-signature policy separately. Report deviations only against a declared distribution and kernel profile. | Custom kernels, missing securityfs and unsupported interfaces are possible. Unavailable evidence is UNKNOWN. |
| BW-TRUST | P1 / Linux, read-only | Inventory visible MOK certificate fingerprints and dbx state with source and date. Compare changes against approved enrollment and revocation records. | MOK and firmware trust stores have different roles. Local driver signing is common. Do not equate a raw file hash with a UEFI image digest or infer authorization from a filename. |
| BW-PCR | P1 / measured boot | Compare event log replay to corresponding PCR values for the same boot and bank. Report gaps separately. | Updates change measurements. Agreement covers recorded events only. Local replay is not independent attestation. |
| BW-PRE | P2 / pre-boot | Evaluate trusted pre-handoff observations of Boot Services table integrity against a platform profile. | Addresses vary. No generic pointer blacklist. A post-boot agent can consume exported observations only. |
| BW-MEM | P2 / independent acquisition | Assess whether a trusted capture and exact build metadata permit meaningful comparisons of GRUB or kernel code. | Relocation, runtime alternatives and live patches can change bytes. No whole-memory digest verdict or privileged memory access in v1. |
| BW-FW | P2 / offline firmware | Compare authenticated, model- and revision-matched firmware components by identity and content. Assess logo parser advisory applicability separately from image provenance. | Vendor customization, mutable regions and firmware updates require different references. A logo hash cannot diagnose LogoFAIL. No SPI writes or automatic remediation. |

## P0 acceptance contract

- Require an explicit snapshot root and separately trusted manifest. Never enroll the current snapshot automatically. Do not follow links outside the snapshot. Reject ambiguous paths and case collisions.
- Record the source, collection time, baseline ID, relative path, expected and observed digests when available, verdict and reason. Preserve individual errors. Do not collect file contents in reports.
- Return MATCH or CHANGED only after reading both sides successfully. ADDED requires a complete baseline for that scope. MISSING requires successful enumeration of the relevant directory. A missing root, failed read, invalid reference or incomplete coverage yields UNKNOWN for affected checks.
- Report coverage separately from findings. An unreadable directory must not hide a change elsewhere. Never report a clean scan when coverage is incomplete.
- A legitimate loader update should yield CHANGED until separately reviewed. Repeating the scan must never silently bless it. Do not modify the ESP, firmware variables or boot order.

## Reference boundaries

[UEFI Boot Services](https://uefi.org/specs/UEFI/2.10/07_Services_Boot_Services.html) defines the handoff boundary. [Linux module signing](https://docs.kernel.org/admin-guide/module-signing.html) documents policy choices. Neither source establishes the active policy of a particular laptop.
