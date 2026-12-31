# BW-TRUST / Linux runtime inventory

```sh
cargo build --release
./target/release/bootwarden trust
./target/release/bootwarden trust --details
```

Run as the regular user. The command reads PK, KEK, db, dbx and the visible MokListRT export. It does not enroll keys, mount filesystems or write to firmware. Use the summary for routine diagnostics. Detailed fingerprints can identify local certificates.

| State | Meaning |
|---|---|
| READ | A list containing entries was parsed |
| EMPTY | The readable payload contained zero entries |
| NOT_VISIBLE | The path was absent, possibly because the interface was unavailable |
| DENIED | Permissions prevented reading |
| UNKNOWN | Other I/O failure or malformed list structure |

Exit 0 means all five named sources could be read and structurally parsed. Exit 2 means incomplete coverage. A missing PK path can be consistent with Setup Mode. Missing paths alone cannot establish key deletion.

The efivarfs reader skips the four attribute bytes. For MokListRT the Linux MOK configuration table is preferred when present, without an attribute prefix. Otherwise only the unsuffixed runtime variable is inspected. Additional split variables are outside this scope.

The payload digest covers the entire exposed list in original order. Counts refer to entries, including duplicates. The optional X.509 fingerprints cover the bytes after the owner GUID. Type labels come from EFI signature type identifiers. This is not DER validation, chain verification, an assessment of effective trust or a check that revocations are current.

References: [UEFI signature databases](https://uefi.org/specs/UEFI/2.10_A/32_Secure_Boot_and_Driver_Signing.html), [Linux efivarfs](https://docs.kernel.org/filesystems/efivarfs.html).
