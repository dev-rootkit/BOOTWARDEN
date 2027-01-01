# Inspect EFI images offline

Build with `cargo build --release --locked` from the repository root. Use an unprivileged account and an offline copy on a trusted host. Keep output files outside the input tree. Do not use a directory that can change during traversal. BootWarden reads the image as data and never boots it.

## One file or a directory

```sh
bw=target/release/bootwarden
"$bw" inspect ./BootWarden.efi
"$bw" inspect ./snapshot --summary
```

A direct path selects one regular file of any extension. A directory selects regular `.efi` files through the same case-insensitive ASCII path checks as [inventory](SCANNER.md). Links and ambiguous paths make coverage incomplete. Ancestor directories and mounts must be trusted.

The full report includes file and raw section SHA-256, machine, PE32 or PE32+ format, subsystem, preferred image base, entry RVA, file offset, section names, sizes and permissions. In Ghidra, add the entry RVA to the image base used in the project to locate the entry point. The file offset indexes bytes on disk. A null offset means the parser could not map the entry point to file bytes. `--summary` omits section details and their digests.

| Status | Meaning |
|---|---|
| OK | The requested checks completed without a review flag |
| REVIEW | Inspect the warnings or certificate result |
| UNKNOWN | A read, parsing or verification step could not complete |

Exit 0 means no flags, 1 means review, 2 means invalid input or incomplete coverage. Unknown results take precedence over review. Other files retain their results. The parser limits each image to 64 MiB, a directory inspection to 1,024 EFI files, each image to 96 sections and 256 certificate records. These are implementation limits.

The checks flag writable executable sections, unexpected entry locations, non-EFI subsystems, unrecognized architectures and certain machine/format inconsistencies. A flag can have benign causes. The parser checks selected bounds and overlaps, without emulating a firmware loader. It does not interpret instructions, inspect runtime memory or detect malware by name.

## Include inspection in a baseline comparison

```sh
"$bw" scan --root ./snapshot --manifest approved.json --manifest-sha256 "$PIN" \
  --source restored --collected-at "$COLLECTED_AT" --inspect
```

Supply the trusted manifest digest and acquisition time independently. Each observed file is read once for both the hash and the PE checks. The usual file verdicts remain in `findings`. See `inspection.files` for the extra evidence. A file can match the manifest and still have a review flag. A readable malformed file still has a digest. `file_coverage` describes inventory coverage while `coverage` combines both checks. Without `--inspect`, existing comparison semantics are unchanged.

## Check a public certificate on Linux

Install the distribution's `sbsigntool` and `openssl` packages. Use one independently trusted public PEM certificate. Keep private keys out of the scan.

```sh
"$bw" inspect ./snapshot --cert ./trusted.pem
```

The same `--cert` option works on `scan --inspect`. BootWarden records the SHA-256 of the supplied PEM file bytes, checks the certificate with OpenSSL and passes private temporary copies of the certificate and captured image to `/usr/bin/sbverify`. Helper calls have a 15-second timeout each. Only run this on an isolated analysis host with maintained tools.

| Verification | Meaning |
|---|---|
| NOT_REQUESTED | No certificate supplied. Table counts describe metadata only |
| NO_PKCS7 | No recognized PKCS#7 record in the PE certificate table |
| VERIFIED | sbverify returned success for the supplied certificate |
| NOT_VERIFIED | sbverify returned 1. This includes an unrelated certificate and may include tool errors |
| UNKNOWN | Verification could not complete |

The result describes this specific check. It cannot establish firmware enrollment, revocation status, Secure Boot enforcement or the origin of every byte. File hashes cover the entire file and may differ even when signatures verify.

## SBAT component generations

The inspector reads [shim SBAT](https://github.com/rhboot/shim/blob/main/SBAT.md) version 1 rows in a `.sbat` section. Component names, generations, vendor, package and version appear in both full and summary JSON. Missing metadata is allowed by default. Malformed or ambiguous sections give UNKNOWN while preserving the file digest and available PE fields.

Use the optional `--sbat-min NAME=GENERATION` on `inspect`, `scan --inspect` or `lab/audit.py`. Repeat it for distinct names. Each requested component must be present in **every selected file**. Select one image if only that image should contain the component. The following example uses fictional local requirements.

```sh
target/release/bootwarden inspect ./sample.efi --sbat-min loader=4 --sbat-min loader.lab=2
```

An observed value below the minimum raises `SBAT_BELOW_MINIMUM`. An absent required name gives UNKNOWN. Comparisons are exact and case sensitive. The parser supports up to 128 six-field UTF-8 rows, 2,048 bytes per row and 64 KiB of section data. The local policy does not import SbatLevel, consult revocation services or change firmware. Treat component claims as untrusted metadata.

## Lab check

After [running the diagnostic](../lab/README.md#inspect-the-diagnostic-in-ghidra) with `--keep-efi`, pass the printed path to `python3 lab/check_signatures.py`. The test generates two disposable identities, signs a temporary copy of the lab diagnostic and verifies unsigned, matching and unrelated certificate cases. It never enrolls a key or boots the signed copy.

Format and tool references include the [Microsoft PE specification](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) and the [sbverify manual](https://manpages.debian.org/testing/sbsigntool/sbverify.1.en.html).
