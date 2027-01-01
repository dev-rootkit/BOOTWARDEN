# BW-POL / Running Linux host

## Combined host status

Run these commands on the Linux host being observed.

```sh
cargo build --release --locked
target/release/bootwarden status --text
target/release/bootwarden status --profile hardened
```

The first status command prints a short overview. The second returns JSON including the optional profile. Both combine kernel policy with a [runtime trust summary](TRUST.md) and [PCR 4 and 7 checks](PCR.md). The optional `--log-stdin` flag accepts the binary event log from this host and this boot. The command keeps guest disks and offline inventory checks separate.

| Exit | Status | Meaning |
|---|---|---|
| 0 | OBSERVED | All requested evidence was available with no mismatches or selected profile deviations |
| 1 | REVIEW | Complete observations with at least one PCR mismatch or profile deviation |
| 2 | INCOMPLETE | One or more observations unavailable. Known deviations and mismatches remain in the review list |

Use the JSON fields `unavailable` and `review` to distinguish missing evidence from differences. An empty store is readable. Without a selected profile, the command only reports kernel settings. OBSERVED does not establish system integrity. No host configuration or firmware variables are changed.

## Individual policy checks

From the repository root, build and run as a regular user.

```sh
cargo build --release --locked
./target/release/bootwarden policy
```

Running on Kali inspects Kali even when a QEMU window is open. The command does not read VM images, mount filesystems, load modules or modify EFI variables.

| Field | Observation |
|---|---|
| secure_boot | Firmware SecureBoot flag reported through efivarfs |
| setup_mode | Firmware SetupMode flag. Disabled does not imply Secure Boot is active. |
| lockdown | Bracketed mode from securityfs |
| module_sig_enforce | Module signature enforcement parameter. A disabled flag alone cannot establish that an unsigned module would load. |
| modules_disabled | An enabled flag means module loading is disabled. |

Without a profile, exit 0 means all five observations were available. Exit 2 means at least one check returned UNKNOWN. Each unavailable or malformed value includes the source path and reason. Missing interfaces, permissions and kernel configuration can all limit coverage.

## Optional hardened profile

```sh
./target/release/bootwarden policy --profile hardened
```

This opt-in project profile makes four independent configuration comparisons. It is not a Kali default or a malware verdict.

| Rule | Required observation |
|---|---|
| secure_boot | enabled |
| setup_mode | disabled |
| lockdown | integrity or confidentiality |
| explicit_module_restriction | module_sig_enforce enabled or modules_disabled enabled |

The last rule checks two explicit controls. Other mechanisms may also restrict module loading. An UNKNOWN input keeps overall coverage incomplete even when the other input satisfies the rule.

The assessment lists PASS, DEVIATION or UNKNOWN per rule. Exit 0 means complete and aligned, 1 means complete with deviations, 2 means incomplete observations. Known deviations remain visible even on exit 2. Raw collection without a profile retains the original behavior.

No settings are changed. This does not verify shim policy, audit key history, provide independent attestation or establish compromise. A compromised kernel can misreport local state.

References: [efivarfs](https://docs.kernel.org/filesystems/efivarfs.html), [Linux module signing](https://docs.kernel.org/admin-guide/module-signing.html).
