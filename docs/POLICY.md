# BW-POL / Running Linux host

From the repository root, build and run as a regular user.

```sh
cargo build --release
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
