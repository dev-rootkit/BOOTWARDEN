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

Exit 0 means all five observations were available. Exit 2 means at least one check returned UNKNOWN. Each unavailable or malformed value includes the source path and reason. Missing interfaces, permissions and kernel configuration can all limit coverage.

This is evidence collection only. No expected host profile, shim policy validation or independent attestation is applied. Neither exit code indicates compromise. A compromised kernel can misreport local state.

References: [efivarfs](https://docs.kernel.org/filesystems/efivarfs.html), [Linux module signing](https://docs.kernel.org/admin-guide/module-signing.html).
