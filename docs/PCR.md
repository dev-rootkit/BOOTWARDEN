# BW-PCR / Local consistency check

Run on the same host and boot as the log. No TPM writes, event payloads in the output or external TPM tools.

```sh
cargo build --release
./target/release/bootwarden pcr
```

If only the event log is permission restricted, keep the binary unprivileged and pipe the local binary log from a privileged reader.

```sh
sudo cat /sys/kernel/security/tpm0/binary_bios_measurements | ./target/release/bootwarden pcr --log-stdin
```

Scope is TPM0 on Linux x86-64, PC Client Spec ID Event03, SHA-256 PCR 4 and PCR 7. Start each register at zero and extend in log order using the recorded digest, skipping EV_NO_ACTION. Compare with /sys/class/tpm/tpm0/pcr-sha256/{4,7}. No TPM 1.2 or other banks. The binary input is capped at 32 MiB.

| Exit | Interpretation |
|---|---|
| 0 | Both recorded sequences reproduce the observed PCRs |
| 1 | At least one mismatch and both checks complete |
| 2 | Missing, unreadable, unsupported or incomplete evidence. Inspect log_error and individual read_error fields. |

A mismatch can also reflect an incomplete firmware log, a later extension or a different boot. A match does not establish that the measured code was safe. The collector trusts local Linux reads, does not verify event descriptions against their digests and performs no remote attestation. Do not mix the Kali log with the Debian guest PCRs.
