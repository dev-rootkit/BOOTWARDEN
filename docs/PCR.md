# BW-PCR / Local consistency check

By default, run on the same host and boot as the log. No TPM writes, event payloads in the output or external TPM tools.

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

## When both checks are UNKNOWN

Start with the unprivileged command. A single event log error prevents both comparisons. Each pcr_read flag indicates successful reading and parsing of the individual PCR, independent of the log.

- If both pcr_read values are true and log_error reports permission denied, use the pipe above. Empty stdin means no log bytes reached the scanner. Inspect the reader's error first.
- If interfaces.tpm0 is NOT_VISIBLE, the running environment does not expose TPM0 at the expected sysfs path. A TPM visible inside QEMU does not confirm physical host availability.
- If tpm_version is not 2 or the SHA-256 bank is not visible, privileged access to the log alone cannot supply the missing PCR values. A null version means no readable numeric version.
- If log_error is null, check read_error and reason separately. No extending events and events without SHA-256 digests are distinct gaps.

Interface flags reflect path visibility only. They are not TPM presence guarantees. A VISIBLE log path may still require read permissions. The interface fields describe the local host even when reading stdin.

## Offline replay

Use a stable private directory containing these three regular files from one boot. Keep the directory outside the repository. The binary log may contain machine-specific data.

| File | Expected content |
|---|---|
| `binary_bios_measurements` | Unmodified binary event log, up to 32 MiB |
| `pcr4.sha256` | Text from `/sys/class/tpm/tpm0/pcr-sha256/4` |
| `pcr7.sha256` | Text from `/sys/class/tpm/tpm0/pcr-sha256/7` |

Each PCR file contains 64 hexadecimal digits in either case. Surrounding whitespace is allowed within the 128-byte file limit. Do not modify the directory during replay.

```sh
./target/release/bootwarden pcr --offline "$EVIDENCE_DIR"
```

Offline mode reads only the supplied files for measurements. It rejects `--log-stdin`, sets `log_source` to `offline` and leaves `interfaces` null. The scanner cannot establish the origin or freshness of these files.

For a parsed log, `extensions` counts SHA-256 digests replayed for each PCR. `missing_sha256` counts extending events that lack that digest. A gap or a missing PCR file makes only that check UNKNOWN. An invalid log makes both checks UNKNOWN. Exit 2 takes precedence over a MISMATCH on the other register.

## Compare live and offline checks on Kali

Run from the repository root as the same regular user who can read the PCRs. Only the log reader needs elevated access on the lab host.

```sh
cargo build --release --locked &&
sudo cat /sys/kernel/security/tpm0/binary_bios_measurements | python3 lab/verify_pcr.py
```

The helper validates the piped log against the live registers, copies the same log and a second reading of the PCR values to a private temporary directory, then runs offline replay. It removes the temporary directory on normal exit or a handled error. It prints `PASS: live and offline PCR 4 and 7 match` only if both runs report two matches with identical per-register checks. The readings are sequential. A PCR change between them can cause a failure.

To run the synthetic cases without a TPM, use `cargo build --locked` followed by `python3 lab/test_pcr.py -v`.
