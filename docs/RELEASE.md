# Check a BootWarden CLI build

Use a trusted checkout on Linux x86-64. Record the revision with `git rev-parse HEAD` and check for local edits with `git status --short`. Install a current stable Rust toolchain with Cargo, a C linker and Python 3.11 or later. The first Cargo build needs access to the locked dependencies. Python uses only its standard library.

## Run the checks

From the repository root, run `python3 lab/check_release.py` as a regular user. The command builds the release CLI, checks its path against Cargo's build output and compares its version with `Cargo.toml`. It runs Rust tests, Python integration tests and 11 synthetic ESP cases. It checks the CLI and lockfile digests again after testing.

A successful run prints `PASS: release checks completed`. Check the process exit code and the final line. Individual tests also print PASS messages. A failed command exits nonzero. Each completed run has a new directory under `lab/reports/release-*/`.

| File | Contents |
|---|---|
| `release.json` | CLI version, platform, tool versions, SHA-256 digests of the executable, lockfile and validation report, Rust test status, Python pass count and skipped tests |
| `validation.json` | Per-case expected and observed verdicts, scan errors, coverage, misses and false alarms |

For diagnosis, run the stages separately with the default Cargo output directory.

```sh
cargo build --release --locked
target/release/bootwarden --version
cargo test --release --locked
BOOTWARDEN_TEST_PROFILE=release python3 -m unittest discover -s lab
python3 lab/validate.py
```

Without the profile setting, the Python integration tests use `target/debug/bootwarden`. The standalone validation command always uses the release build and saves its own report. The Linux release job also checks all three report digests independently and requires zero skipped tests.

## Coverage limits

The tests use temporary directories, inert EFI fixtures and synthetic PCR inputs. No administrator access, guest disks, live ESP, TPM or QEMU are required. On case-insensitive filesystems the directory collision test is skipped and recorded. The [restored guest comparison](../lab/README.md#validate-the-restored-guest-export), [UEFI diagnostics](../lab/README.md#uefi-diagnostics) and [live PCR comparison](PCR.md#compare-live-and-offline-checks-on-kali) are separate checks.

The lockfile fixes dependency versions. Different toolchains, build settings and platforms can produce different executable digests. The local report identifies the tested bytes. It provides no independent authentication of a downloaded binary or assurance about the current boot.
