# Check a BootWarden CLI build

Use a trusted checkout on Linux x86-64. Record the revision with `git rev-parse HEAD` and check for local edits with `git status --short`. Install a current stable Rust toolchain with Cargo, a C linker and Python 3.11 or later. The first Cargo build needs access to the locked dependencies. Python uses only its standard library.

## Run the checks

From the repository root, run `python3 lab/check_release.py` as a regular user. The command builds the release CLI, checks its path against Cargo's build output and compares its version with `Cargo.toml`. It runs Rust tests, Python integration tests and 11 synthetic ESP cases. It checks the CLI and lockfile digests again after testing.

A successful run prints `PASS: release checks completed`. Check the process exit code and the final line. Individual tests also print PASS messages. A failed command exits nonzero. Each completed run has a new directory under `lab/reports/release-*/`.

| File | Contents |
|---|---|
| `release.json` | CLI version, Git state, platform, tool versions, SHA-256 digests of the executable, lockfile and validation report, Rust test status, Python pass count and skipped tests |
| `validation.json` | Per-case expected and observed verdicts, scan errors, coverage, misses and false alarms |

The `source` field records the full Git commit and a `dirty` flag. Local edits and untracked files count as changes. Ignored files are excluded. Outside a Git checkout or when Git cannot read its state, `source` is null. A change to the commit or clean/dirty flag during the run stops the check. The flag cannot distinguish two different sets of local edits. Use a clean checkout to associate a build with a revision.

## Recheck saved files

Save the printed command containing `--verify` in a trusted location separate from the files. It contains the SHA-256 of `release.json`. To check the files later, run that command from the repository root before rebuilding. If entering it manually, use the original report path and the value printed after `Report SHA-256`.

```sh
python3 lab/check_release.py --verify "$REPORT" --report-sha256 "$REPORT_SHA256"
```

Verification checks the saved digest before parsing the report. It then reads `target/release/bootwarden`, `Cargo.lock` and `validation.json` next to the report. Missing files, mismatches and invalid arguments exit nonzero. This mode runs no build, tests or scanner. It compares the files only. It does not check the current Git revision or the guest. Computing a fresh digest of an untrusted report cannot establish that it came from the original run.

## Diagnose a failed build

For diagnosis, run the stages separately with the default Cargo output directory.

```sh
cargo build --release --locked
target/release/bootwarden --version
cargo test --release --locked
BOOTWARDEN_TEST_PROFILE=release python3 -m unittest discover -s lab
python3 lab/validate.py
```

Without the profile setting, the Python integration tests use `target/debug/bootwarden`. The standalone validation command always uses the release build and saves its own report. The Linux release job checks all four digests independently, verifies a clean checkout at the workflow revision and requires zero skipped tests.

## Coverage limits

The tests use temporary directories, inert EFI fixtures and synthetic PCR inputs. No administrator access, guest disks, live ESP, TPM or QEMU are required. On case-insensitive filesystems the directory collision test is skipped and recorded. The [restored guest comparison](../lab/README.md#validate-the-restored-guest-export), [UEFI diagnostics](../lab/README.md#uefi-diagnostics) and [live PCR comparison](PCR.md#compare-live-and-offline-checks-on-kali) are separate checks.

The lockfile fixes dependency versions. Different toolchains, build settings and platforms can produce different executable digests. The local report identifies the tested bytes. It provides no independent authentication of a downloaded binary or assurance about the current boot.
