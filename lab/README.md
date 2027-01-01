# Phase 2 / Kali x86-64 desktop

Run in the repository root as a regular desktop user. Python 3 and sudo are required. Only package management uses sudo. Review apt's proposed transaction before confirming. Rust is not needed for this phase.

```sh
python3 lab/vm.py setup
python3 lab/vm.py init
```

Setup refreshes apt metadata, requests QEMU, GTK, qemu-img, OVMF and swtpm, then checks the session. Repeat checks with `python3 lab/vm.py check`. If KVM access fails, inspect `id` and the ACL for /dev/kvm. Do not run QEMU as root.

### Kali Rolling recovery

If unrelated APT sources block the update, run this from the checkout on Kali Rolling amd64 only.

```sh
python3 lab/vm.py setup --kali-only && python3 lab/vm.py init
```

This selects the Kali Rolling archive over HTTPS for both APT commands with the installed Kali keyring. It retries downloads and leaves system source files and other repositories' package lists in place. It cannot repair those repositories or guarantee network access. The temporary source file is removed on exit. Both setup modes stop on index errors and refuse package removals.

### Guest installation

Download and [verify](https://www.debian.org/CD/verify) the [Debian amd64 netinst ISO](https://www.debian.org/download) outside the repository. Substitute its actual path below.

```sh
python3 lab/vm.py run --iso /path/to/debian-amd64-netinst.iso --network
```

Install Debian in UEFI mode on the guest's 32 GiB virtio disk. Choose a minimal installation. The VM has 2 vCPUs and 4 GiB RAM. Networking is opt-in per launch. Use NAT only for a trusted installer and updates. Standard OVMF with a fresh variable store does not guarantee Secure Boot enforcement.

After installation, shut down Debian cleanly. Boot the installed guest without the ISO or networking.

```sh
python3 lab/vm.py run
```

Inside Debian confirm that /sys/firmware/efi and /dev/tpm0 exist and /boot/efi is mounted. Record the following output outside the guest for comparison. An empty inventory is inconclusive.

```sh
findmnt --mountpoint /boot/efi
sudo find /boot/efi -type f -iname '*.efi' -exec sha256sum {} + | LC_ALL=C sort
```

Shut down Debian cleanly and wait for QEMU to exit. From Kali run the following once.

```sh
python3 lab/vm.py snapshot
python3 lab/vm.py restore
python3 lab/vm.py run --restored
```

Repeat the guest checks. Compare the inventory with the saved copy. This verifies reproducibility only. Phase 2 remains open until the restored VM boots with its TPM and the inventory agrees.

## State ownership

The launcher manages lab/state/live, baseline and restored. Each contains the disk, OVMF code, writable UEFI variables and TPM state. Only use the launcher for these guests. Snapshot and restore are full offline copies, refuse existing destinations and need additional disk space. Never run the original and restored identity concurrently. Keep VM state private. No host ESP, physical disk or physical TPM is passed through.

## Phase 3 / Compare the restored ESP

Run from the repository root on Kali with both guests powered off. Use only the lab's own images. The Debian layout must have its FAT ESP on partition 1. The release binary must exist in target/release.

```sh
python3 lab/vm.py setup --kali-only --with-guestfish
python3 lab/vm.py compare
```

The first command is needed only if guestfish is missing. Run the comparison as your desktop user. The launcher holds the same lab lock used during guest execution. It asks guestfish to open each local QCOW2 read-only and export the first partition into a private temporary directory. The guest's /dev/vda1 appears as /dev/sda1 in the appliance. No guest filesystem is mounted on the host.

BootWarden inventories baseline and scans restored. Each completed run writes baseline.json and scan.json in a fresh lab/reports/restore-* directory. These files are ignored by Git. Exit 0 means matching inventories, 1 means differences, 2 means incomplete. For this Debian setup expect eight MATCH findings. Compare the count as well as the verdicts.

This only checks reproducibility between two related copies. A shared modification can match. The manifest digest is derived locally for this experiment and is not independent approval.

## Inspect both exported images

Run `python3 lab/vm.py compare --inspect --validate` under the same conditions as the restored ESP comparison. The launcher compares section metadata and hashes from the two read-only exports. Open the printed `report.html` locally. The report directory also contains `reference.json`, `scan.json`, `audit.json` and the manifest. See the [audit guide](../docs/AUDIT.md) for status meanings.

The validation suite runs only after a complete file match. An inspection warning can remain even when all 11 fixtures pass. The final exit code preserves that warning or incomplete result. A file difference stops the fixtures and keeps the inspection report. Use `--exercise` separately.

## Verify change detection

With both guests off, run `python3 lab/vm.py compare --exercise`. This requires the same build and guestfish installation as compare. A nonmatching or incomplete initial scan stops the exercise.

After a complete match, the launcher creates a disposable third directory from the export. It replaces the first sorted EFI file with inert text, removes the second and adds a text fixture named BW-LAB-ADDED.efi. Neither QCOW2 disk nor the original exports are modified. No fixture is executed.

The launcher reviews the modified inventory and creates two test-only [approval catalogs](../docs/SCANNER.md#reject-stale-catalogs). Generation 1 lists the original version. Generation 2 lists both versions. The launcher keeps the minimum at 2, selects the update and checks that pairing its manifest with the old ID fails. It then verifies that the original manifest fails with the stale catalog and its correct digest, but passes against the untouched export with the current catalog. This simulates an authorized rollback without changing the guest.

For the final scan, the launcher copies the removed file into a new directory named `BW-LAB-Δ` in the disposable tree. The scanner only accepts ASCII paths, so it skips this directory and reports incomplete coverage. The unobserved original path must now be UNKNOWN. All other verdicts must stay the same.

With eight original files, expect these reports in the same directory.

| Report | Scanner exit | Coverage | Findings |
|---|---|---|---|
| `scan.json` | 0 | complete | 8 MATCH |
| `exercise.json` | 1 | complete | 6 MATCH, 1 CHANGED, 1 MISSING, 1 ADDED |
| `review.json` | 1 | complete | Same changes as exercise.json |
| `update.json` | 0 | complete | 8 MATCH against the new version |
| `wrong-version.json` | 2 | incomplete | Manifest digest mismatch, no findings |
| `stale-catalog.json` | 2 | incomplete | Generation 1 below minimum 2, no findings |
| `rollback.json` | 0 | complete | 8 MATCH against the original version |
| `incomplete.json` | 2 | incomplete | 6 MATCH, 1 CHANGED, 1 UNKNOWN, 1 ADDED |

The launcher prints `PASS: scans, update, stale catalog rejection and rollback verified` only after all checks pass. The incomplete results for `wrong-version`, `stale-catalog` and `lab-incomplete` are expected. To run the same checks on small text fixtures without a VM, run `cargo build --locked` and `python3 lab/test_compare.py -v` from the repository root.

## UEFI diagnostics

Run on Linux x86-64 from the repository root. Install missing packages once, then run the test as a regular user.

```sh
sudo apt-get install git clang lld qemu-system-x86 ovmf
python3 lab/uefi.py
```

The host needs GitHub access for a temporary sparse checkout of the EDK II headers. The launcher checks the pinned revision of `edk2-stable202505` and builds the C application with Clang and LLD. QEMU uses software emulation, no network, a private copy of the OVMF variable template and a read-only FAT volume. The existing Debian disks, TPM state and host ESP are outside the guest.

The launcher reads the serial console for up to 60 seconds. A complete report starts with `BW-PRE X64`, lists the firmware vendor, UEFI major and minor revision fields, firmware revision and configuration table count, and ends with `BW-PRE END`. The two UEFI fields are printed as decimal integers. The launcher stops the guest and removes the temporary build and guest files.

`PASS: UEFI environment report verified` confirms that the application ran and emitted all fields. The values come from the guest system table. The launcher checks that `Configuration tables` contains a decimal count. It has no fixed target count. Firmware authenticity and Secure Boot enforcement remain unverified.

## Inspect the diagnostic in Ghidra

Run `python3 lab/uefi.py --keep-efi` as a regular user. After QEMU produces a complete report, the launcher prints the path to a copy of the tested image under `lab/reports/uefi-*/BootWarden.efi`. Each run uses a new directory. Without the flag the image stays temporary.

1. Import that file into a local Ghidra project, open it and accept analysis.
2. Locate the UTF-16LE text `BW-PRE X64` and follow a reference to the entry function. Look for the labels `UEFI major` and `UEFI minor`.
3. Find the helper called with both labels. What do its loop and the constant `0x30` do? Identify the two operations that split the revision into two numbers.
4. Compare your findings with `UefiMain` and `WriteNumber` in [BootWarden.c](../firmware/BootWarden.c). The decompiler may assign different names.

## ESP validation

Run these commands from the repository root. The test only needs the release scanner and Python. It creates temporary text fixtures and never boots them or opens a guest disk.

```sh
cargo build --release --locked
python3 lab/validate.py
```

The script constructs the reference with Python's SHA-256 implementation and compares the scanner output with explicit per-path expectations. It writes a new `lab/reports/validation-*/validation.json` with expected and observed verdicts, exit codes, coverage and error counts.

| Cases | Expected behavior |
|---|---|
| Unchanged, case-only rename, extra text file | Both EFI files match |
| Same-size update and repeat scan | The changed file stays CHANGED on both scans |
| Empty file, addition, removal, rename | Flag the affected paths. A rename counts as one removal and one addition |
| Partial tree, empty tree | Keep the known change and mark unobserved files UNKNOWN |

A miss means an expected difference received no change verdict. A false alarm means a change verdict appeared on a path without an expected difference. A wrong change category, duplicate path or incorrect coverage still fails the case even when both counters are zero. The counts measure file comparison on these fixtures only. They do not measure malware detection accuracy.

### Validate the restored guest export

With the lab guests powered off and `guestfish` installed, run the following as a regular user after creating the baseline and restored disks.

```sh
cargo build --release --locked
python3 lab/vm.py compare --validate
```

The comparison reads both disks in read-only mode. If the restored ESP differs from the baseline or the scan is incomplete, inspect `scan.json` in the printed directory. Validation stops before adding any test changes. Use `--exercise` separately to test the approval workflow.

The 11 cases use fresh temporary copies of the restored EFI files, one case at a time. The suite needs at least two nonempty EFI files. It never runs those files or modifies either export. The report at `lab/reports/restore-*/validation.json` records the baseline digest, per-path verdicts, scan errors and totals alongside `baseline.json` and `scan.json`. Check for the final PASS line as well as zero misses and false alarms.
