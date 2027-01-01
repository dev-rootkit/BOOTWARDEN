# Offline EFI audit

Use the [guest comparison](../lab/README.md#inspect-both-exported-images) on the lab VM or supply a stable, read-only snapshot with an independently approved [manifest and digest](SCANNER.md). Use a regular account. Reports contain filenames, timestamps and file hashes. Keep them private and outside the input tree.

## First observation

Build with `cargo build --release --locked`. From the repository root, set `PIN` to the approved digest and `COLLECTED_AT` to the acquisition timestamp. Choose a stable source label for this machine.

```sh
python3 lab/audit.py --root ./snapshot --manifest ./approved.json \
  --manifest-sha256 "$PIN" --source lab-a --collected-at "$COLLECTED_AT"
```

The optional `--cert` and `--sbat-min` switches have the same scope as [inspect](INSPECT.md). Each run creates a private directory under `lab/reports`, or under the parent provided by `--reports`. Save the printed scan SHA-256 separately for the next comparison.

| Output | Purpose |
|---|---|
| `scan.json` | Raw CLI result, including expected and observed file hashes, inspection metadata, errors and coverage |
| `audit.json` | Ordered findings, differences by section slot and digests of the compared scans |
| `report.html` | Offline view with expandable paths, per-section hashes and certificate results. No scripts or external resources |

## Later observations

Use the same source, manifest, certificate and SBAT requirements. Supply the previous **scan.json** path and its independently saved digest. Update the acquisition time for the new copy.

```sh
python3 lab/audit.py --root ./next-copy --manifest ./approved.json \
  --manifest-sha256 "$PIN" --source lab-a --collected-at "$NEXT_COLLECTED_AT" \
  --previous "$PRIOR_SCAN" --previous-sha256 "$PRIOR_SHA256"
```

The baseline still decides file verdicts. For example, an unapproved file can be unchanged since the last observation and still require review. The extra comparison shows changes to raw section bytes, names, locations, sizes or permissions by table index. Reordering sections can affect multiple slots. Changes confined to headers or certificates can change the full digest with no section differences. An unavailable comparison yields null section differences. An empty list means no section differences were observed.

| Status | Meaning |
|---|---|
| INCOMPLETE | Missing evidence, unsupported input or an unsuccessful inspection step |
| REVIEW | File change, unexpected structure or unmet verification requirement |
| MATCH | Matching inventory with no review flags from the requested checks |
| CLEARED | A prior extra path is absent from both the approved list and the current complete inventory |

Missing paths under incomplete file coverage remain unknown. Exit 0 means the current checks passed, 1 means review and 2 means incomplete or invalid input. A failed manifest or prior scan check may prevent generation of the HTML report. Reports do not change the baseline or remediate files.
