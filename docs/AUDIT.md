# Offline EFI audit

Use the [guest comparison](../lab/README.md#inspect-both-exported-images) on the lab VM or supply a stable, read-only snapshot with an independently approved [manifest and digest](SCANNER.md). Use a regular account. Reports contain filenames, timestamps and file hashes. Keep them private and outside the input tree.

## Try the report without a guest

Run `cargo build --release --locked` followed by `python3 lab/demo.py`. Open the printed `report.html` path. The demo builds two temporary trees of inert PE fixtures with fictional metadata. Expect one addition, one removal, one unchanged file and a change to the loader's SBAT section. The report says REVIEW because those differences are intentional. The demo prints PASS when it finds exactly those differences. No fixture is executed.

## Review a saved guest comparison

Run `python3 lab/triage.py` from the repository root to review the most recently modified `lab/reports/restore-*` directory. Check the printed directory and collection time. Pass a specific directory to choose an earlier guest comparison or demo. Add `--json` to include all paths. The command needs only Python and previously saved results from `compare --inspect` or `demo.py`. It never opens the guest disk, runs the scanner or edits the report.

The reader checks the saved scan and reference digests against the local `audit.json` before recomputing priorities. This detects mixed files but cannot authenticate a report set changed together. Use trusted local results. A missing or incomplete latest report produces an error instead of falling back to an older run.

| Priority | What to check |
|---|---|
| HIGH | An unmet SBAT minimum, or an added or changed file with a PE warning, an executable section difference, incomplete inspection or an unsuccessful certificate check |
| GAP | Resolve missing evidence before drawing conclusions |
| NORMAL | Review other baseline changes and inspection flags |
| NONE | No outstanding review item for this path |

Priorities order the work. They do not measure the probability of infection. An incomplete file can also have a HIGH priority. Check the overall status and coverage errors even when the file queue is empty. Exit codes remain 0 for MATCH, 1 for REVIEW and 2 for INCOMPLETE or invalid input.

## First observation

Build with `cargo build --release --locked`. From the repository root, set `PIN` to the approved digest and `COLLECTED_AT` to the acquisition timestamp. Choose a stable source label for this machine.

```sh
python3 lab/audit.py --root ./snapshot --manifest ./approved.json \
  --manifest-sha256 "$PIN" --source lab-a --collected-at "$COLLECTED_AT"
```

The optional `--cert` and `--sbat-min` switches have the same scope as [inspect](INSPECT.md). Each run creates a private directory under `lab/reports`, or under the parent provided by `--reports`. Save the printed scan SHA-256 separately for the next comparison.

To select a version from a [pinned approval catalog](SCANNER.md#reject-stale-catalogs), replace `--manifest-sha256 "$PIN"` with `--approvals approvals.json --approvals-sha256 "$CATALOG_PIN" --baseline-id "$ID"`. For schema 2 also supply `--min-catalog-generation "$MIN_GENERATION"`. The same options work in watch mode. Start a new history when changing the approval or inspection policy.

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

## Observe a snapshot directory

Use a trusted offline directory that stays stable during each scan. To observe successive snapshots, replace the copy only between scans. Keep the executable, manifest, approvals, certificate and report directory outside the tree. Never point the observer at a live writable ESP. Use an unprivileged account.

```sh
python3 lab/audit.py --root ./snapshot --manifest ./approved.json \
  --manifest-sha256 "$PIN" --source lab-a --watch 60 --runs 5
```

The first observation runs immediately. The next one starts after a wait of 60 seconds following completion. The minimum interval is five seconds. The observation time in UTC replaces the manual acquisition label. Omit `--runs` to continue until Ctrl+C. The command does not install a service, change startup settings or send data anywhere.

Each session uses a fresh `watch-*` directory. Open `index.html` and refresh to see the last 100 retained reports. The first observation and changes get their own report folders. Equal results, excluding collection and scan timestamps, reuse the previous folder. Each line in `events.jsonl` records an observation and points to the retained report. A return to a passing state after a nonzero result produces RECOVERED. An invalid approval stops the session. A bounded session returns the highest exit code seen, even after recovery.

Polling can miss changes between observations. A stopped process provides no monitoring. The log stays on the local host and is not tamper-proof. Set a run count or track available disk space because retained files are never deleted automatically.
