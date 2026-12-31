# BW-ESP / Linux preview

Run as a regular user with stable, read-only copies of an ESP. Never run on directories another process can modify during traversal. This preview rejects symlinks it sees but does not defend against concurrent path swaps or nested mounts. Use a trusted host and keep reports outside the input directories.

```sh
cargo build --release
bw=target/release/bootwarden
```

## Inventory on a trusted reference host

```sh
"$bw" inventory --root ./approved-copy --id debian13-v1 > candidate.json &&
sha256sum candidate.json
```

Review the inventory independently before approval. Distribute its digest separately. Do not generate the trusted pin from the file being checked. Incomplete inventories exit 2 with an error object. Never redirect output over an existing baseline.

## Offline scan

Set PIN to the approved digest and COLLECTED_AT to the UTC acquisition timestamp. Both the source label and timestamp are operator declarations.

```sh
"$bw" scan --root ./snapshot --manifest candidate.json \
  --manifest-sha256 "$PIN" --source restored --collected-at "$COLLECTED_AT"
```

Exit 0 means complete match, 1 means complete with differences, 2 means invalid input or incomplete coverage. A traversal error conservatively turns unobserved expected paths into UNKNOWN. A completely empty EFI inventory is inconclusive. The JSON report preserves known differences. Paths are ASCII and case-insensitive. Only regular .efi files are hashed. No TPM, firmware or signature validation is performed.

## Review a proposed update

Keep the approved manifest and its independently supplied digest. Generate a new candidate from a separate, verified release copy. Use a fresh output filename for each version.

```sh
"$bw" inventory --root ./verified-v2 --id debian13-v2 > candidate-v2.json &&
"$bw" review --manifest candidate.json --manifest-sha256 "$PIN" \
  --candidate candidate-v2.json
```

`review` verifies the current pin before reading the candidate. It compares only the two inventories. In each finding, `expected` comes from the approved version and `observed` comes from the proposal. A `MISSING` entry means the candidate omits that path. The command never opens the ESP or changes either manifest.

| Exit | Meaning |
|---|---|
| 0 | All file entries match. Version IDs, JSON formatting and entry order may differ. |
| 1 | At least one file was added, changed or omitted. Review each difference. |
| 2 | The pin failed or an input was unreadable or invalid. No findings are issued. |

`candidate_sha256` identifies the exact bytes reviewed. Approval remains a separate decision. Verify the proposed changes against the intended release and distribute the approved digest independently. Keep the previous manifest, pin and reports. After an authorized rollback to the previous release, select its original manifest and pin together when running `scan`.

## Select an approved version

For several approved versions of the same machine, keep a JSON catalog on the verifier. Each entry binds a case-sensitive manifest ID to the SHA-256 of that manifest's exact bytes. Replace both placeholders below with the independently approved 64-digit hexadecimal digests.

```json
{
  "schema": 1,
  "baselines": [
    {"id": "debian13-v1", "manifest_sha256": "<approved v1 digest>"},
    {"id": "debian13-v2", "manifest_sha256": "<approved v2 digest>"}
  ]
}
```

Obtain the current catalog digest through a protected channel and set `CATALOG_PIN` on the verifier. Keep the catalog and manifests outside the snapshot. Use the same three options with `scan` or `review` in place of `--manifest-sha256`.

```sh
"$bw" scan --root ./snapshot --manifest candidate-v2.json \
  --approvals approvals.json --approvals-sha256 "$CATALOG_PIN" \
  --baseline-id debian13-v2 --source restored --collected-at "$COLLECTED_AT"
```

The scanner verifies the catalog digest before parsing it. The catalog must be a regular file of at most 1 MiB. Duplicate IDs, malformed entries and unknown fields invalidate the entire catalog. The selected ID and its digest must both match the supplied manifest before the scanner reads the snapshot or review candidate. A failed verification returns exit 2 with no findings. A verified report includes `baseline`, `manifest_sha256` and `approvals_sha256`.

For an authorized rollback, restore the previous release separately, then select its manifest and ID from the current catalog. To retire a version, remove its entry and distribute a new catalog digest. The operator controls which digest and ID are current. An old catalog and its old digest can still validate together. BootWarden never changes the installed release or grants approval automatically.

## Reject stale catalogs

Use schema 2 to reject an older catalog even if it comes with its original digest. Keep the same `baselines` array, change `schema` to `2` and add a top-level positive integer `generation`. Increase it for each revision of the catalog for that machine. Publish the digest of the updated file through the approval channel.

Set `MIN_GENERATION` from trusted verifier policy. Keep it separate from the catalog and snapshot. Supply it with every schema 2 invocation of `scan` or `review`.

```sh
"$bw" scan --root ./snapshot --manifest candidate-v2.json \
  --approvals approvals.json --approvals-sha256 "$CATALOG_PIN" \
  --min-catalog-generation "$MIN_GENERATION" --baseline-id debian13-v2 \
  --source restored --collected-at "$COLLECTED_AT"
```

After verifying the digest, BootWarden rejects a generation below the minimum with exit 2 and no findings. A verified report records `catalog_generation` and `min_catalog_generation`. To authorize an older release, list its ID and digest in the current catalog and keep the minimum unchanged.

BootWarden stores no generation history. An outdated minimum can still admit an outdated catalog. Schema 1 and direct manifest pins remain available without a freshness check. Both reject the minimum option. A verifier that requires freshness must enforce the schema 2 invocation.
