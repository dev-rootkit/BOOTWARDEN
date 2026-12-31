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
