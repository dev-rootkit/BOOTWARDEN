# Threat model / Linux x86-64

Phase 1 design decision · [Detection matrix](DETECTION_MATRIX.md) · [Research](research/README.md)

## Security claim

BW-ESP answers one question. Do the EFI files in a supplied offline snapshot match an independently approved inventory for that machine and release? The result describes the supplied snapshot at collection time. It does not identify a malware family, prove which loader ran or certify a machine as clean.

## Actors and trust boundaries

| Input or actor | Assumption | Consequence |
|---|---|---|
| Operator and approving maintainer | The maintainer verifies the intended release independently and publishes a manifest digest through a protected channel. The operator selects the correct current digest for this host. | A digest copied from the suspect ESP provides no independent trust. A valid but stale pin can authorize an old release. |
| Verifier | The scanner binary, its execution environment and report destination are trusted and isolated from the target. | A compromised verifier or kernel can falsify reads or output. A live local run cannot supply independent assurance. |
| Target administrator or intruder | Can add, remove, rename or replace any file on the target ESP and alter locally stored reference files. | Treat snapshot paths, metadata and contents as untrusted. Never execute EFI files or import a reference from the snapshot. |
| Snapshot collector | Must provide a stable, read-only copy and identify its origin and time. | A partial or falsified copy can hide changes. Scope claims to that copy. Record known acquisition gaps. |
| Legitimate updater | Can replace the same files as an intruder. | A difference requires review. Never infer intent or automatically approve the new state. |

## First CLI contract (planned)

```text
bootwarden scan --root <offline-directory> --source <snapshot-id> --collected-at <UTC-time> --manifest <manifest.json> --manifest-sha256 <approved-digest>
```

The source ID and collection time are operator declarations, not authenticated evidence. The operator supplies the root of one ESP copy. The scanner needs no root privileges, network, automatic partition discovery, NVRAM writes or boot control. JSON goes to stdout and diagnostics to stderr.

1. Read the manifest once, verify the pinned SHA-256 over those exact bytes and parse the verified buffer. Reject unsupported schema versions, duplicate keys, invalid digests, ambiguous paths and an empty reference. An invalid reference stops comparison with incomplete coverage.
2. Version 1 covers regular files ending in .efi, ASCII case-insensitive, anywhere below the root. Record original spelling and compare slash-separated relative paths using ASCII case folding. Treat non-ASCII paths as unsupported in v1. Reject absolute paths, traversal, backslashes, empty components and collisions. Never follow links or open devices. Uninspectable subtrees are coverage gaps.
3. Enumerate independently of the manifest. Hash regular files incrementally. Preserve findings from readable subtrees even if another subtree fails. Do not mark an inaccessible file missing. Treat an absent or empty snapshot root as inconclusive until collection is verified.
4. Sort by normalized path. Record schema version, snapshot provenance, collection time, scan time, baseline ID, verified digest, coverage, findings and explicit errors. Each finding includes path, expected and observed SHA-256 when available, verdict and reason. No raw file contents.
5. For updates, review the release against an independent trusted source, approve a new versioned inventory and distribute the new digest separately. Preserve prior reports and approvals. Scanning never changes the reference.

### Decision rules

| Observation | Result |
|---|---|
| Readable expected file with same or different digest | MATCH or CHANGED |
| Readable extra file in a fully defined reference scope | ADDED |
| Expected path absent after successful enumeration of its parent or nearest missing ancestor | MISSING |
| Ambiguous identity, unavailable reference, read error or incomplete acquisition | UNKNOWN for affected scope |

| Exit | Meaning |
|---|---|
| 0 | Complete coverage and all in-scope files match |
| 1 | Complete coverage with at least one difference |
| 2 | Incomplete or invalid scan, including scans that also found differences |

Example: a changed loader and an unreadable fallback directory produce exit 2 with both the CHANGED finding and a coverage error. The operator can investigate the known change immediately.

## Deferred trust decisions

| Control | Required evidence | No supported conclusion when |
|---|---|---|
| BW-POL | Host-specific policy and observed Linux state | Kernel configuration or security interfaces are unavailable |
| BW-TRUST | Approved enrollment history and current revocation reference | Trust store provenance or freshness is unknown |
| BW-PCR | Same-boot measurements and event log, plus a trusted verifier for attestation | Log is incomplete or measurements do not cover the claim |
| BW-PRE | Trusted evidence collected before OS handoff | No authenticated record survived handoff |
| BW-MEM | Independent acquisition and exact build context | Runtime transformations cannot be distinguished from unexpected changes |
| BW-FW | Platform-matched vendor reference and trustworthy acquisition | Board revision, mutable regions or image provenance are unresolved |

## Phase 2 handoff

Prepare a disposable QEMU guest with OVMF and swtpm. Preserve a matching set of disk, writable NVRAM and TPM state while powered off. Restore the set and verify the EFI inventory against an independently held reference. Keep host signing material and real ESPs outside the guest. The laboratory milestone remains open until the restore has been demonstrated.
