# Portable backup format version 1

The hybrid snapshot manifests and experimental GNU TAR capture are implemented. M01-002 streams a synthetic TAR payload through Zstandard and age. The archive envelope and transport layout define the planned snapshot packaging.

## Hybrid component-based snapshots

```text
Repository → Server → Snapshot → Component → Archive → Part
```

A repository groups one or more servers. A snapshot belongs to one server and describes a full recovery point. Components hold one or more independently recoverable archives for an application or the system. Each archive can be recovered from its own parts. Repository, server, snapshot, component, archive, part and consistency group identifiers are opaque UUIDv4 values. Assign fresh archive and part IDs when generating new archives or parts.

| Snapshot state | Meaning |
| --- | --- |
| `draft` | Planning or capture is in progress. The finish time is absent. |
| `incomplete` | Capture finished unsuccessfully. Metadata can retain usable archives for inspection. The snapshot is ineligible as a recovery point. |
| `completed` | Capture finished with at least one archive for each listed component. Verify the full intended scope and transport membership before publishing the recovery point. |

A completed snapshot is immutable. An archive, part, component set, dependency or group change requires a new snapshot ID. The models freeze manifest records and validate structure. The future publisher must enforce write-once snapshot identities and verify underlying objects before making a recovery point available.

An application consistency group names components collected during one coordinated operation. A Nextcloud group could include configuration, a database export and application data. A dependency records which component must be available before recovering another. Group members and both ends of a dependency must belong to the same snapshot. Dependencies are acyclic. A dependency guides application recovery while each archive remains independently extractable. Group membership records coordination performed by a backup producer. Live TAR capture supplies no snapshot or application consistency guarantee.

## Archive envelope and transport layout

1. Create the payload as a standard GNU TAR with POSIX PAX headers for Linux metadata and names relative to the selected source. Place it as `payload.tar` with a protected `manifest.json` in a second TAR. This manifest describes the archive and includes the payload size and SHA-256.
2. Compress the envelope with Zstandard at a configurable level, with level 3 as the default. Use a standard frame that requires no external dictionary. [Zstandard documentation](https://meta.github.io/zstd/)
3. Encrypt each archive independently with age using native X25519 public-key recipients. Keep decryption identities separate from backup objects. [age project](https://github.com/FiloSottile/age)
4. Optionally split the ciphertext into ordered byte ranges. The default maximum part size is 1,900,000,000 bytes with splitting enabled. An unsplit archive has one part containing its entire ciphertext.

In the portable directory layout, the snapshot root is `<repository-id>/<server-id>/<snapshot-id>/`. Store the external `transport.json` there and the parts at `<component-id>/<archive-id>/<part-id>.part` relative to it. The protected snapshot record must be encrypted before storage and can be carried separately from the independently encrypted archives. Its packaging and authentication are open for review. Providers map these logical objects to their own storage. Telegram is one possible provider.

An optional single-file export may bundle the encrypted snapshot record, transport index, public authentication records and ciphertext parts in an outer TAR. Each enclosed archive retains independent recovery. Index placement, exact package layout and truncation detection need review before implementation.

## Experimental encrypted TAR payload

`create-encrypted-test-archive` produces a `.tar.zst.age` containing the selected GNU TAR payload directly. Decrypt and decompress it to recover an ordinary TAR. Protected envelope assembly belongs to snapshot packaging. The capture API returns the generated archive ID, capture time and TAR SHA-256 and byte count as `ArchiveMetadata`, alongside ciphertext `ArchiveIntegrity`. It can also describe the ciphertext as a single part in the existing transport schema. The CLI reports the opaque archive ID and ciphertext integrity.

Capture sends TAR and compressed bytes through pipes. Age writes ciphertext to an owner-only staging file. The engine inspects the streaming TAR for completeness, checks every process, calculates the final ciphertext size and SHA-256, and publishes atomically to a new path. Compression accepts levels 1–19 with a default of 3, and a positive thread count with a default of 2. Working memory varies with the selected Zstandard settings and GNU TAR metadata. [Zstandard CLI documentation](https://manpages.debian.org/bookworm/zstd/zstd.1.en.html)

Use public recipients on the capture machine. Run `verify-encrypted-test-archive` on a trusted recovery machine with the identity file and a private scratch directory. It stages the TAR with owner-only permissions and publishes after age and Zstandard both succeed. Inspect the resulting TAR before extracting it. [Recovery keys and commands](recovery-keys.md)

## JSON manifests and privacy

Records are UTF-8 JSON objects. The shared header is `manifest_kind`, `manifest_version`, `archive_format_version`, `repository_id`, `server_id` and `snapshot_id`. Both versions start at integer `1`. UUIDs use lowercase canonical form, integrity sizes are positive integer bytes, and SHA-256 digests use 64 lowercase hexadecimal digits. Timestamps use ISO 8601 UTC ending in `Z`, with up to six fractional digits.

| Kind | Additional fields |
| --- | --- |
| Protected `snapshot` | `state`, `timestamps` (`created_at` and `finished_at` when finished), `components`, `consistency_groups` and `dependencies`. |
| Protected `archive-content` | `component_id`, `component_kind`, `source` and `archive`. Included as `manifest.json` inside the archive envelope. |
| External `transport-index` | `archives`, each with `component_id`, `archive_id`, `ciphertext` integrity and ordered `parts`. |

A protected component has a `component_id`, a `component_kind` of `application` or `system`, a `source` with `path` and an optional `label`, and an `archives` array. Its archive entries carry `archive_id`, `captured_at` and `payload` integrity. A consistency group has `group_id` and an array of `component_ids`. A dependency has `component_id` and `requires_component_id`.

An integrity record contains `size_bytes` and `sha256`. Each transport part contains `part_id`, `index`, `size_bytes` and `sha256`. Part indexes start at one and follow concatenation order with no gaps. Sizes sum to the ciphertext size. For an unsplit archive, its sole part's size and digest equal those of the ciphertext. A transport index paired with a completed snapshot must match the snapshot identity and the exact set of component and archive ID pairs.

The transport index allowlists the fields above. Source paths, application names, personal filenames, state, timestamps, group membership and dependencies belong in protected metadata or archive contents. Keep credentials out of manifests and examples. Transport sizes, part counts and opaque relationships remain visible. Providers can observe upload activity.

## Integrity and authenticity

SHA-256 verifies bytes against known digests. Trusted metadata must bind the format versions, repository, server and snapshot IDs, and the exact component and archive membership. For every archive it must bind the whole ciphertext size and SHA-256 and the ordered sequence of part IDs, indexes, sizes and SHA-256 digests. When recovering a whole snapshot, the same trust boundary must bind the protected snapshot record to that snapshot and index. Verify the trusted record before accepting part order, identity or checksums. Verify the decrypted archive manifest's IDs against that record before using the payload.

An unsigned checksum can be replaced alongside the data it describes. Age authenticates ciphertext during decryption, and anyone with the recipient public key can encrypt a replacement. Establish backup origin through an authenticated catalog or a signature verified with a trusted signing key. The authentication format, signed bytes, trust roots and key rotation remain open. Preserve original metadata bytes for authentication when the review defines what is signed.

## Proposed snapshot envelope recovery

Use a trusted backup record, Bash, GNU TAR, age, Zstandard and coreutils. For application recovery, identify the component's consistency group and dependencies in the protected snapshot record. Check the record's state and identity before relying on it. Use a fresh private scratch directory, select the desired archive, and obtain its exact part list from the authenticated index. In this two-part example, compare each size and digest with its index entry before concatenating the parts.

```bash
umask 077
work=$(mktemp -d)
wc -c < "$archive_dir/$part1_id.part"
sha256sum -- "$archive_dir/$part1_id.part"
wc -c < "$archive_dir/$part2_id.part"
sha256sum -- "$archive_dir/$part2_id.part"
```

```bash
cat -- "$archive_dir/$part1_id.part" "$archive_dir/$part2_id.part" > "$work/archive.age"
wc -c < "$work/archive.age"
sha256sum -- "$work/archive.age"
```

Compare the assembled size and digest with the authenticated ciphertext record. Continue after a match and stop on any tool error. Inspect the envelope listing and require exactly the two expected regular files.

```bash
if (set -o pipefail; age --decrypt --identity "$identity" "$work/archive.age" | zstd -dc) \
    > "$work/.archive.tar"; then
  mv -- "$work/.archive.tar" "$work/archive.tar"
else
  rm -f -- "$work/.archive.tar"
  exit 1
fi
tar --list --verbose --file "$work/archive.tar"
```

```bash
mkdir -- "$work/envelope" "$work/restored"
tar --extract --no-same-owner --no-same-permissions --file "$work/archive.tar" \
  --directory "$work/envelope" -- manifest.json payload.tar
wc -c < "$work/envelope/payload.tar"
sha256sum -- "$work/envelope/payload.tar"
tar --list --verbose --numeric-owner --file "$work/envelope/payload.tar"
```

Check the protected manifest's versions and all repository, server, snapshot, component and archive identifiers against the expected record. Compare the payload size and digest with the values above. Review member paths and link targets before extracting into the disposable directory with an unprivileged user. A captured symbolic link can still point outside the restored tree.

```bash
tar --extract --file "$work/envelope/payload.tar" --directory "$work/restored" \
  --no-same-owner --same-permissions --acls --xattrs --xattrs-include='user.*'
```

Compare restored data and metadata with the intended component. Repeat for each archive in a component and each component required by the consistency group or dependency relationships.

## Experimental local TAR capture

`create-test-archive` accepts one explicitly selected directory and outputs an unencrypted TAR with owner-only permissions. Use disposable synthetic data and a new output path in a trusted directory outside the source tree. The destination filesystem must support hard links for atomic publication.

```bash
telega-backup create-test-archive --source "$fixture_source" --output "$scratch/fixture.tar" \
  --exclude 'nested/cache' --exclude '*.tmp'
sha256sum -- "$scratch/fixture.tar"
tar --list --verbose --numeric-owner --file "$scratch/fixture.tar"
```

The command prints the TAR byte count and SHA-256 as JSON. Repeat `--exclude` for each source-relative path or pattern. Quote patterns so the CLI receives them unchanged. `*` matches any sequence including `/`, and `?` matches one character. Matching a directory excludes its subtree.

GNU TAR preserves numeric UID/GID, permissions, modification times, symbolic and hard links, empty entries, and visible ACLs and extended attributes where supported. Sparse files use GNU PAX extensions. The non-root container runs as UID/GID `10001`. Use sources owned by that account because Linux no-atime reads may fail for foreign-owned files. A non-root extraction normally restores ownership to the extracting UID. Foreign ownership, privileged attributes and security policy state depend on permissions and filesystem support. Link access times depend on the kernel and mount.

Capture streams bytes in fixed-size chunks, with additional GNU TAR memory for directories and hard links. Warnings, unreadable or unsupported files, incomplete captures and output conflicts cause failures. The CLI handles SIGINT and SIGTERM before publication by stopping TAR and removing staged output. A forced kill can leave a private staging file. Keep source and destination directories stable during capture. [GNU TAR manual](https://www.gnu.org/software/tar/manual/tar.html)

## Evolution and open decisions

- Version 1 readers reject malformed records and unsupported versions. They may ignore optional unknown fields. Additive fields must preserve existing recovery semantics. Use an explicit new version for incompatible fields or recovery semantics and retain support for published versions. The hybrid layout supersedes the unpublished backup-ID draft.
- Future incremental and differential formats need explicit base identities and chain verification. Deduplication must preserve identity, integrity and recovery boundaries. Repository and server identity already give a scope for multiple servers. Additional providers can reuse the format.
- Review sender authentication, catalog trust, snapshot metadata packaging and signing, and the exact single-file export layout before implementing them. Privileged recovery and application quiescing policies also need review.
