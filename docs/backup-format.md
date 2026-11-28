# Portable backup format version 1

Version 1 defines signed local snapshots of independently encrypted GNU TAR archives. The multipart directory is the default format. It supports optional portable TAR packaging and disposable recovery of complete or selected components.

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

A completed snapshot is immutable. An archive, part, component set, dependency or group change requires a new snapshot ID. The models freeze manifest records and validate structure. The local publisher commits a new directory after all required objects and their signature are ready.

An application consistency group names components collected during one coordinated operation. A Nextcloud group could include configuration, a database export and application data. A dependency records which component must be available before recovering another. Group members and both ends of a dependency must belong to the same snapshot. Dependencies are acyclic. A dependency guides application recovery while each archive remains independently extractable. Group membership records coordination performed by a backup producer. Live TAR capture supplies no snapshot or application consistency guarantee.

## Archive envelope and transport layout

Each component archive contains a GNU TAR payload compressed with Zstandard and encrypted with native age X25519 recipients. Split the ciphertext stream into consecutive bytes with a default maximum of 1,900,000,000 bytes per part. A positive byte count overrides the limit. Disabling splitting produces a single part of any size. Parts use contiguous one-based indexes and unique opaque UUIDv4 names. The part files contain ciphertext bytes with no additional headers.

The portable directory layout is organized as follows.

```text
<repository-id>/<server-id>/<snapshot-id>/
├── snapshot.json.age
├── transport.json
├── transport.json.minisig
└── <component-id>/<archive-id>/<part-id>.part
```

`snapshot.json.age` is the UTF-8 protected snapshot manifest encrypted directly with age. It contains source metadata and each archive's TAR integrity. The producer encrypts this record after preparing the parts. It then writes the external transport index with the encrypted manifest's SHA-256 and size and signs the finalized index verbatim. This construction avoids circular metadata dependencies. Components retain independent encrypted TARs. Storage providers map these logical objects to their own storage.

The local reference provider stores this layout directly. It preserves the exact encrypted parts and original signed metadata, so the same directory can be recovered with standard Linux tools and separately held trust keys. [Storage providers](storage-providers.md)

`telega_backup.snapshot_capture.capture_snapshot` takes a draft `SnapshotManifest` and captures one archive per selected component. It streams ciphertext directly into the version 1 parts. The legacy `publish_snapshot` accepts a completed manifest and prebuilt encrypted archives. `split_archive` remains available for an existing standalone ciphertext file. `verify_snapshot` verifies the complete envelope using explicitly trusted public signing keys and a recovery identity. `reassemble_archive` verifies and publishes selected ciphertext in signed part order.

A snapshot is complete when it declares `completed`, includes an archive for every required component, and the signed index, encrypted manifest and all required ciphertext parts agree. The verifier checks exact membership and the full archive digests. Selected archive recovery checks the signed metadata and the requested archive. Full snapshot verification checks every required archive and the decrypted membership.

## Managed capture and staging

Use `capture_snapshot(draft, output, recipients=..., signing_key=..., signing_public_key=..., storage=...)` for a new signed snapshot. Supply public age recipients and separate signing key files. Put the private signing key and other protected files outside every selected source and pass additional protected paths through `secret_paths`. A selected registered file or alias causes capture to fail. The producer detects registered file identity and changes to pinned files. Keep capture sources and key files stable. Unknown credentials, unrelated copies and secrets embedded in application data require source selection and application-level safeguards.

`part_size=None` emits one part for each archive. An optional `on_part` callback receives a `CompletedPart` with IDs, integrity and a borrowed read-only path to a synchronized provisional part. Read that path only during the callback. A callback error aborts capture, and the signed snapshot becomes authoritative only after successful staged verification and publication.

Pass `StorageManager(StoragePolicy(...))` to capture, export, import or reassembly to configure staging. The defaults are a 1 MiB streaming buffer, Zstandard level 3 with two threads, and one job per shared staging root. The default reserve is 5 GiB or 5% of filesystem capacity, whichever is greater. `staging_directory` selects an existing base on the same mounted filesystem as the output. `minimum_free_bytes` overrides the reserve and `maximum_staging_bytes` caps known staged artifacts, including metadata, directories and markers. Processes sharing staging should use the same policy. Preflight budgets logical source data with overhead allowances and assumes no compression savings. Continuous checks and filesystem errors also constrain writes.

Use `storage.inspect(output.parent)` for path-free staging diagnostics and add `cleanup=True` to remove recognized abandoned jobs. Preserve refused and unknown entries for operator inspection. Reserve `.telega-staging` for temporary artifacts and keep published destinations outside staging trees. A normal signed capture requires space for one set of ciphertext parts plus metadata and allocation overhead. The legacy workflow with retained complete ciphertext can require about twice the ciphertext size. Recovery needs space for the reassembled ciphertext, the decrypted TAR and extracted files. [Managed publication](architecture.md#managed-staging-and-publication)

## Optional portable TAR

`telega_backup.portable_export.export_snapshot` wraps a signed multipart directory in an uncompressed TAR. It copies the signed index, detached signature, encrypted manifest and parts byte for byte. The archive starts with `transport.json`, `transport.json.minisig` and `snapshot.json.age` in that order. All subsequent members are the regular part files at `<component-id>/<archive-id>/<part-id>.part`. Their physical order may vary. The signed index defines reassembly order.

The outer TAR uses USTAR headers and a size-only POSIX PAX record when a member exceeds the USTAR size field. It has no explicit directory members. `import_snapshot` verifies the signature and optional expected snapshot identity before accepting parts. It stages owner-only files at exactly the signed paths. It rejects incomplete or malformed TARs, unsafe and unexpected names, duplicate entries, links, special files and unsupported TAR extensions. It verifies all per-part and aggregate ciphertext digests before publishing the imported directory. [Python TAR format documentation](https://docs.python.org/3.12/library/tarfile.html)

Export and import use trusted public signing keys and ciphertext checks. They require every object listed by the trusted signer. The publisher signs completed snapshots. `verify_snapshot` also decrypts the manifest and checks its completion state and membership. `recover_test_snapshot` additionally authenticates each selected archive with age, decompresses it and compares the resulting TAR size and SHA-256 against the protected manifest. Extraction and comparisons with expected restored contents are separate recovery steps.

A portable TAR adds one 512-byte header and up to 511 padding bytes per member, two zero end blocks, and a small PAX record for each large member. Export needs space for the entire additional file. Import needs space for a full staged multipart copy alongside the input TAR. Recovery retains the selected TAR payloads and uses one temporary reassembled ciphertext at a time. Add space for the extracted files. [Archive engine review](architecture.md#m01-archive-engine-review)

For independent unpacking of a trusted export, first inspect the listing. Expect only the three metadata files and regular part files with their relative opaque paths.

```bash
tar --list --verbose --file "$portable_tar"
```

Use a new private directory outside the snapshot. Verify the unpacked signatures, parts and protected payload when following the emergency procedure. For an untrusted export, the Telega Backup importer performs the member checks before publishing any directory.

```bash
umask 077
mkdir -m 700 -- "$private_unpack"
tar --extract --file "$portable_tar" --directory "$private_unpack" \
  --no-same-owner --no-same-permissions --keep-old-files
```

## Disposable recovery with Telega Backup

`telega_backup.snapshot.recover_test_snapshot` uses a signed multipart directory, trusted Minisign public keys, a recovery identity file and a new private output path. Supply `expected_identity` from separately trusted records to block a snapshot substitution or replay of a different recovery point. Omit `component_ids` to recover every required component. Provide selected IDs to recover an independent subset. Include dependencies and consistency group members when preparing an application recovery.

The function publishes a new directory of `<component-id>/<archive-id>.tar` files only after every requested TAR matches its authenticated protected metadata. Review each TAR's paths and links before extracting with GNU TAR into an empty disposable directory as an unprivileged user. Database dump fixtures are recovered as files. The restored files can be inspected on a machine that has no original application state or running database.

`LocalStorageProvider.recover_snapshot` provides the same disposable TAR output from provider storage and streams ciphertext parts directly into age. Recovery still needs space for the staged TARs and any separately extracted files. [Provider recovery](storage-providers.md#local-filesystem-provider)

## Experimental encrypted TAR payload

`create-encrypted-test-archive` produces a `.tar.zst.age` containing the selected GNU TAR payload directly. Decrypt and decompress it to recover an ordinary TAR. The signed snapshot envelope carries the protected manifest separately. The capture API returns the generated archive ID, capture time and TAR SHA-256 and byte count as `ArchiveMetadata`, alongside ciphertext `ArchiveIntegrity`. It can also describe the ciphertext as a single part in the existing transport schema. The CLI reports the opaque archive ID and ciphertext integrity.

Capture sends TAR and compressed bytes through pipes. Age writes ciphertext to an owner-only staging file. The engine inspects the streaming TAR for completeness, checks every process, calculates the final ciphertext size and SHA-256, and publishes atomically to a new path. Compression accepts levels 1–19 with a default of 3, and a positive thread count with a default of 2. Working memory varies with the selected Zstandard settings and GNU TAR metadata. [Zstandard CLI documentation](https://manpages.debian.org/bookworm/zstd/zstd.1.en.html)

Use public recipients on the capture machine. Run `verify-encrypted-test-archive` on a trusted recovery machine with the identity file and a private scratch directory. It stages the TAR with owner-only permissions and publishes after age and Zstandard both succeed. Inspect the resulting TAR before extracting it. [Recovery keys and commands](recovery-keys.md)

## JSON manifests and privacy

Records are UTF-8 JSON objects. The shared header is `manifest_kind`, `manifest_version`, `archive_format_version`, `repository_id`, `server_id` and `snapshot_id`. Both versions start at integer `1`. UUIDs use lowercase canonical form, integrity sizes are positive integer bytes, and SHA-256 digests use 64 lowercase hexadecimal digits. Timestamps use ISO 8601 UTC ending in `Z`, with up to six fractional digits.

| Kind | Additional fields |
| --- | --- |
| Protected `snapshot` | `state`, `timestamps` (`created_at` and `finished_at` when finished), `components`, `consistency_groups` and `dependencies`. |
| Protected `archive-content` | `component_id`, `component_kind`, `source` and `archive`. This model represents an individual protected archive record. |
| External `transport-index` | `archives`, each with `component_id`, `archive_id`, `ciphertext` integrity and ordered `parts`. Signed indexes also require `encrypted_manifest` integrity and `signing_key_id`. |

A protected component has a `component_id`, a `component_kind` of `application` or `system`, a `source` with `path` and an optional `label`, and an `archives` array. Its archive entries carry `archive_id`, `captured_at` and `payload` integrity. A consistency group has `group_id` and an array of `component_ids`. A dependency has `component_id` and `requires_component_id`.

An integrity record contains `size_bytes` and `sha256`. Each transport part contains `part_id`, `index`, `size_bytes` and `sha256`. Part indexes start at one and follow concatenation order with no gaps. Sizes sum to the ciphertext size. For an unsplit archive, its sole part's size and digest equal those of the ciphertext. A transport index paired with a completed snapshot must match the snapshot identity and the exact set of component and archive ID pairs.

The transport index allowlists the fields above. Source paths, application names, personal filenames, state, timestamps, group membership and dependencies belong in protected metadata or archive contents. Keep credentials out of manifests and examples. Transport sizes, part counts and opaque relationships remain visible. Providers can observe upload activity.

Remote discovery uses a separate signed catalog. Its transport locators and recorded upload times do not change the version 1 snapshot layout or signatures. Authenticate the catalog with independently trusted keys, then verify the original snapshot before recovery. The catalog's readable metadata includes opaque identifiers, object sizes, digests and provider references. [Remote catalog format](remote-catalog.md#format-and-limits)

Rolling capture can submit ciphertext parts provisionally before creating the signed index. After capture succeeds, the publisher submits the encrypted manifest, index and signature, verifies the complete signed object set and ordered digests, and then publishes the snapshot. The local sealed workspace may contain only metadata after eligible parts are released. Portable export or manual recovery uses the complete version 1 snapshot from the provider. [Rolling publication](rolling-uploads.md)

## Integrity and authenticity

Minisign signs the exact finalized bytes of `transport.json` in a detached `transport.json.minisig`. The verifier uses public keys provisioned separately from the snapshot and verifies those exact bytes before decoding the index. `signing_key_id` is the lowercase SHA-256 of the decoded Minisign public key record. The verifier matches it to the key that verified the signature. Keep previously trusted public keys available for older snapshots. [Minisign usage](https://jedisct1.github.io/minisign/)

The signature binds the version, repository, server and snapshot IDs, the exact encrypted manifest size and digest, and every archive's identity, aggregate integrity, ordered part IDs, sizes and digests. Verify the encrypted manifest before decryption and check that its identity and archive membership agree with the signed index. A valid index cannot stand in for required data that is missing. The local implementation allows up to 64 MiB per JSON or encrypted manifest object and 16 KiB per signature. Archive content is streamed in bounded chunks, and metadata memory scales with the number of parts.

Age authenticates ciphertext during decryption. Anyone with the public recipient can encrypt a replacement, and an unsigned SHA-256 can be replaced alongside the data. Verify the detached signature with an independently trusted signing key. An online signing key can be stolen or used by a compromised producer. A valid signature also permits replay of an older snapshot. Use independent records to select the expected snapshot ID and establish freshness. [Signing key management](recovery-keys.md#signing-keys-and-trust)

## Manual emergency recovery

Use Bash, Minisign, jq, age, Zstandard, coreutils and GNU TAR on a trusted recovery machine. For a trusted portable TAR, unpack it as described above and use the unpacked directory as the snapshot. Choose the expected snapshot and archive IDs using records you trust. Use the Minisign public key you provisioned separately and the applicable recovery identity. Save the first block as a Bash script. It takes the snapshot directory, trusted public key file, recovery identity file, expected snapshot ID, archive ID and a new private output directory outside the snapshot. Repeat for all required archives when recovering an application or whole snapshot.

```bash
# Signed snapshot emergency recovery
set -euo pipefail
umask 077
snapshot=$1
trusted_key=$2
identity=$3
snapshot_id=$4
archive_id=$5
work=$6
mkdir -m 700 -- "$work"
trap 'rm -f -- "$work/.snapshot.json" "$work/.archive.age" "$work/.payload.tar"' EXIT
check_blob() {
    local file=$1 bytes=$2 expected_hash=$3 actual_hash
    [[ -f "$file" && ! -L "$file" ]]
    [[ $bytes =~ ^[1-9][0-9]*$ && $expected_hash =~ ^[0-9a-f]{64}$ ]]
    [[ "$(wc -c < "$file")" == "$bytes" ]]
    actual_hash=$(sha256sum < "$file")
    [[ ${actual_hash%% *} == "$expected_hash" ]]
}
for name in transport.json transport.json.minisig snapshot.json.age; do
    [[ -f "$snapshot/$name" && ! -L "$snapshot/$name" ]]
    cp -- "$snapshot/$name" "$work/$name"
done
index="$work/transport.json"
minisign -V -q -p "$trusted_key" -m "$index" -x "$work/transport.json.minisig"
key_id=$(sed -n '2p' -- "$trusted_key" | base64 -d | sha256sum)
key_id=${key_id%% *}
jq -e --arg id "$snapshot_id" --arg key "$key_id" '
    .manifest_kind == "transport-index" and .manifest_version == 1 and
    .archive_format_version == 1 and .snapshot_id == $id and .signing_key_id == $key
' "$index" >/dev/null

check_blob "$work/snapshot.json.age" \
    "$(jq -er '.encrypted_manifest.size_bytes' "$index")" \
    "$(jq -er '.encrypted_manifest.sha256' "$index")"
age --decrypt --identity "$identity" -- "$work/snapshot.json.age" > "$work/.snapshot.json"
jq -e --slurpfile index "$index" '
    $index[0] as $i |
    .manifest_kind == "snapshot" and .manifest_version == 1 and
    .archive_format_version == 1 and .state == "completed" and
    .snapshot_id == $i.snapshot_id and .repository_id == $i.repository_id and
    .server_id == $i.server_id and all(.components[]; .archives | length > 0) and
    ([.components[] | .component_id as $c | .archives[] | [$c, .archive_id]] | sort) ==
    ([$i.archives[] | [.component_id, .archive_id]] | sort)
' "$work/.snapshot.json" >/dev/null
mv -- "$work/.snapshot.json" "$work/snapshot.json"

uuid='^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$'
jq -ec --arg id "$archive_id" '[.archives[] | select(.archive_id == $id)] |
    select(length == 1) | .[0]' "$index" > "$work/archive.json"
record="$work/archive.json"
jq -e --arg uuid "$uuid" '
    (.component_id | test($uuid)) and (.archive_id | test($uuid)) and
    (.parts | length > 0 and map(.index) == [range(1; length + 1)]) and
    all(.parts[]; .part_id | test($uuid)) and
    (.parts | map(.part_id) | length == (unique | length))
' "$record" >/dev/null
component=$(jq -er '.component_id' "$record")
part_dir="$snapshot/$component/$archive_id"
[[ -d "$snapshot/$component" && ! -L "$snapshot/$component" ]]
[[ -d "$part_dir" && ! -L "$part_dir" ]]
shopt -s nullglob dotglob
physical=("$part_dir"/*)
part_count=$(jq -er '.parts | length' "$record")
[[ ${#physical[@]} == "$part_count" ]]
jq -er '.parts[] | [.part_id, .size_bytes, .sha256] | @tsv' "$record" > "$work/parts.tsv"
declare -A seen=()
while IFS=$'\t' read -r id bytes hash; do
    part="$part_dir/$id.part"
    check_blob "$part" "$bytes" "$hash"
    inode=$(stat -c '%d:%i' -- "$part")
    [[ ! ${seen[$inode]+duplicate} ]]
    seen[$inode]=1
    cat -- "$part" >> "$work/.archive.age"
done < "$work/parts.tsv"
check_blob "$work/.archive.age" "$(jq -er '.ciphertext.size_bytes' "$record")" \
    "$(jq -er '.ciphertext.sha256' "$record")"
mv -- "$work/.archive.age" "$work/archive.age"

age --decrypt --identity "$identity" -- "$work/archive.age" | zstd -dc > "$work/.payload.tar"
jq -ec --arg component "$component" --arg id "$archive_id" '
    .components[] | select(.component_id == $component) |
    .archives[] | select(.archive_id == $id) | .payload
' "$work/snapshot.json" > "$work/payload.json"
check_blob "$work/.payload.tar" "$(jq -er '.size_bytes' "$work/payload.json")" \
    "$(jq -er '.sha256' "$work/payload.json")"
mv -- "$work/.payload.tar" "$work/payload.tar"
tar --list --verbose --numeric-owner --file "$work/payload.tar"
```

Review the listing and link targets first. Use an unprivileged account and a fresh directory to inspect a disposable restoration. The following example uses the same arguments as the verification block.

```bash
# Extract the inspected synthetic payload
set -euo pipefail
umask 077
work=$6
mkdir -- "$work/restored"
tar --extract --file "$work/payload.tar" --directory "$work/restored" \
  --no-same-owner --same-permissions --acls --xattrs --xattrs-include='user.*'
```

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
- Catalog checkpoint distribution and refresh are operator responsibilities. Privileged recovery and application quiescing remain open. [Recovery bootstrap](remote-catalog.md#emergency-recovery-kit) [Archive engine review](architecture.md#m01-archive-engine-review)
