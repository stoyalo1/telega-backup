# Recovery and signing keys

## Create and protect a recovery identity

Run `age-keygen` on a separate, trusted recovery machine. Use a new path in a protected directory. The identity file contains the private recovery key. The recipient printed by `age-keygen -y` is public.

```bash
umask 077
age-keygen -o "$identity_file"
age-keygen -y "$identity_file"
```

Keep the identity file owner-only and preserve protected copies separately from the backup server and archives. Keep a record of which public recipient belongs to each identity. Transfer the public recipient to the capture machine and configure that value there. Use disposable synthetic identities for development. [Official age usage](https://github.com/FiloSottile/age)

## Capture a synthetic archive

Choose a disposable source directory and a new output path outside it. Repeat `--recipient` to encrypt for multiple independent identities. Any one applicable identity can recover the archive.

```bash
telega-backup create-encrypted-test-archive \
  --source "$fixture_source" --output "$scratch/fixture.tar.zst.age" \
  --recipient "$public_recipient" --recipient "$second_public_recipient" \
  --compression-level 3 --compression-threads 2
```

Omit the second `--recipient` for a single-recipient archive. The CLI prints the ciphertext SHA-256 and byte count with its archive ID.

## Rotate recipients

Generate a new identity on the trusted recovery machine and configure its public recipient for new archives. Verify recovery with the new identity on a synthetic archive. During rotation an archive can include both the old and new recipients. Retain older identities as long as any retained archive depends on them. Changing the configured recipient affects future captures. An archive is unrecoverable if every applicable private identity is lost.

## Verify or recover the TAR

On the trusted recovery machine, use a new private directory for plaintext recovery. The experimental verification command publishes the resulting TAR only after authenticated age decryption and Zstandard decompression succeed.

```bash
telega-backup verify-encrypted-test-archive \
  --input "$encrypted_archive" --identity-file "$identity_file" \
  --output "$private_scratch/recovered.tar"
tar --list --verbose --numeric-owner --file "$private_scratch/recovered.tar"
```

The equivalent manual workflow uses age, Zstandard, Bash and GNU TAR. `pipefail` checks both decryption and decompression before the private working file is renamed.

```bash
umask 077
work=$(mktemp -d)
if (set -o pipefail; age --decrypt --identity "$identity_file" -- "$encrypted_archive" | zstd -dc) \
    > "$work/.recovered.tar"; then
  mv -- "$work/.recovered.tar" "$work/recovered.tar"
else
  rm -f -- "$work/.recovered.tar"
  exit 1
fi
tar --list --verbose --numeric-owner --file "$work/recovered.tar"
```

After reviewing the member paths and link targets, extract into a new disposable directory if needed. Protect and remove scratch plaintext when it is no longer needed. An uncatchable termination can leave a private staging file. An unsigned checksum checks integrity against the supplied digest. Anyone with the public recipient can encrypt a replacement archive, so establish sender identity through trusted metadata. [Format and authenticity](backup-format.md#integrity-and-authenticity)

## Signing keys and trust

Use a dedicated Minisign signing key pair separate from all age recovery identities. For a synthetic unattended test, generate the pair in a protected directory. `-W` creates a secret key without a passphrase so an unattended signer can open it.

```bash
umask 077
minisign -G -W -s "$synthetic_signing_key" -p "$synthetic_public_key"
```

Provision the secret as a regular file owned by the signing account with mode `0600` or read-only `0400`. Keep it outside archive sources and the published snapshot. A container can receive a protected read-only secret file owned by its runtime account. Restrict access to the signing host because the unattended key relies on that host's file and process protections. Keep age private identities on the trusted recovery machine.

Provision Minisign public keys separately through an authenticated channel. Record the trusted fingerprint, which is the SHA-256 of the decoded public key record. Supply these keys explicitly when verifying a snapshot. A public key downloaded beside a backup carries no independent trust.

For rotation, provision the new pair and use it to sign future indexes. Keep previously trusted public keys in the recovery key set for as long as corresponding backups are retained. Only the currently used private key is needed for signing new snapshots. [Minisign usage](https://jedisct1.github.io/minisign/)

A compromised online signing key can authorize forged indexes and can make bad snapshots look authentic. Stop using that key and review affected backups against independently recorded digests or trusted records. A valid signature also allows replay of old snapshots. Use a separately trusted snapshot ID or catalog to establish what should be recovered and how recent it is. [Manual emergency recovery](backup-format.md#manual-emergency-recovery)

Portable export and import use the same trusted Minisign keys as a multipart snapshot. A verified import establishes ciphertext integrity. Use the applicable age identity separately to verify the protected manifest and recover the selected payloads on the trusted recovery machine. [Portable TAR and recovery](backup-format.md#optional-portable-tar)
