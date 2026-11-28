# Recovery keys and encrypted test archives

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
