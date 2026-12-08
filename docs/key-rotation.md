# Rotating the secrets key

The secrets key (`secrets.key_file` in the bootstrap file) is 32 random bytes. Chat26 uses it for three things:

- **Sealing secrets in the runtime configuration.** Today these are the LDAP bind password and component secrets. Each value is sealed with AES-256-GCM, and every stored configuration version holds its own sealed copy.
- **Making FAST tokens.** Fast reconnect tokens (XEP-0484) are an HMAC under a key derived from it.
- **Encrypting users' data at rest** (ISM-1080). The message archive, offline messages, private XML, vCards, the SCRAM cache, PEP items and pending subscription requests are sealed row by row. Uploaded files each have their own key, which is wrapped under a key derived from this one.

Rotate it on a schedule your key management plan sets (ISM-0507). Also rotate it straight away if it may have been exposed: if it was copied off the host, if a backup holding it was lost, or if someone who could read it has left.

Rotation keeps the old key readable for a while. Nobody is signed out, and no configuration version becomes unusable.

## Steps

On every Chat26 host, with the same files:

1. **Make a new key** next to the old one. The old key stays where it is.

   ```sh
   head -c32 /dev/urandom | base64 > /etc/chat26/secrets.key.new
   chmod 600 /etc/chat26/secrets.key.new
   ```

2. **Point the bootstrap file at both**, then restart Chat26.

   ```toml
   [secrets]
   key_file          = "/etc/chat26/secrets.key.new"
   previous_key_file = "/etc/chat26/secrets.key"
   ```

   Values sealed under either key now open, and everything new is sealed under the new key. FAST tokens made with the old key still sign in, and tokens issued from now on use the new key.

3. **Seal stored values again**, from any one host:

   ```sh
   chat26 secrets rotate
   ```

   This seals every secret in every configuration version again under the new key, in one transaction. It records an audit entry (`secrets.rotate`, with counts). Only the ciphertext in each stored version changes.

   It then seals users' data again under the new key, in batches, while the server keeps running: every database row above, and the key in each upload's header (the file contents are not rewritten). On a large archive this takes a while. If it stops, run it again: it carries on, and running it when everything is done changes nothing.

4. **Wait for old FAST tokens to expire.** This takes `stream.fast_token_ttl`, which is 12 hours in the SECRET settings, counted from the restart in step 2. Skipping the wait signs out every user whose client relies on a FAST token, so they sign in again.

5. **Retire the old key.** Remove `previous_key_file`, restart, check that the server starts and that `chat26 config export` works, then destroy the old key file and every copy of it, backups included.

   ```toml
   [secrets]
   key_file = "/etc/chat26/secrets.key.new"
   ```

   You can rename the new file back to `secrets.key`; change `key_file` to match.

## Encrypting data stored before encryption

Rows and files written before this release are plaintext and are still read. Run `chat26 data seal` once after upgrading to encrypt them. It is safe while the server runs, and safe to repeat.

## What the old key still opens

- **Audit entries.** The `before` and `after` copies of configuration changes keep the ciphertext they recorded. The audit log is append-only and hash-chained, so they are not re-sealed. Once the old key is destroyed, nobody can read those copies. Diffs in the admin console show only which fields changed, so they are not affected.
- **Backups.** Database and upload-directory backups taken before step 3 hold values and file keys sealed only under the old key. Restoring one needs the old key, so keep it with those backups until they age out, or destroy both together.

## If something goes wrong

- **`secrets rotate` fails** with "version N: ... decryption failed": neither key opens a value in that version, and nothing is changed. This usually means a configuration was imported that had been sealed with another environment's key. If N is the active version, re-enter the secret in the admin console, which seals it under the new key and makes a new version. If N is an older version, the command cannot get past it yet: it takes only one previous key and has no option to skip a version.
- **"decryption failed" after step 5**, for example when binding to LDAP or connecting a component: a value is still under the old key. Put `previous_key_file` back, restart, and run `chat26 secrets rotate` again.
