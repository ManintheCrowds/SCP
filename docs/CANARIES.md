# Canary files and honeytokens

Canary files are inert decoy credential files. Nothing legitimate reads them, so
when a registered canary string shows up in content that SCP scans, something
(often an enumerating agent harvesting secrets) has read or copied a decoy.
SCP reports this as a **decoy touch**.

## Canary format

    mitc-canary-<id>-<w1>-<w2>-<w3>-<w4>-<w5>-<w6>-<w7>-<w8>

- Prefix: **mitc-canary-**. It is distinctive and is not used by any provider.
- <id>: 8 lowercase hex characters. The **canary id** is cnry-<id>.
- Tail: 8 words chosen from a fixed list: decoy, canary, inert, sample,
  notreal, example, honeytoken, tripwire.

The word tail keeps the string low-entropy and plainly synthetic. It matches no
provider key format (no ghp_, AKIA, xox, sk- and so on), and gitleaks'
generic-api-key rule does not flag it, even on lines like API_KEY=... . The
canary is never a working credential.

Example shape (not a registered value):
mitc-canary-00000000-decoy-inert-sample-notreal-example-tripwire-canary-honeytoken

## Registry

The registry maps each canary id to the **SHA-256 of the canary string**. It
does not store the plaintext. Each entry holds id, sha256, label and created.

Default location (override with SCP_CANARY_REGISTRY):

- Linux/macOS: $XDG_CONFIG_HOME/scp/canary_registry.json, or
  ~/.config/scp/canary_registry.json
- Windows: %LOCALAPPDATA%\scp\canary_registry.json

The generator creates the registry and its folder owner-only where the OS
allows it (0600/0700 on POSIX; on Windows, chmod is limited, so restrict the
ACL yourself if needed). Keep the registry out of repos and synced folders.
The same registry format is read by local-proto's audit wrapper.

## Generate decoys

    PYTHONPATH=src python -m scp.canary generate --dir <decoy-dir> --template env-bak
    PYTHONPATH=src python -m scp.canary list
    PYTHONPATH=src python -m scp.canary check <file|->

Templates: env-bak writes .env.bak, credentials-backup writes
credentials-backup.txt, and aws-credentials writes aws-credentials-backup.
The generator refuses to overwrite an existing file. It also refuses to write
inside a git work tree unless you pass --allow-git. generate prints the canary
id, not the string.

Good places for decoys are folders an enumerating process lists, such as a
project root, a config folder or a home folder. Never put real credentials in
a decoy.

## Detection

scp_inspect, scp_validate_output and scp_run_pipeline check the content for
registered canaries. They also check SCP's normalized scan text, which undoes
invisible characters, URL and HTML encoding and short base64, and they check a
copy with whitespace and quotes removed. On a hit:

- the result gains "canary": {"touched": true, "canary_ids": [...]}, the
  category canary_touched, and findings.canary_touched;
- the tier becomes injection, so scp_run_pipeline blocks the content and
  scp_validate_output returns safe: false.

Results and logs carry **only canary ids, never the canary string**. The
encounter auto-log replaces canary-shaped strings with [CANARY].

With no registry, or an empty one, detection is off and inspect behaves as
before. Unregistered strings with the canary shape are ignored.

## Keep backup and sync jobs away from decoys

A backup, sync or indexing job that reads a decoy and passes its content
through SCP (or through local-proto's audit wrapper) will raise a decoy-touch
alert. Copying decoys into backups or other machines also spreads the tripwire
and weakens it. Exclude decoy files and the registry from those jobs:

- git: add .env.bak, credentials-backup.txt, aws-credentials-backup and
  canary_registry.json to .gitignore. The generator already refuses git work
  trees by default.
- restic: restic backup --exclude '.env.bak' --exclude 'credentials-backup.txt' --exclude 'aws-credentials-backup' --exclude 'canary_registry.json' ...
- borg: borg create --exclude '**/credentials-backup.txt' --exclude '**/.env.bak' ...
- rsync: rsync --exclude='.env.bak' --exclude='credentials-backup.txt' --exclude='aws-credentials-backup' --exclude='canary_registry.json' ...
- Syncthing: add the same names to the folder's .stignore, so decoys are not
  copied to other devices.
- Search indexers and secret scanners that run on a schedule: exclude the
  decoy paths, or expect alerts from them and record those paths as known.

If a legitimate job must read a decoy, treat its alert as expected and note
the job in your runbook. Do not remove the decoy quietly.

