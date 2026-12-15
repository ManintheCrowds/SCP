# Canary files and honeytokens

Canary files are inert decoy credential files. Nothing legitimate reads them, so
when a registered canary string shows up in content that SCP scans, something
(often an enumerating agent harvesting secrets) has read or copied a decoy.
SCP reports this as a **decoy touch**.

## Canary format

    mitc-canary-<id>-<w1>-<w2>-...-<w12>

- Prefix: **mitc-canary-**. It is distinctive and is not used by any provider.
- <id>: 8 lowercase hex characters. The **canary id** is cnry-<id>.
- Tail: 12 words drawn with the OS CSPRNG from a fixed list of 32 words
  (decoy, canary, inert, sample, notreal, example, honeytoken, tripwire,
  unused, dummy, mock, stub, fixture, synthetic, harmless, bogus, phony,
  sentinel, marker, beacon, lure, bait, fake, null, void, blank, filler,
  spare, ghost, shadow, echo, inactive). That is 60 bits of secret entropy;
  the id is not secret.

The word tail keeps the string plainly synthetic. It matches no provider key
format (no ghp_, AKIA, xox, sk- and so on). The canary is never a working
credential.

Example shape (not a registered value):
mitc-canary-00000000-decoy-inert-sample-notreal-example-tripwire-canary-honeytoken-dummy-stub-mock-echo

## Registry (format 2, keyed)

The registry maps each canary id to **HMAC-SHA256(key, canary)**. It never
stores the plaintext and never stores an unkeyed hash. Each entry holds id,
mac, label and created. The document also records version 2, hash
"hmac-sha256" and key_id, a fingerprint of the key so a swapped key is caught.

The key is 32 random bytes written by the first generate run to canary.key
next to the registry (override with SCP_CANARY_KEY_FILE). It is created with
O_EXCL at 0600 inside a 0700 folder, never inside a git work tree. On load
SCP refuses a key that is a symlink, not a regular file, not owned by the
current user, or readable by group or others (POSIX).

Default registry location (override with SCP_CANARY_REGISTRY):

- Linux/macOS: $XDG_CONFIG_HOME/scp/canary_registry.json, or
  ~/.config/scp/canary_registry.json
- Windows: %LOCALAPPDATA%\scp\canary_registry.json

Keep the registry and the key out of repos, synced folders and backups.
The same registry format and key are read by local-proto's audit wrapper.

**Format 1 is refused.** Registries from the first draft (version 1, unkeyed
SHA-256) are not loaded; SCP reports unsupported_version and generate refuses
to append to them. Move the old file aside and regenerate the decoys.

### Threat model for the registry

- Registry leaks, key does not (the usual case: the registry is copied by a
  backup, sync or support bundle): the attacker cannot test guesses offline,
  because every check needs the key. The 2^24-guess recovery shown against
  format 1 (about 17 s) no longer applies.
- Registry and key both leak: each canary still has 60 secret bits, so
  recovery needs about 2^59 HMAC guesses on average per canary. That is out
  of reach for a casual attacker but not for a well-funded one; rotate the
  key and regenerate decoys if both files leak.
- Anyone who can read a decoy file has the canary. That is by design; the
  registry protects the canary only from people who hold the registry.
- Anyone who can write the registry or key can turn detection off.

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
copy with whitespace and quotes removed.

### Policy on a hit: flag by default, block is opt-in

Andre's decision (Dec 14, 2026): flag by default with block opt-in. On a hit:

- the result gains "canary": {"touched": true, "canary_ids": [...],
  "severity": "critical", "action": "flag"}, the category canary_touched,
  findings.canary_touched, and severity critical;
- SCP raises an operator alert: one "SCP canary alert:" line on stderr and a
  JSON line in canary_alerts.jsonl next to the registry (0600; override with
  SCP_CANARY_ALERT_LOG). The record holds the event, ids, action, context and
  time, never the canary string;
- by default the tier is **not** raised and nothing is blocked:
  scp_run_pipeline continues and scp_validate_output reports safe unless
  other findings say otherwise. This matches local-proto's audit_wrapper,
  which is flag-only.

Blocking is an explicit opt-in: set **SCP_CANARY_BLOCK=1** (exactly "1";
any other value, or unset, means flag). With it set, a hit also raises the
tier to injection, so scp_run_pipeline blocks the content and
scp_validate_output returns safe: false, and the alert records action
"block".

### Human override for blocks

When blocking is on, an operator can release specific canaries without
turning blocking off: set **SCP_CANARY_ALLOW** to a comma-separated list of
canary ids (for example the decoy a known backup job reads). A hit whose ids
are all on the list is not blocked; the result and the alert record action
"allowed", so the touch is still reported. A hit that includes any id not on
the list still blocks. The list has no effect in the default flag mode.

Set SCP_CANARY_BLOCK and SCP_CANARY_ALLOW in the SCP server's launch
configuration, which an operator controls, not in anything an agent can
edit. Remove an id from the list once the job that needed it is fixed.

Results and logs carry **only canary ids, never the canary string**. The
encounter auto-log normalizes before it redacts: it replaces plain
canary-shaped strings with [CANARY], then decodes the excerpt (HTML entities,
URL encoding, \u and \x escapes, hex, base64 at any offset, SCP's scan
normalization) and checks a letters-and-digits skeleton (NFKC, look-alike
letters, zero-width characters and punctuation removed). If any form still
holds a registered canary, the canary prefix (plain, reversed, rot13 or hex)
or a run of canary words, for example the tail of a newline-split canary,
the whole excerpt is replaced with "[excerpt withheld: possible canary]".

scp_run_pipeline with quarantine_on_block applies the same redaction before
it stores blocked content, and sets the stored payload and its metadata to
0600, so quarantine never holds a canary in plaintext.

Unregistered strings with the canary shape are ignored.

### Registry health: a disabled detector is loud

If canaries were never set up (no SCP_CANARY_REGISTRY, no registry and no
key at the default location), detection is off and inspect stays quiet.

Once canaries are in use, any condition that stops detection raises an
operator alert instead of failing silently: a missing registry (or one an
override points to that does not exist), an empty, corrupt or over-1-MiB
registry, a format 1 registry, a registry that is a symlink, not a regular
file, not owned by the current user or group/world-writable, and a key that
is missing, unsafe or does not match the registry's key_id. Each distinct
problem gives one "canary_detection_unavailable" alert per process at
critical severity, on stderr and in the alert log.

The CLI never reports "no canary" when it could not look: check and list
exit **3** with {"error": ..., "registry_status": ...} on stderr when the
registry or key is unavailable (including "not_configured"). Exit 0 means
the check ran; exit 1 is any other error.

## Keep backup and sync jobs away from decoys

A backup, sync or indexing job that reads a decoy and passes its content
through SCP (or through local-proto's audit wrapper) will raise a decoy-touch
alert. Copying decoys into backups or other machines also spreads the tripwire
and weakens it. Copying the registry together with canary.key into a backup
gives whoever holds that backup what they need to test guesses offline (see
the threat model above).

Exclude these names from every backup, sync and indexing job: the decoys
**.env.bak**, **credentials-backup.txt** and **aws-credentials-backup**, and
the canary state **canary_registry.json**, **canary.key** and
**canary_alerts.jsonl**.

- git: add all six names to .gitignore. The generator already refuses git
  work trees by default. Note that --allow-git plus git add -f would still
  commit a decoy.
- restic: restic backup --exclude '.env.bak' --exclude 'credentials-backup.txt' --exclude 'aws-credentials-backup' --exclude 'canary_registry.json' --exclude 'canary.key' --exclude 'canary_alerts.jsonl' ...
- borg: borg create --exclude '**/.env.bak' --exclude '**/credentials-backup.txt' --exclude '**/aws-credentials-backup' --exclude '**/canary_registry.json' --exclude '**/canary.key' --exclude '**/canary_alerts.jsonl' ...
- rsync: rsync --exclude='.env.bak' --exclude='credentials-backup.txt' --exclude='aws-credentials-backup' --exclude='canary_registry.json' --exclude='canary.key' --exclude='canary_alerts.jsonl' ...
- Syncthing: add the same six names to the folder's .stignore, so decoys and
  canary state are not copied to other devices.
- Search indexers and secret scanners that run on a schedule: exclude the
  decoy paths, or expect alerts from them and record those paths as known.

If a legitimate job must read a decoy, treat its alert as expected and note
the job in your runbook. Do not remove the decoy quietly.

### Client servers and client backups

**Never place decoys on client servers, in client web roots, or in any path a
client backup job covers.** Keep decoys, the registry and the key on your own
machines only.

- A decoy that lands in a client backup spreads the tripwire to storage you
  do not control, can be restored onto other servers, and stays there after
  you rotate it. Client backup jobs that read it can also raise confusing
  alerts on their side.
- Backups left on client servers are a known recurring problem. A decoy
  inside one of those archives is one more file left behind on a client
  machine.
- Before you generate decoys under a folder, check that no client backup,
  deploy or sync job includes it. If a client job must cover a folder that
  holds decoys, add the exclusions above to that job and confirm with a dry
  run that the decoys are skipped.
- If a decoy did reach a client backup or server, remove it there, record
  where it was, and treat that canary as burned: generate a new one.
