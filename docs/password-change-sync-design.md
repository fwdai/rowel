# Master-password change across synced devices

## Problem

A lockbox's pack in the account is sealed under the key its master password
derives, and the pack header carries the KDF descriptor (`kdf_params_json`)
that key came from. Every device of one lockbox holds a byte-identical copy of
that descriptor in `vault.kdf.json`, and `engine::decode_pack` refuses any pack
whose header differs from it, as a "vault from a different install".

A master-password change (`change_master_password`) re-keys the local database
under a fresh salt and rewrites the sidecar. From that moment:

- the device that changed it (A) refuses the account's pack (old descriptor)
  with the "different install" error and never pushes again;
- the pack in the account stays sealed under the **old** password, and every
  other device (B, C) keeps merging new secrets into it under that password;
- B and C can never learn that the password changed.

A user who rotates a leaked password has not protected the cloud copy, and
their devices drift apart for good. This document is the design that makes a
change propagate. A recovery kit made, replaced or removed re-keys the same
way, under an unchanged password, and propagates by the same means.

## Goals

1. After A changes the password, the account's pack is re-sealed under the new
   password as soon as A is online. Nothing B pushed meanwhile is lost.
2. B tells "the password changed on another device" apart from "someone else's
   vault", asks for the new password once, re-keys itself with the existing
   crash-safe saga, and carries on syncing with its own unsynced edits intact.
3. Lockboxes beside the primary that share the password follow in one prompt.
4. Works the same over Google Drive, Dropbox and iCloud; needs no provider
   feature beyond what the engine already uses.
5. An old pack put back into the account (a Drive revision restore, an
   attacker with the old copy) cannot silently move a device back onto a
   retired password, nor onto a retired key when the password is unchanged.

## Non-goals

- Hiding old revisions the provider keeps (Drive's revision history still
  holds packs under the old password; the threat model says so).
- A generation counter for entries themselves (rollback protection for data
  is a separate item). The counter here is for key epochs only.
- Vaults without a KDF sidecar (they cannot sync today and still cannot).

## Vocabulary

- **Epoch**: one `(kdf_params_json, VaultKey material)` pair. A re-key (a
  password change, or a recovery kit made, replaced or removed) retires the
  current epoch and starts a new one.
- **Generation (`gen`)**: an integer in the KDF descriptor, bumped by every
  re-key of that lockbox. Fresh vaults have none (reads as 0).
- **Bound descriptor**: one whose key is derived for one lockbox at one
  generation (`Argon2idBound`). Every lockbox that has, or has had, a recovery
  kit is on one. The rest are on the unbound `Argon2id`.
- **Successor, earlier, foreign**: how a pack's descriptor stands to the
  lockbox a device holds (`KdfParams::succession`, section 1).
- **Retired keys**: the epochs this device has moved away from, kept sealed
  under the current key so the device can still open a pack a slower device
  pushed under a previous epoch.

## Design

### 1. The descriptor carries a generation

`KdfParams::Argon2id` gains `gen: u32`, serialized as `"gen"` **only when
non-zero** (`#[serde(default, skip_serializing_if = "is_zero")]`), so every
descriptor written before this change keeps its exact bytes, and
`from_json(to_json(p)) == p` and `to_json(from_json(s)) == s` hold for every
descriptor the app has ever written (test this).

- `KdfParams::default_argon2id()` is unchanged (gen 0).
- `KdfParams::next_generation(&self) -> KdfParams`: fresh salt, default costs,
  `gen = self.gen() + 1`, and bound to the same lockbox when `self` is bound.
  `change_master_password` and `rekey_one` use it in place of
  `default_argon2id()` so every re-key bumps the generation of the lockbox it
  re-keys (each lockbox has its own counter).
- Restore, autojoin and adopt (below) install the header **verbatim**, so a
  device that joins later inherits the generation.
- Older builds ignore the field when deriving (serde ignores unknown fields;
  the enum has no `deny_unknown_fields`, confirm) and keep failing the string
  comparison as they do today for any password change. No worse than now.

**Bound descriptors.** In `Argon2id` the generation is a label: the header is
plaintext, whoever can write the account can edit it, and the key it derives
stays the same. That is enough while a pack only opens for someone who knows
its password. A recovery slot breaks that, since its code yields a master
without the password, and a kit replaced under the same password leaves the
old master derivable from the password and the old salt. An old pack
relabelled with a later generation would then read as a change made elsewhere,
the unchanged password would open it, and the device would move back to a key
the old code opens. So a lockbox that can hold a slot is on a second variant,
`KdfParams::Argon2idBound`, tagged `"algo":"argon2id-bound"`, with the fields
`m_cost`, `t_cost`, `p_cost`, `salt`, `gen`, `lockbox` and `nonce`:

```
master = HKDF-SHA256(
  ikm  = Argon2id(password, salt, costs),
    info = "rowel bound master v1\0"
         || u32le(len(lockbox)) || lockbox
         || u32le(gen)
         || u32le(len(nonce)) || nonce)
```

- `lockbox` is the vault id, the `<id>` of `<id>.rowel`. `gen` is always
  written. `nonce` is random and fresh for every key. None of them can be
  edited without naming another key.
- `KdfParams::bind(lockbox)` makes one from an `Argon2id` descriptor: same
  salt and costs, a new nonce, `gen` 1. Its master is `bind_master` of the
  master the device already holds, so binding needs no password.
- Binding the same descriptor twice gives two keys. Without the nonce, a
  device that had not followed a kit, or one set up from the copy before it,
  would bind its way onto the very key an ended code opens, and seal the new
  code over it. No code has ever opened an unbound key, so with the nonce a
  bind always lands on a key no code opens.
- Bound generations count from the first bound key, not from the unbound
  descriptor's. An unbound `gen` is a label: a header edited to the last
  number there is, before any kit, is followed because the unchanged password
  opens it. Counted on from there, every bound generation would saturate at
  the same number.
- `next_generation` of a bound descriptor is bound to the same lockbox under a
  fresh salt and nonce, and needs the password. A lockbox never goes back to
  an unbound key.
- A lockbox that never had a kit stays on `Argon2id`, byte-compatible with
  every published build.
- A bound pack is refused by restore, join and autojoin when it is filed under
  another id than its descriptor's. A backup file restores under the
  descriptor's id.

**The succession rule.** `KdfParams::succession(&self, lockbox, remote) ->
Succession` decides how a pack's descriptor `remote` stands to the lockbox on
`self`, filed under `lockbox`. The engine uses it to say what happened
(section 3), and the adopt path to decide whether a typed password is tried at
all (section 4).

| Local | Remote | Result |
| --- | --- | --- |
| bound | bound, same lockbox, later in the order below | `Successor` |
| bound | bound, same lockbox, earlier in it | `Earlier` |
| bound | bound, another lockbox | `Foreign` |
| bound | bound, same lockbox, `gen`, nonce and salt all equal | `Foreign` (nothing to move to) |
| bound | unbound, any `gen` | `Earlier` |
| unbound | bound, naming another id than the one this lockbox is filed under (or this one has none) | `Foreign` |
| unbound | bound, naming this lockbox's id, any `gen` on either side | `Successor` |
| unbound | unbound, both `gen` 0 | `Foreign` |
| unbound | unbound, otherwise | by `gen`: `Successor` at the local one or later, else `Earlier` |

- **The keys of a bound lockbox stand in one strict order**: `gen`, then
  nonce, then salt (`KdfParams::bound_order`). Of two keys one is later, and
  every device finds the same one. Two re-keys made at once so settle on one
  key. With "same generation or later" each of the two devices would follow
  the other, and after they had settled, the holder of the losing key's code
  could put its pack back and have both follow it. Nonce and salt are random,
  so which key wins is chance, not which was made last.
- **Unbound to bound is one way.** An unbound lockbox follows the bound key
  whatever its own generation has reached, by an edited header or by password
  changes made offline, and a bound one never follows an unbound header.

Where a header is matched against a descriptor a device holds, its own or a
retired one, both are parsed first (`same_descriptor`). A header respaced or
reordered is still the key it names, and does not reach the rule as another.

**The pack format.** A pack under an unbound descriptor with no recovery slot
is format 1, byte for byte as before. A pack under a bound descriptor is
always format 2, whose extensions block holds the slot when there is one. A
published build reads only format 1 and answers any other with "written by a
newer version of the app", which is the right message: reading the descriptor
first, it could only fail on it or report a wrong password. A format 1 pack
with a bound descriptor is refused as unreadable. So once a vault makes a kit,
its devices on older builds stop syncing it until they are updated. That
stays so after the kit is removed.

### 2. Retired keys are kept, sealed under the current key

A new per-workspace file beside `vault.kdf.json`: **`vault.retired.sealed`**.

- Plaintext: JSON `{ "entries": [ { "kdf": "<kdf_params_json verbatim>",
  "material": "<base64 VaultKey::biometric_material()>", "retired_at": <ms> } ] }`,
  newest first, **at most 3 entries** (prune the oldest beyond that).
- Sealed with `crypto::seal_aead` under a new HKDF subkey of the **current**
  `VaultKey` (`VaultKey::retired_keys_key()`, label `retired-keys-key`, next
  to `delete_marker_key`), with the workspace id as AAD (the pattern
  `crypto/mod.rs` uses for workspace keys).
- The material, not just the SQLCipher key, is stored: `VaultKey::from_material`
  gives back every subkey (SQLCipher, cryptor for the token file, delete-marker
  key), which the engine and the marker check need.
- Read: `retired::load(dir, &VaultKey, workspace_id) -> Vec<RetiredKey>`. A
  file that is missing, does not open, or does not parse is an **empty list
  plus a warn log**, never an error: losing it only degrades to today's
  behaviour for merging an old-epoch pack.
- Written **inside the re-key saga** (`auth::rekey` / `rekey_vault`), in the
  same step that writes the new sidecar: unseal the existing list under the
  old key, push the old epoch on the front, prune to 3, seal under the new
  key, atomic write. The file joins the snapshot/rollback pair exactly as the
  sidecar does (`publish_snapshot` backs it up, `roll_back` restores it,
  `discard_snapshot` retires the backup), so a crash on either side of the
  commit leaves sidecar, database and retired list agreeing.
- The file is added to every list `storage.rs` keeps of per-workspace files
  (move, delete, stale-suffix handling, tests), and to the iOS App Group
  layout if a list exists there.
- Zeroize on drop for the decoded material (`Zeroizing`).

### 3. The engine opens a pack by epoch and reports what it found

`SessionVault::capture` also loads the retired list (under the session key,
once per run). `decode_pack` becomes:

```
header = unpack(bytes).kdf_params_json
seen   = meta "sync_remote_kdf"   (the epoch this device last saw the account on)
if header is local.kdf        -> open with local key            (same_descriptor)
else if retired has header:                                     (same_descriptor)
   if seen == local.kdf       -> Error::VaultUnderRetiredPassword
   else                       -> open with that retired key;
                                 snapshot.opened_under_retired = true
else:
   remote = KdfParams::from_json(header)             (unparsable -> foreign error, as today)
   match local params.succession(vault id, remote)
     Foreign   -> Error::Other(foreign_vault_error)   (today)
     Successor -> Error::PasswordChangedRemotely
     Earlier   -> Error::VaultUnderRetiredPassword
```

Why those answers:

- **Retired epoch**, before this device has seen the account on its current
  one, means a slower device pushed under the password this one already
  replaced before the change reached the account. It is merged normally
  (last-writer-wins per row), and then the pack **must** be rewritten
  under the current epoch even when the merged digest equals the remote's
  (otherwise the account stays under the old password). So in `engine::sync`
  step 5, the "digests equal, nothing to say" early return is skipped when
  `incoming.opened_under_retired` is set. `SyncOutcome` gains `rekeyed_remote:
  bool` for the log.
- **Retired epoch after that** is refused like a lost one
  (`VaultUnderRetiredPassword`: nothing merged, nothing pushed, the replace is
  offered). A device still on the old password pulls before it pushes and
  stops at `PasswordChangedRemotely`, so such a pack is an old revision put
  back, a pack sealed with a replaced password by whoever still knows it (the
  reason for rotating it), one sealed under a replaced key by whoever holds
  the recovery code that opened it, a replace confirmed on a device that never
  adopted, or that device's push losing the race on Google Drive, whose upload
  is not conditional on the revision. Merging the forged kind would let a
  replaced password write to the live vault: a purge shell erases an entry on
  every device for good, and the forced push carries it to devices that never
  held the old key.

  `seen` is device-local bookkeeping in the vault's `meta` table,
  `sync_remote_kdf`: the descriptor of the last pack this device pushed
  (`note_push`), or pulled and opened under its current key (the
  `LocalVault::decode` of `SessionVault` and `WorkspaceVault`, through
  `engine::decode_in`). It sits under `SYNC_META_PREFIX`, so a restore
  scrubs it with the rest of the source device's sync bookkeeping, and the
  engine never reads it off a pack. Being a descriptor rather than a flag, it
  stops matching the moment a password change replaces the descriptor, which
  is what opens the window for that change's own transition; the first push
  or current-epoch pull after the change closes it again. A vault with no
  note (never synced, restored, or last synced by an older build) merges a
  retired epoch as before. Disconnecting and reconnecting the account keep
  it, as they keep `sync_remote_rev`, so turning sync off and on again does
  not reopen the window.
- **Successor** means another device re-keyed: this device has to adopt the
  new key, by its password, which is unchanged when what re-keyed it was a
  recovery kit. Between unbound descriptors an equal, non-zero generation is
  one too: the concurrent-change case (two devices each bumped once), where
  the only useful answer is the same prompt, and a wrong password there
  explains itself. Between bound ones the order names one of the two keys, and
  only the device on the other is prompted.
- **Earlier, with no retired key for it**, means the account holds a copy
  under an epoch this device retired and no longer has the key for (pruned,
  lost, or this device joined after that epoch). Pushing would clobber
  whatever that device wrote; opening is impossible. The run stops without
  pushing. The way out is either that device adopting the new password (its
  next run prompts it), or the explicit **replace** action below. For a bound
  lockbox it is also every unbound header, whatever generation it claims: this
  lockbox has left unbound keys for good, and the claim proves nothing.
- **Foreign** is a pack that is no key of this lockbox: two vaults that never
  re-keyed, or a descriptor bound to another lockbox.

Error variants (core `error.rs`, with kinds `passwordChangedRemotely` and
`vaultUnderRetiredPassword`, mapped exactly like `VaultDeletedRemotely`):

- `PasswordChangedRemotely` — "the master password of this lockbox was changed
  on another device".
- `VaultUnderRetiredPassword` — "the account holds this lockbox under a
  password this device has already replaced".

Both reach the UI through `sync:status` (`SyncFailure` from the error) like
every other run failure.

**Markers:** `marker::verified` tries the current marker key first, then the
marker key of each retired epoch, so a "delete everywhere" written just before
or after a password change is still honoured on every device.

### 4. Adopting the new password: `sync_adopt_password`

New command on the open workspace: `sync_adopt_password(password:
Zeroizing<String>) -> Result<Vec<String>>` (returns the ids of lockboxes
beside it that stayed on another password, like `change_master_password`).

1. Guards: unlocked; sync configured; `setup::begin_step` held (it re-keys
   through the workspace paths, same as `change_master_password`); the
   failed-unlock backoff is consulted first and a wrong password here is
   penalized exactly like a wrong unlock (the pack bytes are attacker-reachable,
   so a prompt must not be a free oracle).
2. Fetch the lockbox's pack (resolve id + fetch, the same path `sync::run`
   uses; factor a `sync::fetch_pack(app, cryptor, marker_key) ->
   Option<(Vec<u8>, revision)>` out of it). No pack, or a verified delete
   marker, is the corresponding error. A pack with no header change (header ==
   local sidecar) means someone already adopted here: just launch a run and
   return.
3. Parse the header; `KdfParams::from_json` + the existing `validate` ceilings
   (a hostile header cannot ask for more than 1 GiB). Ask the succession rule
   (section 1) and go on only for a `Successor`. The password is never tried
   against anything else: it may be unchanged, and would then open an old pack
   and take the device back to a retired key. Derive `K_remote =
   derive(password, header)` on the blocking pool.
4. **Verify** by opening the snapshot with `K_remote` in scratch
   (`records_from_snapshot`); discard the result. Failure → `InvalidPassword`
   (penalized). The UI copy on failure explains the two possibilities (typo,
   or the account's copy is not one this user re-keyed).
5. **Re-key** the open workspace from the session key to `K_remote` with the
   header **verbatim** as the new sidecar. Factor the body of
   `change_master_password` after `derive_both` into
   `rekey_open_workspace(app, state, old_key, new_key, params_json)` (lease,
   saga, adopt back into the session, ring update, token re-seal, biometric
   re-enrollment) and call it from both. The saga writes the retired list
   (old epoch now retired).
6. **Beside**: for every other registered workspace that is sync-configured,
   best effort and independent: open its token file with its ring key (skip if
   the ring does not hold it — a lockbox on a password of its own prompts when
   it is next opened), fetch its pack header; if it equals its sidecar,
   nothing to do; otherwise, for a `Successor` of that lockbox's own
   descriptor, derive `password` against that header, verify by opening its
   snapshot, and `rekey_workspace(dir, ring_key, K_i, header_i)` with the
   token re-seal `rekey_one` does. A workspace whose verification fails is
   reported in the returned list and left alone. (Amended: each workspace
   moved here is then synced at once, as the changing device's are — see
   section 5 — so an edit this device made in it under the old password goes
   up without the lockbox being opened.)
7. Launch a normal run for the open workspace. Its pull now opens (header ==
   sidecar), merges, and pushes this device's unsynced edits.

### 5. The changing device: `change_master_password`

- **Before** the derive: if sync is configured, run one sync to completion
  (claim the run; if a run is already in flight, wait for it — the claim is
  the lock). Failure (offline) is logged and the change proceeds: the retired
  key covers the merge later. This narrows the window in which another
  device can push under the old epoch.
- The new params are `current.next_generation()` for the open workspace and,
  in `rekey_one`, `own_sidecar.next_generation()` for each lockbox beside it.
  A bound lockbox stays bound to the same id.
- **After** the change (after `rekey_beside`): launch a run for the open
  workspace. Its pull finds the account's pack under the just-retired epoch,
  opens it with the retired key, merges, and pushes the pack under the new
  epoch (forced by `opened_under_retired`). The account is re-sealed within
  one run of the change.
- (Amended.) **Every re-keyed lockbox syncs, not only the open one.** Only
  the open lockbox has a session to run on, so without more the other
  lockboxes' packs stayed under the old password until each was next opened
  here, and every other device got one "password changed" prompt per lockbox,
  spread over time. The change is the one action that touches every lockbox,
  so it is the one place to sync them all: right after each successful
  `rekey_one`, `rekey_beside` runs `sync::run_workspace(app, dir, id, key)`
  for that lockbox if it syncs — a `LocalVault` over its closed directory
  (`engine::WorkspaceVault`: its own store, key, descriptor, retired list and
  scratch), its own token file for the account, and the marker keys of its
  current and retired epochs. One at a time, under the run claim the change
  already holds, best effort: a failure is logged and never fails the change,
  and the retired key covers that lockbox's next run. `adopt_beside` does the
  same for each lockbox an adopt moves, and so does a move of a lockbox onto
  the vault password (`workspace_adopt_vault_password`). The open lockbox's own
  post-change run is unchanged.

**A recovery kit re-keys too.** The password stays the same and the rest is
this design unchanged: the old epoch is retired, each re-keyed lockbox is
synced, and another device finds a successor in the account, shows the
"password changed on another device" prompt, and follows once the unchanged
password is typed.

- **Making** a kit binds every lockbox in the ring that is on an unbound key,
  when the user confirms the code, with no password. When a lockbox is already
  bound, every one is re-keyed before the code is made, as a replace does.
- **Replacing or removing** one re-keys every lockbox on the device under a
  fresh salt and nonce at the next generation, still bound. It needs the
  password. Removing one does not unbind anything. A lockbox this device does
  not hold is not re-keyed.
- **An adopt never seals a code.** It ends the device's own slot, and the run
  after it takes the slot in the account's header if it verifies under the
  adopted key.
- **Two devices that each make a first kit** from the same unbound epoch are
  on two keys at generation 1, and two that each replace one are on two keys
  at the next. The order picks one. The other device is prompted once, follows
  with the unchanged password and takes the winner's slot, so the code of its
  own kit is ended. That is when the winner's pack is the one in the account.
  When the loser's got there first, the winning device sees an `Earlier` key
  it holds no retired key for: `VaultUnderRetiredPassword`, nothing merged,
  nothing pushed, and no password to type. The losing device sees its own
  header and nothing to follow. The way on is the replace (§6) from the
  winning device, after which the other is prompted and follows with its edits
  kept.
- **A first kit waits for a device that is behind.** `recovery_kit_begin`
  with a typed password runs a sync first and refuses with
  `PasswordChangedRemotely` while the account is on a successor, so a kit is
  not made beside a kit, or past a password change, that the device already
  knows of. A replace and a removal run the same sync and go ahead whatever it
  says: a header is writable by anyone who can write the account, and must not
  be able to keep a code from being ended.
- **A password changed on a device that has not followed the kit** (offline,
  or past its prompt) starts another unbound epoch, which is behind the bound
  key whatever its generation. The devices that are bound never follow it. The
  changing device is prompted instead, for the password the bound key is
  under, which is the one from before its change, and is back on that password
  once it has followed, with its unsynced edits intact. The change does not
  win, and has to be made again after following. Of a password change and
  another re-key made at once from the same bound epoch, the order likewise
  keeps one.
- **A lockbox created on a device that is behind**, or moved onto the vault
  password there, gets the kit that device holds, which a replace or a removal
  elsewhere has ended. The lockbox has a pack of its own with no successor, so
  following moves the others and not this one, and it keeps that slot until
  the kit is next replaced from a device that holds it.

### 6. The escape hatch: `sync_replace_remote`

Offered in the `VaultUnderRetiredPassword` state and in the
`PasswordChangedRemotely` state (amended: a user who never changed the password
anywhere is looking at a copy that is not theirs, and needs the same confirmed
way out). The backend refuses it unless the open lockbox's last run failed with
one of those two kinds. Confirms, then pushes
this device's pack over the account's (upload with the current head revision
as the base, so a concurrent push still loses cleanly), and launches a run.
Edits that only existed in the account's copy are lost, and the UI says so.
The other device's next run then prompts it for the new password.

### 7. UI

- `src/api/errors.ts`: the two kinds with `describeError` copy.
- `src/api/sync.ts`: `syncPasswordChangedRemotely(sync)`,
  `syncUnderRetiredPassword(sync)`, `syncAdoptPassword(password):
  Promise<string[]>`, `syncReplaceRemote(): Promise<void>`.
- **Prompt**: when the status carries `passwordChangedRemotely`, a dialog
  (reuse the app's existing dialog/sheet component, the one the browser
  association prompt uses) titled "Master password changed on another
  device", body "Enter the new master password to keep this lockbox in sync.
  This device will switch to it.", one password field, "Use new password".
  Shown from the Settings › Lockboxes row (beside the existing deleted-remotely
  handling in `WorkspaceList.tsx`) and reachable from the header sync
  indicator's error state. On a wrong password: "That isn't the new password.
  If you didn't change it on another device, the account's copy may not be
  yours; you can replace it from Settings › Lockboxes." On success, if the
  returned list is non-empty: a note "These lockboxes use a different
  password and will ask for it when opened: …".
- **Retired state**: in the same row, a `Note` with the error text and a
  "Replace the account's copy with this device's" button behind a confirm
  that names the loss.
- All 10 locale files get the new strings (English in every file is
  acceptable if that is what the repo does for new strings; otherwise follow
  the convention used by the delete-marker change).

### 8. Security notes (for the threat model)

- The retired list is sealed under the current key with the workspace id as
  AAD; it is only readable by someone who already holds the current key, and
  it is never written to the account. What it does allow is a pack sealed
  under a replaced password to be merged, so that is bounded to the
  transition: once this device has seen the account on the current epoch, a
  retired-epoch pack is refused (section 3). Until then a replaced password
  (any of the three kept) can still write to the vault through the account,
  for the moments between the change and its first push. A device still on
  the old password treats it as its current one until it adopts, and what it
  merged meanwhile goes up with it after the adopt. A replaced password can
  also still seal a "delete everywhere" marker that devices holding its epoch
  honour; a marker only stops sync, never deletes, as any write access to the
  folder already can, so it is left so a delete made around a change still
  holds.
- A header in the account is attacker-writable. The worst it can do: ask for a
  1 GiB derive (existing ceiling), or raise the prompt with a password the
  user does not know, which fails locally and leaks nothing (and is
  penalized). Opening the pack with the derived key is what proves the pack
  was sealed by someone who knew the password the user typed, or who holds the
  master of that lockbox at that generation, which a recovery code gives. It
  does not prove that the pack is current. That is what the succession rule is
  for, and it can be relied on for a bound lockbox because the header cannot
  be relabelled without changing the key, because the count was started by the
  device that bound it, and because no two keys are each a successor of the
  other.
- What the rule cannot do: a device that is behind follows any later
  generation, so it can be led to one between its own and the current one. A
  device that does not hold the lockbox has no descriptor to compare with, and
  takes an old copy filed under the right id. And it speaks of one lockbox at
  a time: one that a replace did not reach, or that was given an ended code by
  a device that was behind, has no successor to follow. All three are in the
  threat model (What an ended code can still do).
- A pack from a retired epoch is merged, never installed, and only until the
  account has been seen on the current epoch: an old revision put back cannot
  move the device to the old password. Put back before that, it is merged and
  re-sealed under the current one; after it, it is refused and the replace is
  offered.
- A device that joined after an epoch cannot verify a pack from before it;
  it stops and offers replace. That is the one place a user can lose edits,
  and they are told.
- Old provider revisions stay under the old password (unchanged, documented).

### 9. Tests (acceptance)

Core:
- `gen` JSON round-trips byte-for-byte; absent when 0; `next_generation`
  bumps and re-salts.
- Bound: the master differs by lockbox, generation, nonce and salt; binding a
  held master equals deriving the bound descriptor from the password; binding
  twice gives two keys; the first bound key is generation 1, from an unbound
  `gen` at its maximum too; `next_generation` stays bound to the same lockbox
  under a new salt and nonce; a descriptor with no lockbox or no nonce is
  refused.
- Succession: a bound lockbox follows only a later bound key of its own; two
  keys at one generation stand one way from both sides; an unbound lockbox
  follows every key bound to its id and none bound to another; two unbound
  ones go by generation. A respaced descriptor is the same one.
- Pack: a bound descriptor is written as format 2 with and without a slot; one
  in a format 1 pack is refused.
- Retired list: seal/unseal; wrong key or wrong workspace id → empty; prune
  to 3 keeps the newest; survives the saga's rollback (restored with the
  sidecar).

Engine (fake `LocalVault`/`Remote`, as the existing tests do):
- Remote under a retired epoch: opened, merged, and pushed **even with equal
  digests**; outcome says so.
- The same after a push, or a pull that opened, under the current epoch:
  `VaultUnderRetiredPassword`, nothing merged, nothing pushed.
- Remote a successor: `PasswordChangedRemotely`, nothing pushed.
- Remote earlier, no retired key: `VaultUnderRetiredPassword`, nothing pushed.
- gen 0 vs gen 0 mismatch: still the foreign-vault error.

Commands (two workspace dirs sharing one `FakeStore`, the "two devices" test):
1. A and B hold the same lockbox and have synced.
2. A changes the password → A's sidecar gen 1, retired list holds gen 0; the
   run after the change re-seals the account's pack (header gen 1).
3. B edits an entry, runs: `PasswordChangedRemotely`; B's local edit intact.
4. B adopts with the wrong password → `InvalidPassword`, B untouched,
   backoff recorded.
5. B adopts with the new password → B's sidecar equals A's header byte for
   byte; B's session key opens; B's retired list holds gen 0; a run then
   pushes B's edit; A's next run has it. Digests converge.
6. A device C with a copy of the **gen 0** pack pushes it back: A and B, which
   have seen the account on gen 1, refuse it (`VaultUnderRetiredPassword`) and
   push nothing; A's replace puts gen 1 back and C is asked to adopt.
7. A fresh device D restores from the account: sidecar gen 1 verbatim,
   unlocks with the new password.
8. Beside: a second lockbox on the same password follows in B's adopt; one on
   its own password is returned in the list and untouched.
9. A slower device's gen 0 push that lands before A's first gen 1 run is
   merged and re-sealed; a pack forged under gen 0 afterwards (a purge shell
   and a planted entry) is refused by A and by B after its adopt. A second
   change reopens the window for its own transition only.
10. A restore does not inherit the note from the pack it came from; a first
    pull of that account, or a first push to an empty one, is not refused.
11. A binds its lockbox: B, on the unbound key, is prompted, follows with the
    unchanged password, and is on A's descriptor. B follows from an unbound
    generation run ahead too. A re-key of a bound lockbox under a new password
    is followed with that password, and B's edit goes up.
12. A kit replaced, and the old pack put back: as it was, respaced, bound with
    its generation raised, or turned unbound with it raised. A adopts nothing
    and pushes nothing. The same pack filed under another id is not restored,
    by password or by code.
13. An unbound generation run to its maximum before the first kit: the kit is
    generation 1, its replacement 2, and the ended key's pack is refused.
14. Two kits replaced at once: one key leads on both devices, the other device
    follows it, and the losing pack put back moves neither. With the losing
    pack in the account first, for two first kits and for two replaces: the
    leading device stops at `VaultUnderRetiredPassword` and adopts nothing,
    the other pushes nothing new, and after the replace both are level with
    the edits of each.
15. A first kit made on a device that never followed an earlier one, or that
    was set up from the copy before any kit: the ended code reads neither what
    it pushes nor the new code.
16. A header respaced: the device's own still opens, a retired one is still
    merged before the account has been seen past it, and an unbound one at the
    device's own generation is not offered to the password.

Frontend: the prompt renders from the status kind, submits, shows the
wrong-password copy, shows the beside list; the retired state shows the
replace action behind a confirm.
