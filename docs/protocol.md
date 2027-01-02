# DragPass Keeper — Native Messaging Protocol

> Public protocol contract between the DragPass Chrome Extension and the
> dragpass-keeper Native Messaging app. Treat this document as the authoritative
> source of truth — when adding or changing actions, update this file in the
> same PR.
>
> Field names below are the actual JSON tags emitted/parsed by Keeper (see
> `internal/keystore/proto/`). They are reproduced here verbatim — do not
> paraphrase. Any drift between this file and the `proto` package is a bug.

## Transport

- Channel: Chrome Native Messaging (stdin/stdout pipe, length-prefixed JSON).
- Encoding: UTF-8 JSON. No nested binary framing.
- Direction: Extension → Keeper (request), Keeper → Extension (response).
- Concurrency: Multiple in-flight requests are dispatched by `request_id`.
  Older Extension builds without `request_id` fall back to FIFO matching.

## Envelope

### Request

```json
{
  "action": "<action_name>",
  "request_id": "<opaque-string-uuid>",
  "payload": { ... }
}
```

|Field|Type|Required|Notes|
|---|---|---|---|
|`action`|string|yes|One of the action names listed below.|
|`request_id`|string|no\*|Opaque correlation ID. \*Older Extension may omit; Keeper echoes empty.|
|`payload`|object|varies|Action-specific request body. May be omitted for actions with no inputs.|
|`deadline_unix_ms`|integer|no|Unix time in milliseconds after which the sender stops waiting for the answer (send time plus its timeout). Top level only, never inside `payload`. Honored from 0.0.62; earlier Keepers ignore it. See "Caller deadline".|
|`background`|boolean|no|`true` when no user action caused the frame (an alarm, a startup task, a periodic refresh). Top level only, never inside `payload`. Keeper raises no keyring unlock prompt for such a frame. Honored from 0.0.62; earlier Keepers ignore it. See "Background frames".|

**Background frames.** A sender sets `background: true` on a frame that no
user action caused. Only the JSON literal `true` at the top level counts; a
missing field, `false`, `null`, a string, a number or a value inside
`payload` leaves the frame an ordinary one, never refused for it. The mark
changes one thing: on Linux, when the login keyring is locked, Keeper does
not wait for an unlock for the frame, so it raises no unlock prompt and joins
none already shown, and answers `keyring_locked` without running the action
as soon as it has read the collection's state (a read bounded by the 5 s
Secret Service call deadline; see "Keyring unlock on Linux"). The actions
that touch no keyring item (`ping`, `group_session_close`) are the
exception: they run on a locked keyring, marked or not. A marked frame
whose own deadline has passed gets the caller-gone refusal like any other,
and one that meets a Secret Service that cannot be asked runs like any
other. With the keyring unlocked, and on
macOS and Windows, a marked frame runs exactly as an unmarked one. The mark
grants nothing: it can only take a prompt away, so a sender marks only what
the user is not waiting for. App routes carry no such mark.

**Caller deadline.** Keeper reads `deadline_unix_ms` once, when it reads the
frame, as a time on its own clock: the time left is the value minus Keeper's
wall clock, capped at 120 s, and is then compared monotonically, so a later
wall-clock step does not move it. Only a positive JSON integer counts; a
missing, `null`, zero, negative, fractional, exponent, string or out-of-range
value means no deadline and the frame is handled as without the field, never
refused for it. A frame that is admitted (gets its turn) at or after its
deadline is not run and changes no state; the answer is the caller-gone
refusal described under "Requests whose caller left". A proxy host does not
forward a frame whose deadline passed while it waited and answers `Keeper
owner request failed` (also for the credential sinks: the owner never got
it); a frame with time left is forwarded unchanged, field included. The
field only makes Keeper refuse earlier: it never lengthens the proxy wait,
a write deadline or a lease. A frame admitted just before its deadline runs
to its end.

### Response

```json
{
  "success": true,
  "request_id": "<echoed-from-request>",
  "data": { ... }
}
```

```json
{
  "success": false,
  "request_id": "<echoed-from-request>",
  "error": "<short reason, no secrets>",
  "error_code": "<coarse category — see Error codes>"
}
```

|Field|Type|Required|Notes|
|---|---|---|---|
|`success`|boolean|yes|`true` for success, `false` for any error.|
|`request_id`|string|no|Echo of request `request_id`. Empty when request omitted it.|
|`data`|object|varies|Present on success. Action-specific response body.|
|`error`|string|varies|Present on failure. Short, deterministic reason. **Must not include secret values.**|
|`error_code`|string|varies|Present on failure. Coarse category for Extension-side branching (see Error codes). `omitempty` — older Keeper builds may omit.|

### `server_key_version` (optional, many requests)

Several actions accept an optional `server_key_version` field on the request
payload. Every server signature check, and `getserverpubkey`, resolves the
key through the installed root-signed server key set (see "Server key
distribution"):

- No set installed (no `refresh_server_keys` has succeeded yet): `0`, omitted
  and `1` use the v1 slot that Keeper seeds from its built-in key at start
  when no set record exists and the slot is empty (checked and written under
  the keychain process lock; if the lock is not available within its
  timeout, start continues without seeding), with no validity window. A set
  record that cannot be read is not "no set": every check fails closed. The slot is not compared with the
  built-in key (an isolated E2E stack may hold its own v1 there). Any other
  version is `server public key version not found`.
- A set installed: `0` (or omitted) means the set's `active_version`; `>= 1`
  means that version. A version the set does not name is `server public key
  version not found`, even if an older slot is still stored. A version the
  set names is usable only while `not_before - 5 min <= now <= not_after +
  5 min` by the local clock; outside it the check fails with `server public
  key not valid at this time`. A stored slot that does not hash to the set's
  PEM SHA-256 fails closed (`server public key slot does not match the
  installed key set`); so does a set record that does not parse.
- The verify paths answer `crypto_failure` with the message prefixed
  `failed to get server public key: `. On `version not found` or `not valid at
  this time` the client (the Extension over Native Messaging, or the App
  through `/v1/server-keys/refresh`) refreshes server keys
  (`refresh_server_keys`) once and retries once.

Actions that accept it: `savesessioncode`, `signchallengetoken`, `recoverysign`, `recovery_session_open`,
`auth_recovery_prepare`, `dek_rewrap_with_old_key_to_self`,
`rotate_user_keypair_prepare`, `rotate_user_keypair_promote`, `mls_leaf_declare`,
`mls_leaf_promote`, `mls_key_package_generate`.

## Sensitive payload classification

Fields are classified according to their leakage cost. Treat the classification
as a contract:

|Class|Examples|Logging|
|---|---|---|
|`secret`|`password`, `passphrase`, a recovery key (RK24), raw DEK Base64 (`group_dek_b64`, `item_dek_raw_b64`), `plaintext_b64`, `room_name_plaintext_b64`, `wrap_key_b64`|Never log|
|`wrapped`|`wrapped_item_dek`, `encrypted_dek_b64`, `wrapped_keeper`, `wrapped_keeper_b64`, `encrypted_group_dek`, `wrapped_for_me_b64`, `wrapped_for_archive_b64`, `encrypted_for_other_b64`, `device_wrapped_dek_b64`, `password_wrapped_dek_b64`|Never log|
|`handle`|`group_handle`, `recovery_handle`, `entered_recovery_key_handle`, `src_group_handle`, `dst_group_handle` (32B random ID)|OK to log|
|`metadata`|`server_key_version`, `request_id`, `expires_at_ms`, `remaining_ms`, `version`, `payload_kind`, `wrapping_alg`, `wrapping_algs`, `proof_key_alg`, `signature_key_alg`|OK to log|
|`public material`|`publickey`, `recipient_public_key`, `my_public_key`, `other_public_key`, `new_public_key`, every `*encryption_public_key` and `*encryption_key_signature`, `iv_b64`, `ciphertext_b64` (already enc), `name_iv_b64` / `name_ciphertext_b64` (a sealed room name), `challenge_token`, `signature` (Base64 over public token), `fingerprint` / `old_fingerprint` / `new_fingerprint` (hash of a public key), `old_signature` / `new_signature` (statement signatures), `verifier_public_key` and `verifier_signature` of an operator recovery proof, `rotation_statements` (public keys + signatures over them), `signature_key` (raw Ed25519 leaf public key), `signature_key_fingerprint` (hash of it)|OK to log|
|`metadata`|`device_id`, `not_before`, `reason`, `not_after`, `count`|OK to log|
|`metadata`|`state`, `first_seen_at`, `last_seen_at`, `verified_at`, `pin_enforced`, `pin_state`, `pin_states`, `advanced`, `reset`, `owner_account_id`, `account_id`|OK to log, but never the whole pin list — the set of peers an account has observed is a social graph even though each fingerprint is harmless. `owner_account_id` is metadata by class, but the owner check logs neither the recorded id nor the rejected one: the recorded one is what a caller probing for the namespace would want back|
|`metadata`|`epoch`, `chain_index`, `generation`, `sender_leaf_index`, `content_type`, `client_message_id`, `removed_conversations`, `watermark_epoch`, `watermark_leaf_index`, `watermark_next_handshake`, `watermark_next_application`, `pending_removal_account_ids`|OK to log, but the conversation-state path deliberately logs none of them: it emits a stage name and an error code and nothing else. Chain counters carry no key material and have real diagnostic value, which is exactly why the line between diagnostics and state is drawn in code rather than left to judgement (ADR §4.3).|

Validation errors echo **field names only**, never the field's value
(see `internal/keystore/proto/validation.go`).

## Action catalog

Action names are the literal strings used in the `action` envelope field.
Implementation lives in `internal/keystore/handlers/`. The corresponding Go
types are in `internal/keystore/proto/`.

### Health

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`ping`|_empty_|`{ version, hash, path, chat_contract, chat_capabilities, group_capabilities, operator_capabilities, binary_replaced? }`|Liveness + version. `version`, `hash` and `path` describe the running process, read once at its start. `binary_replaced` (0.0.62) is sent, as `true`, only when the file the process was started from is no longer the one at `path`: it is missing, it is another file, or its size or modification time differ (nothing is hashed per ping; a process that could not read its own file at start never sends it). A host lives as long as its browser connection, so this is how a client learns that a newer Keeper was installed under a running one; the Extension then drops its port to start a new host. Every Chrome-launched host takes this record when it starts, before its role is chosen, so a proxy that later takes the address answers for the binary it runs. A proxying host forwards `ping`, so behind a proxy the answer is the owner's, and a client that drops its own port does not replace that owner: the per-user service and another browser's host stay until they are restarted. `group_capabilities` (0.0.58) lists `audit_only_v1` when this build opens audit-only Group DEK grants and serves the audit actions, and `decrypt_only_v1` when it opens decrypt-only grants and narrows legacy grants to them (see "Audit-only Group DEK versions"); the Extension reads it to ask a member to update Keeper before it tries an audit-only grant. `operator_capabilities` (unreleased) lists `recovery_proof_v1` when this build has the actions, all five steps and the command of "Operator recovery proof"; the App asks for an update only in the block that needs it. Used by Extension health check. `chat_contract` (integer, 5 for the wave 5 chat contract) and `chat_capabilities` (strings: `permit.v5`, `roles.v1`, `statements.v1`, `handover.v1`, `recovery.v1`, `sync_block.v1`, `safety_number.v1`, `removed_accounts.v1`, `app_session_fence.v1` (session-bound App chat admission), `app_runtime.v1` (chat runtime lease and the App's `/v1/chat/*` routes)) name the chat request contract this build speaks. Two builds can report the same version string, and the MLS actions drop unknown request fields, so a caller states the contract range it supports and the capabilities it requires, and refuses a build outside that range (older or newer) or missing one. They are a compatibility signal only: they prove nothing, and every request is validated and every signature verified on its own.|

The current production backend is macOS Cocoa. Keeper exposes no approval or
confirmation action and has no recovery-key UI. The App generates, displays and
collects the RK24; the composite auth actions take it as a request-only field
and return only encrypted or public material, never RK24 text.

### Device key (per-device wrap layer)

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`device_key_status`|_empty_|`{ present }`|Whether a deviceKey is stored (0.0.57). Returns no key material. A stored value that is not Base64 of 32 bytes is `storage_failure`, not `present: false`.|
|`device_key_ensure`|_empty_|`{ created }`|Generate a CSPRNG 32B deviceKey inside Keeper and store it in the deviceKey slot, only when none is stored (0.0.57). `created` is `false` when one already was; repeating the call changes nothing. The check and the write run under the keychain process lock, so concurrent callers in one or several Keeper processes store one key. A malformed stored value is refused with `storage_failure` and left in place. Returns no key material.|
|`deletedevicekey`|_empty_|_empty_|Remove deviceKey from Keychain (account reset).|
|`reset_device_identity`|_empty_|`{ cleared }`|Local self-recovery: wipe this device's account-scoped key material — the active and pending account keys, signing and encryption (`keeper_*` and `pending_keeper_*`, see "An account's two keys"), `session_code`, `device_key`, the MLS leaf signature key, active and pending (`mls_leaf_signature_key`, 0.0.43; `mls_leaf_signature_key_pending`, 0.0.45; both cleared under the leaf lock, so a reset never interleaves with a declare or promote in another process), the device id and the account binding (`device_id`, `account_binding`, 0.0.58) — plus every owner's chat state (the sealed files, the anchors, and the seal keys), so the user can re-enroll after a server-side account/DB reset. `cleared` = names of slots actually removed (idempotent: `[]` when nothing was present). `server_public_key` is preserved (account-independent trust anchor), and so are the `account-key-generation:` records (hashes of public keys, see "An account's two keys"). Returns no key material. It also clears the pending signup input, the pending recovery account keys, the pending personal key bundle, the pending signup personal DEK and the device-wrapped personal DEK. **Authority.** No input, so nothing binds it to an account, a binding generation, a pending leaf or a server decision; it needs no online decision, no lease and no pairing proof beyond the channel. It is not App-only: any Native Messaging frame runs it (the Extension, a standalone stdio host, or a frame a Native host proxies to the App-service owner), and as a revoking action it revokes the chat runtime epoch (`reset`) before the handler runs, whoever holds the lease. No App Local RPC route names it and it is not on the MCP surface. Everything `mls_leaf_abort` or `mls_leaf_status` could change or read is a subset of what it removes.|
|`device_id_ensure`|`candidate_device_id?` (lowercase non-nil UUID)|`{ device_id, source }`|(0.0.58) This machine's device id, the `X-Device-ID` the App and the Extension both send once they adopt it. The first call chooses it, in this order, and stores it in the `device_id` slot: an id already stored (`source: "stored"`); the `device_id` of the active, else the pending, MLS leaf record (`"leaf"`), so a leaf never has to move; `candidate_device_id` (`"candidate"`), the id the caller already used; a new random UUID (`"generated"`). Every later call answers the stored id whatever it sends; no action changes it, and only `reset_device_identity` clears it. The read, the choice and the write run under the keychain process lock, so concurrent callers in one or several Keeper processes store one id. A leaf record that cannot be read, or a stored id that is not a lowercase UUID, is `storage_failure` and nothing is written. A `candidate_device_id` that is not a lowercase UUID is `validation_error`. Not secret; nothing here signs with it.|
|`account_binding_set`|`account_id` (lowercase UUID), `alias` (3..32 of `a-z 0-9 . _ -`, starting with a letter), `renew?` (bool)|`{ changed, generation, chat_state_generation? }`|(0.0.58) App only (a Native Messaging frame is refused). Before a fenced chat login, records which account the App signed in to on this device, in the `account_binding` slot, for the Extension to sign itself in with. The App calls it after a sign-in, signup or recovery once `/account/me`'s `public_key` matches this Keeper's active key. Needs an active account key (`not_found` otherwise). A record that already holds the same account and alias and is not signed out is left alone (`changed: false`) unless `renew` is true; so is a `signed_out` record when `renew` is not set, whatever it names. Anything else is replaced with the next `generation` and `signed_out: false`. A restored session therefore never clears the mark `device_signout` or `account_binding_signout` left (a restore that read the account just before the sign-out would otherwise undo it); only a sign-in, signup or recovery does. The App sends `renew: true` when it has just opened a session (sign-in, signup, recovery) and omits it when it restores one: a recovery rotates the account key and a sign-in re-registers a revoked device without changing the account or alias, and the Extension, which retries a refused sign-in only once `generation` moves, must see either. Once a chat login is committed or committing, the commit of a chat login is what moves the binding, and this action is refused `chat_session_superseded` whatever it names and with or without `renew` (a Keeper before this code answered that refusal `storage_failure`); nothing is written. A hint, not an identity: a sign-in is judged by the server's answer and the active account key, never by this record.|
|`device_account_status`|_empty_|`{ device_id?, account_id?, alias?, generation, account_key_fingerprint?, device_master_present, signed_out, conditional_chat_purge, chat_state_generation? }`|(0.0.58) Read-only. `device_id` is absent until `device_id_ensure` ran; `account_id` / `alias` until the App wrote a binding. `generation` moves on every binding change, `device_signout`, `account_binding_signout` and `renew` included, so polling it sees any change. `account_key_fingerprint` is lowercase hex SHA-256 of the active account public key PEM (the formula of `account_key_fingerprint` elsewhere). `device_master_present` is true only when both the device-wrapped personal DEK and the device key that opens it are stored. Returns no key material. A malformed binding or device id is `storage_failure`.|
|`device_signout`|_empty_|`{ device_master_removed, closed_group_sessions, generation }`|(0.0.58) The Keeper half of "sign out on this device". Deletes the device master (`personal_device_wrapped_dek`) and marks the binding `signed_out` (creating a record that is only signed out when there is none) in one hold of the keychain process lock. Before that write it closes every group session handle this process holds and drops the pending challenges bound to them, so the handles are closed also when the write fails and the action answers an error (`closed_group_sessions` is reported only on success). A `device_signout` refused for the keyring before the action runs (`keyring_locked`, or the caller-gone answer of a caller that left during the unlock wait) closes the handles and drops their challenges too, with no keyring item touched; the sign-out itself did not happen, and the refusal says so. The account key, the device key, the request-signing key, the MLS leaf and the pins stay, so the App's next password sign-in restores the device master without a recovery key; `reset_device_identity` is the full wipe. Idempotent. Not gated by the chat runtime lease: it erases no chat state.|
|`account_binding_signout`|_empty_|`{ changed, generation }`|(0.0.58) App only (a Native Messaging frame is refused). The Keeper half of "log out of all devices" on the device that ran it. Marks only the binding `signed_out` with the next `generation` (creating a record that is only signed out when there is none), under the keychain process lock. Unlike `device_signout` it keeps the device master and closes no group session handle; the account key, the device key, the request-signing key, the MLS leaf, the pins and every DEK stay. The Extension does not sign itself in while the binding says `signed_out`, and the App's next sign-in (`account_binding_set` with `renew: true`) clears it. A binding already signed out is left as it is (`changed: false`). A malformed binding is `storage_failure` and is not replaced. Returns no key material. Not gated by the chat runtime lease.|
|`chat_login_end`|`account_id` (lowercase UUID), `generation` (16-byte Base64URL)|`{ settled: true }`|App only (a Native Messaging frame is refused), on `/v1/account/chat-session/end`. The Keeper half of a normal App logout (lv75). Under the keychain process lock, when `generation` is the current chat login generation and `account_id` its account, the chat login state records that generation ended. From then on chat admission and lease claims under it are refused `chat_session_binding_required`, a lease granted before included, until the next sign-in commits a new generation, which clears the mark. Status keeps reporting the ended generation, and the next sign-in prepares on it as its predecessor. An end naming another account or generation, an older one included, writes nothing and still answers `settled: true`, so a late or repeated end never touches a later sign-in. While a chat login is committing it is refused `chat_session_superseded` and writes nothing; a storage failure is `storage_failure`. Either way the App retries with the same account and generation. The account binding, and with it the Extension's sign-in, is not written. It ends no permit the server already issued: a permit is refused here only because every action that takes one needs chat admission.|
|`rotate_device_key`|`device_wrapped_dek_b64?`|`{ device_wrapped_dek_b64 }`|One-shot rotation. Request carries the **current** wrap; response carries the **new** wrap. raw 32B DEK never leaves Keeper memory. (0.0.58) Empty `device_wrapped_dek_b64` rotates the wrap in the `personal_device_wrapped_dek` slot: no slot → `not_found`, an unreadable slot → `storage_failure`. Either way the new wrap is written to the slot with the new device key.|

#### Device key actions: raw key no longer crosses IPC

`getdevicekey` and `savedevicekey` moved the raw deviceKey across the IPC
boundary. They were deprecated in 0.0.57 and removed in 0.0.58, once the
extension's minimum Keeper version reached 0.0.57; a caller that still sends
either gets `error_code: "unsupported"`. No action returns or accepts the raw
deviceKey now.

### Session code

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`savesessioncode`|`encrypted_session_code`, `signature`, `server_key_version?`|`{ session_code, promoted }`|App only (a Native Messaging frame is refused). Verify server signature on `encrypted_session_code`, then open it with the **encryption** key of the staged recovery, of the pending slot (a signup or a key rotation), or of the active slot, in that order. The server encrypts the session code to the encryption key it accepted, so whichever slot opens it is promoted, signing and encryption key together (see "An account's two keys"), and every other pending slot is left alone; a key no local slot holds is `crypto_failure` with nothing written. Promoting a rotation or a recovery also makes its staged Key Transparency event known. The whole decision runs under the keychain process lock, and a repeated save changes nothing further. `promoted` names the slot the session code opened with: `recovery` or `signup` when this save made that staged slot active (`signup` also for a rotation's pending keys), `active` when the key was already active (a login, or a repeated save). Persist and echo plaintext `session_code`; the App route answers `{ stored, promoted }` only.|

### Identity / signup / login

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`signaliaswithtimestamp`|`alias`|`{ signature, timestamp }`|Login challenge signing. Keeper produces `timestamp` (Unix seconds) and signs `alias‖timestamp` with the active signing key. `not_found` when there is no active signing key, and also while a promotion is unfinished: the client then signs in with the staged keys (`auth_login_pending_sign_alias`), and that sign-in finishes it.|
|`auth_signup_prepare`|`alias`, `password`, `recovery_key`|`{ account_id, enrollment_signature, password_wrapped_dek_b64, device_wrapped_dek_b64, recovery_auth_seed, recovery_wrapped_keeper, recovery_key_version, signature, publickey, encryption_public_key, encryption_key_signature, encryption_key_alg }`|App only (a Native Messaging frame is refused). App-first signup composite. The App supplies the password and newly generated RK24 as request-only fields. Keeper creates the account UUID, signs `dragpass.keyenrollment|1|<account_id>|<public_key_fingerprint>` with the staged signing key, creates both DEK wraps and the account's signing and encryption keys, and returns only encrypted or public material. `signature` is over `alias`; `encryption_key_signature` vouches for `encryption_public_key` (see "An account's two keys"). While a signup keypair is staged (no active key, pending slots set) it refuses with `signup_pending` and writes nothing, unless the request is an idempotent retry: the staged key carries a PBKDF2 hash (password-wrap cost) of the length-prefixed prepare input (alias, account ID, normalised RK24, password) bound to its public key fingerprint, and only a request whose input hashes to it is answered, for the same staged keys and DEK, without writing. The Native Messaging `request_id` plays no part.|
|`auth_signup_abort`|`publickey`|`{ discarded }`|App only (a Native Messaging frame is refused). After the server refused a signup, drops the staged signup keys, their pending DEK and the input record, only when the staged signing public key is `publickey` and the device has no active key (on a registered device the pending slots belong to a key rotation). Idempotent.|
|`auth_recovery_reissue_prepare`|`alias`, `recovery_key`|`{ recovery_auth_seed, recovery_wrapped_keeper, recovery_key_version, key_proof_signature }`|App only (a Native Messaging frame is refused). Derives replacement recovery material from a request-only RK24 and wraps both active private keys as a new recovery bundle. The response contains only server-storable material. `key_proof_signature` is an RSA-PSS signature, by the signing key that was wrapped, over `dragpass.recoverykeyreissue\|1\|<recovery_key_version>\|<hex sha256(recovery_auth_seed)>\|<hex sha256(recovery_wrapped_keeper)>`; ariadne stores the replacement recovery material (an Argon2id hash of `recovery_auth_seed` and `recovery_wrapped_keeper`; never the RK24) only if the signature verifies against the account's current public key (0.0.58). Refused with `account_key_staged` while a recovery is staged (the active key may no longer be the account key, and the server would store the wrong private key under the new RK24) and while a signup is staged with no active key: signing in promotes the staged key first. Refused with `account_key_rotation_pending` while a rotation's pending key is stored next to the active key (0.0.58): the server may already hold the pending key, so the App resumes or drops the rotation first.|
|`signchallengetoken`|`challenge_token`, `signature`, `server_key_version?`|`{ signature }`|Re-auth challenge. Verifies server signature on `challenge_token`, which must be an opaque token or a server request of a listed domain (the forms in "Challenges" under "An account's two keys"), then signs with the active signing key. `account_key_rotation_pending` or `account_key_staged` while a promotion is unfinished.|
|`getpublickey`|_empty_|`{ publickey }`|Read the active signing public key from Keychain: the account's identity.|
|`getserverpubkey`|_empty_|`{ publickey }`|The server public key PEM that version 0 resolves to now (see `server_key_version`): the installed set's active key, or the v1 slot before a set is installed. `not_found` when no key resolves, `crypto_failure` when the active key is outside its window or its slot does not match the set, `storage_failure` when the set record does not parse.|

### Per-device request signing (Phase 18)

An Ed25519 keypair in a separate namespace. Never mix with the identity
keys (RSA, signup/login/recovery paths). This key is not used for
Group DEK unwrap / login challenge / recovery — it is dedicated to signing
general API requests.

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`request_key_generate`|`force_rotate?` (ignored until P4)|`{ publickey, fingerprint }`|Generate a new Ed25519 keypair if no active key exists. If one already exists, idempotently return only the metadata. The check reads the public key: when that read fails the answer is `storage_failure` and nothing is created, since a new key would replace the one the server knows this device by.|
|`request_key_status`|_empty_|`{ has_active, publickey?, fingerprint? }`|Whether an active key exists + the public key. Before enroll, has_active=false. It reads the public key only: when that read fails the answer is `storage_failure`, not `has_active: false`.|
|`sign_request`|`canonical_request`|`{ signature, publickey, fingerprint }`|Sign the canonical request string (metadata only, no plaintext payload) with the active key. (0.0.58) Only a `dp-req-v1` canonical of exactly ten LF-separated fields is signed, whatever the device id slot holds, so no other signing domain (`dp-app-refresh-v1` below) can be obtained through this action; anything else is `validation_error` with no signature. Once the `device_id` slot holds an id (`device_id_ensure`), the last field (the device id) must also equal it, so no caller gets a request signed as another device. A stored id that is not a lowercase UUID is `storage_failure`. With no stored id, any device field is signed as before. `/v1/request-signature` runs this action and gets the same check. No active key is `not_found`; only an absent key is. A request key that cannot be read, or a private key stored without its public key, is `storage_failure` and nothing is signed. A client may send a request unsigned on `not_found`, `unsupported` and `validation_error` (Keeper's word that it will not sign this request). Every other outcome is no verdict (`storage_failure`, `keyring_locked`, `internal_error`, which is also the code of the caller-gone refusal, or no answer), and a client must not send a session refresh then.|
|`sign_app_session_refresh`|`origin`, `timestamp`, `nonce`, `body_sha256`, `app_binding`, `device_id`|`{ signature, publickey, fingerprint }`|(0.0.58) App only (a Native Messaging frame is refused). Sign the App's cookie session refresh (`POST /api/v1/auth/app-session`) with the active request key. Keeper builds the `dp-app-refresh-v1` canonical below from the fields itself; it never signs caller-supplied bytes. Every field is validated (see the canonical) and an invalid one is `validation_error`. The device id rule is `sign_request`'s: once the `device_id` slot holds an id, `device_id` must equal it (`validation_error` otherwise, `storage_failure` for a malformed stored id). No active key is `not_found`; a request key that cannot be read is `storage_failure`, as for `sign_request`. The Local RPC route `/v1/app-session-refresh-signature` runs it with `origin` set to the paired session's origin; a Native Messaging frame would name its own origin, so it is refused.|
|`rotate_request_key_prepare`|`challenge_token`|`{ new_public_key, old_signature, new_signature, old_key_id }`|Require a canonical lowercase UUIDv4 challenge before generating a new pending Ed25519 keypair. Sign the challenge with the active and pending keys. An active key whose private or public half cannot be read, or whose public half is absent, is `storage_failure` and no pending key is staged.|
|`rotate_request_key_promote`|_empty_|`{ promoted, active_public_key, fingerprint }`|Promote pending → active, discard OLD. Called immediately after the server rotation complete 200 response. No pending key is `validation_error`; a pending key that cannot be read, or a pending private key without its public key, is `storage_failure`, and nothing changes in any of these.|
|`rotate_request_key_abort`|_empty_|`{ aborted }`|Force-discard the pending slot. Idempotent (aborted=false if neither exists). A pending item that cannot be read is deleted all the same. A delete that fails is `storage_failure`; the private item may then be gone with the public one left, and a second call finishes it.|

`canonical_request` is the LF-separated 10-field string from the dp-req-v1
spec. It must
never contain plaintext payload / tokens / secrets themselves — the handler
does not inspect the input, so this is the caller's responsibility.

#### `dp-app-refresh-v1` — the App's cookie session refresh

The App's refresh token is an HttpOnly cookie the App cannot read, so its
refresh cannot be signed as `dp-req-v1`, which binds the token id. This
canonical binds the cookie session through the CSRF value both of its tokens
are bound to instead, and is its own signing domain: its first field differs
from `dp-req-v1`, it has nine fields, and `sign_request` refuses it. ariadne
verifies it on `POST /api/v1/auth/app-session` with the same headers as
`dp-req-v1` (`X-Device-ID`, `X-DragPass-Request-Timestamp`,
`X-DragPass-Request-Nonce`, `X-DragPass-Request-Signature: v1=<base64>`,
`X-DragPass-Request-Key-ID`) and the same nonce store.

Nine fields joined with LF (`\n`), no trailing newline:

|#|Field|Value|
|---|---|---|
|1|version|`dp-app-refresh-v1`|
|2|method|`POST`|
|3|path|`/api/v1/auth/app-session`|
|4|origin|The request's `Origin`, `scheme://host[:port]` exactly as the browser sends it (http or https, no path, query, fragment or user info). Always the paired Local RPC session's origin: the action is App-only.|
|5|timestamp|Unix seconds, decimal, no leading zeros. Local RPC signs only within 60 s of Keeper's clock; ariadne allows its device signature skew window.|
|6|nonce|Base64url without padding of at least 16 random bytes, at most 128 characters; signed once per Local RPC session and accepted once per (account, device) by ariadne.|
|7|body_sha256|Lowercase hex SHA-256 of the exact request body bytes (the App sends `{}`).|
|8|app_binding|`base64url_nopad(SHA-256("dragpass-app-session-v1\n" + csrf))`, where `csrf` is the double-submitted `X-DragPass-CSRF` value: the `app_binding` claim of the cookie session's tokens.|
|9|device_id|The `X-Device-ID` value.|

The refresh token id and the account id are not in it: the App cannot read
the former, and ariadne takes both from the refresh cookie's claims and looks
the key up for that account and device.

Golden vector, shared with ariadne and dragpass tests (public test values):
the Ed25519 seed is the bytes `0x00..0x1f`, `origin`
`https://app.dragpass.io`, `timestamp` `1789000000`, `nonce`
`AAECAwQFBgcICQoLDA0ODw`, `body_sha256` of `{}`
(`44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a`),
`app_binding` for the CSRF value `golden-csrf`
(`-B5iTp-AXzAzRyRT3PzNPt9ukdY5HYIabH8Lc3Gyquk`), `device_id`
`33333333-3333-4333-8333-333333333333`. The canonical is

```
dp-app-refresh-v1
POST
/api/v1/auth/app-session
https://app.dragpass.io
1789000000
AAECAwQFBgcICQoLDA0ODw
44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a
-B5iTp-AXzAzRyRT3PzNPt9ukdY5HYIabH8Lc3Gyquk
33333333-3333-4333-8333-333333333333
```

and its signature (standard Base64) is
`14/swCe0gB4eM76jfKkOgRSymss546NNIypb9ttCVUWA6fGth3lZUbKLTojMtRrC48Da4PmJ5J35qU87f1BlBw==`.

### Per-org Archive / Recovery keypair

A break-glass recovery keypair (RSA-2048) held on the org owner's device in a
dedicated Keychain slot (`org_archive_private_key` / `org_archive_public_key`),
completely separate from the account identity keypair and the request-signing
key. It is used only to additionally wrap OLD Group DEKs during rotation (an
`org_owner_archive` grant, defense-in-depth) — never for identity / login /
recovery / request signing. The private key never leaves its slot.

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`archive_key_generate`|`org_id?` (0.0.60, lowercase UUID, App only)|`{ publickey, fingerprint, scope? }`|Generate an RSA archive keypair if no active key exists. If one already exists, idempotently return only its metadata. `publickey` is a PEM string; `fingerprint` is `hex(sha256(publickey PEM))`. Without `org_id` this is the device-wide slot (`org_archive_private_key`), as before, and `scope` is absent; the Extension calls it this way over Native Messaging. (0.0.60) With `org_id` it reads and writes only the org's own slots (`org_archive_*:<org_id>`) and answers `scope: "org"`. The call holds the archive slot mutex (shared with split, finalize and rotation); the key pair is generated outside the keychain process lock, and the state re-check and the writes run inside it, so two calls for one org never interleave, in one process or across processes, and another process never waits on the lock for an RSA generation. States: public and private present, the existing key is returned unchanged, never replaced; a staged rotation for the org, `archive_key_rotation_pending`; a reconfiguration journal or staged reconfiguration key for the org (lv90), `archive_reconfiguration_pending`; a private key without its public key, `archive_key_slot_incomplete`; a public key without its private key (a quorum split finalized), `archive_key_private_absent`; none, a new pair is written, and a failed public write removes the private half again. Each refusal writes nothing. Another org's slot and the device-wide slot are never read or written. A Native Messaging frame that carries `org_id` is refused with `chat_app_caller_required` before the handler; a Keeper before 0.0.60 ignored `org_id` on Native Messaging (device-wide key) and refused it on the App route (unknown field, HTTP 400). The App creates and enables org archive keys with `org_id`, so a new org starts on its own key, the only kind `archive_key_split` accepts.|
|`archive_key_status`|`org_id?` (0.0.58, lowercase UUID)|`{ has_active, publickey?, fingerprint?, scope?, staging_fingerprint? }`|App only (a Native Messaging frame is refused). Whether an active archive key exists + the public key. Before enable, has_active=false. (0.0.58) With `org_id` it reports the org's own slot when there is one, else the device-wide slot; `scope` says which (`"org"` / `"device"`). `staging_fingerprint` is the stage a commit would promote (the org's own, else the device-wide one), absent when there is none. An older Keeper ignores `org_id` and never sends `scope`.|
|`archive_unwrap_and_rewrap`|`org_id`, `grant_context`, `wrapped_for_archive_b64`, `wrapping_alg`, `recipient_public_key`, `recipient_encryption_public_key` and `recipient_encryption_key_signature` (with `recipient_account_id` only), `owner_account_id`, exactly one target selector (`recipient_account_id`, `archive_recipient_account_id`, or `to_staged_archive_key: true`), `decision`, `rotation_statements?`, `enrollment_evidence?`, `encryption_key_evidence?` (with `recipient_account_id` only)|`{ encrypted_for_other_b64, wrapping_alg }`|App only (a Native Messaging frame is refused). Break-glass re-grant composite. The request must first be recorded by `group_rewrap_prepare` with `archive` and `source_kind: stored_archive`; the target selector fixes the operation: `recipient_account_id` is `archive_member_regrant` (a member's registered key), `archive_recipient_account_id` is `archive_handoff` (the new owner's registered account archive key), and `to_staged_archive_key` is `archive_rotation` (this Keeper's staged archive key, which must still be the staged key when the action runs). A server-signed decision for that exact prepared request, operation, source grant, grant context, recipient fingerprint, live account binding, device and login is verified and consumed once before any peer pin, archive-key read or unwrap. A missing, invalid, expired, replayed or mismatched decision returns `not_found` with no output and no keychain change; a decision for one operation never authorizes another. The decision expiry and the challenge deadline are checked again before output. After authorization, a member recipient is judged by the peer key pin exactly as on `dek_rewrap_for_member`, before the archive key is touched, and its signing key has to vouch for the encryption key the grant is wrapped to; when KT is configured, a first pin also requires a witnessed account-key enrollment matching the account and recipient key, and the encryption key its own log proof (see "The encryption key's log proof"). A refusal returns no wrap. Unwrap an OLD Group DEK wrapped to the archive public key (`org_owner_archive` grant) with the archive private key → RSA-OAEP re-wrap to a target member's encryption key, or to the archive key named by the other two selectors. raw Group DEK lives only in Keeper memory (memguard); the response carries only the new wrap. Unwrap tries the org slot first and falls back to the **account archive slot** on decrypt failure, a label that is not the slot key's included — after an ownership handoff, grants are wrapped to the new owner's account directory key. Both slots empty → `not_found`. Same raw-free pattern as `dek_rewrap_for_member`. (0.0.58) Optional `org_id` puts the org's own archive slot before the device-wide one, so grants re-wrapped by an org-scoped rotation still open.|
|`archive_key_rotate_begin`|`org_id?` (0.0.58)|`{ publickey, fingerprint, scope? }`|App only (a Native Messaging frame is refused). Same-device rotation, step 1. Generate a NEW archive keypair into the **staging** slot (`org_archive_private_key_staging`) and return its public key + fingerprint. The **active** slot is left untouched, so `archive_unwrap_and_rewrap` keeps unwrapping with the OLD active key until commit — the caller re-wraps every existing grant to this new `publickey` first. `archive_key_generate` is idempotent and can't do this on the same device. Any abandoned staging is wiped and replaced. No active key present → `validation_error` (first-time enable is `archive_key_generate`, not a rotation). (0.0.58) With `org_id` the stage is the org's own (`org_archive_private_key_staging:<org_id>`), only that stage is wiped, and the active key it needs is the org's own or else the device-wide one; `scope` is `"org"`. The device-wide stage is never touched by an org-scoped begin: it may belong to another org's rotation whose outcome is unknown.|
|`archive_key_rotate_commit`|`org_id?`, `expected_fingerprint?` (0.0.58)|`{ fingerprint, scope? }`|App only (a Native Messaging frame is refused). Same-device rotation, step 2. Promote the staged keypair to the active slot; the Save over the active private-key slot replaces (wipes) the old active private key at rest. Clears the staging slot. Returns the promoted (now active) key `fingerprint`. No staging present → `not_found`. (0.0.58) With `org_id` the stage is the org's own, else the device-wide one (a rotation an older Keeper began), and it is promoted to the org's own active slot (`org_archive_private_key:<org_id>`, `scope: "org"`); the device-wide active key is never replaced by an org-scoped commit, since other orgs on this device may still have grants wrapped to it. `expected_fingerprint` (lowercase hex SHA-256 of the staged PEM, the value begin returned) must match the stage found, or nothing changes and the answer is `validation_error`; a client resuming a rotation sends it.|
|`archive_key_rotate_abort`|`org_id?` (0.0.58)|`{ aborted }`|App only (a Native Messaging frame is refused). Discard the staging slot without touching the active key. `aborted=true` when a staged key was cleared, `false` when there was none (no-op success). Cleanup for a rotation that was never committed. (0.0.58) With `org_id` only the org's own stage is discarded; the device-wide stage is left, since which org it belongs to is unknown.|

#### Per-account Archive / Recovery receiving keypair

A second, independent archive keypair in its own slots
(`account_archive_private_key` / `account_archive_public_key`). Its public
half is what the account publishes to the server account directory
(`account_archive_keys`) so the account can RECEIVE material wrapped to it:
ownership-handoff re-wrapped grants and archive quorum Shamir shares. It is
deliberately not the org archive keypair — `archive_key_split` prepares shares while retaining the org
private key until authenticated finalization, and the account receiving key must survive
that wipe. Kept as separate actions (rather than a slot parameter on
`archive_key_*`) because the two keys have different lifecycles.

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`account_archive_key_generate`|_empty_|`{ publickey, fingerprint }`|App only (a Native Messaging frame is refused). Generate an RSA account archive keypair if none exists; idempotently return only its metadata otherwise. Same contract as `archive_key_generate`, against the account slot.|

#### Archive-key admin quorum (Shamir N-of-M break-glass)

An alternative custody where the archive private key is Shamir-split across M
admin devices instead of held whole on the owner's device. A split runs only
under a server-signed split decision and retains the original private key in
Keeper protected storage. Keeper deletes the original only when a server-signed
finalization receipt matches its split journal and current key; after that the
whole private key exists nowhere at rest, only as shares. Break-glass then
requires N of M admins to approve within a coordinator-run recovery session.
See "Archive split authorization, share-open proof and finalization" for the
signed formats.

A Shamir share of the archive private-key PEM (~1.7 KB) exceeds the RSA-OAEP
plaintext limit, so every wrapped share is a **hybrid envelope**: `wrapped_key`
is `Base64( RSA-OAEP( 32-byte AES key ) )`, `ciphertext` is
`Base64( IV(12) || AES-256-GCM(share) )` and `wrapping_alg` is the label of
that construction, `rsa-oaep-sha256-2048-aes-256-gcm` (see "Wrap labels"). The share's Shamir x-coordinate is
embedded (authenticated) inside the ciphertext, so a reconstruction cannot be
fed a wrong index. Shamir is an in-repo GF(2^8) implementation (no external
dependency).

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`archive_split_prepare`|`request` (the exact `archive_key_split` request before adding either signed decision field), `token_id`, `session_issued_at_nanos` (decimal string)|`{ challenge, request_digest }`|App only. Records a process-local, one-use challenge for ten seconds bound to the current account binding generation, device, login token, organization, operation and split request digest. `request.account_id` must equal the bound account. Reads no private key. Any refusal is `archive_split_authority_required`.|
|`archive_key_split`|`operation_id`, `account_id`, `org_id`, `threshold_n`, `recipient_public_keys[]` (at most 32), `recipient_account_ids[]` (same order, distinct), `config_digest`, optional `kind`, either `decision` (activation) or `reconfiguration_decision` (reconfiguration)|`{ key_fingerprint, shares: [{ share_index, wrapped_key, ciphertext, wrapping_alg, recipient_fingerprint, proof_public_key, proof_key_alg }] }`|App only. Requires the prepared challenge and a server-signed `archive_split` decision for this exact request. For activation (omitted `kind` or `kind=activation`), Keeper checks the PEM and SPKI fingerprints in the v1 `decision` against the organization's active public key. Activation requires the organization's own key slot. An organization using the device-wide fallback must rotate to its own key first, since other organizations may depend on that fallback. For `kind=reconfiguration`, Keeper matches the v2 `reconfiguration_decision` to the prepared request and the registered staged target, and splits only the staged key. A decision for the wrong kind or both decision fields together returns `archive_split_authority_required`. See [Archive split authorization](#archive-split-authorization-share-open-proof-and-finalization) for the signed fields. On success Keeper splits the key, wraps each share to its recipient, derives each share's proof public key (`proof_key_alg` is its label, `ed25519`), and records the split journal described under "Split journal storage": a manifest with the operation, request digest, key fingerprint, decision binding (org, requester, config digest, SPKI fingerprint, split request digest) and shares digest, and the result in size-bounded parts. The original private key is kept. A retry of the same operation and request under a fresh decision returns the journaled result; a different request, binding or key returns `not_found`, as does a retry once finalization started, a record whose parts do not match its manifest, a record with a share that has no label, and a record in the single-item form of unreleased development builds. A failed journal write returns `storage_failure`. Output is withheld if the decision expires during the call.|
|`archive_split_status`|`org_id`, optional `kind`|`{ state, operation_id?, kind?, fingerprint?, login_generation? }`|App only. `state` is `none`, `prepared`, `deleting` or `cleanup_pending` for the org's active archive slot; an interrupted split write (a manifest in state `writing`) is `none`. Reads public slots and the journal manifest only, under the keychain process lock. With `kind=reconfiguration`, only the locally bound owner on the originating device can read the operation ID and PEM fingerprint plus the current `login_generation` of an owned stage (`key_staged` or `cleanup_pending`). A lookup that finds neither a journal nor a public key returns `none`. Reconfiguration refusals: no usable account binding or device ID, `archive_session_login_unavailable`; a staged public key without a stage journal, `archive_key_slot_incomplete`; a stage journal of another account, device or organization, a closed one, or one whose staged public key does not match it, `not_found`; a keychain read failure or an unavailable archive slot lock, `storage_failure`.|
|`archive_split_finalize`|`org_id`, `receipt` (finalization receipt)|`{ state: "finalized", operation_id }`|App only. Acts only on the org-scoped slot; a device-wide fallback slot is refused with `not_found` and nothing is deleted. Deletes the original archive private key only when the signed receipt names the journaled operation, organization, config digest, archive key SPKI fingerprint and shares digest, and the org's current public key is still the journaled one. Otherwise `not_found` and nothing changes, so a receipt for an older operation or a key rotated since the split never deletes the newer key. The journal manifest is marked `deleting`, the private slot is deleted, then the journal parts and manifest. A failed deletion keeps what was not deleted, marks the manifest `cleanup_pending` and returns `archive_split_cleanup_pending`; a retry with the same receipt repeats the deletion. The split journal mutex and the keychain process lock are held from the journal read through deletion, so concurrent calls delete once. The public slot is kept. After completion there is no journal and a repeated call is `not_found`; `archive_split_status` then reports `none`. For a reconfiguration, the v2 finalization receipt binds kind, operation, organization, source and target SPKI fingerprints, source configuration, new configuration, committed shares, committed grants, finalization time and signer version. Keeper matches the staged split journal and its local active public key, refuses an active private key, promotes only the staged public key and removes the temporary keypair and journals. A durable finalization record lets the same receipt resume incomplete publication or cleanup. A completed replay leaves later operations untouched. When this device holds no active public key for the org (the legacy configuration was activated on another device), the staged public key is published without a local source comparison; the source is then bound only by the signed split decision recorded in the split journal and the signed receipt. Only the org-scoped active private slot is checked for a remaining private key.|
|`archive_split_abandon`|`org_id` and either `receipt` or the confirmed unregistered closure described below|`{ state: "none", operation_id }`|App only. Acts only on the org-scoped slot (`not_found` for a device-wide fallback slot, nothing deleted). For activation, drops a `prepared` journal, or one whose split write was interrupted, when the signed closure receipt (`cancelled`, `expired` or `invalidated`) names its operation, organization and archive key SPKI fingerprint. The archive private key is kept. A journal deletion that does not complete returns `storage_failure`; the same receipt resumes it. A journal whose deletion started is never abandoned (`not_found`). For reconfiguration the v2 closure signature binds the operation, organization, status, target SPKI and source configuration digest. Keeper compares the staged public key and stage journal, and the signed split binding when a prepared split journal exists. It removes only this target and its journals. A partial deletion returns `archive_split_cleanup_pending`; the same closure resumes cleanup, and staging is refused until cleanup finishes. A per-operation record of the public closure facts persists after cleanup so a late stage cannot recreate the closed operation. Another operation can stage normally.|
|`archive_share_proof_prepare`|`request` (the exact `archive_share_open_proof` request without `decision`), `token_id`, `session_issued_at_nanos` (decimal string)|`{ challenge, request_digest }`|App only. Records a one-use ten-second challenge bound to binding generation, device, login token, organization, operation, share index and proof request digest, in a store separate from split and share-rewrap challenges. Reads no private key.|
|`archive_share_open_proof`|`account_id`, `org_id`, `operation_id`, `config_digest`, `share_index`, `wrapped_key`, `ciphertext`, `wrapping_alg`, `proof_public_key`, `proof_key_alg`, `decision`|`{ signature }`|App only. Verifies the prepared challenge and the signed share-open proof decision, the live binding and device before reading the account archive private key; any mismatch is `not_found` with no key read. Then opens the share, requires its embedded index to equal `share_index`, re-derives the share proof key, and refuses with `crypto_failure` when it differs from `proof_public_key`. Signs the proof statement with the derived key and returns only the Base64 Ed25519 signature. The share, seed and private key are zeroized and never leave Keeper. Output is withheld if the decision expires during the call.|
|`archive_share_prepare`|`request` (exact share execution fields), `token_id`, `session_issued_at_nanos` (decimal string)|`{ challenge, request_digest, previous_tree_size?, requester_pin_fingerprint? }`|Paired App only. The prepare response includes the local tree size (zero before the first checkpoint). Records a process-local, one-use challenge for ten seconds, scoped to the current account binding generation, device and login token. Reads no archive private key and returns no rewrapped share.|
|`archive_share_rewrap`|`account_id`, `org_id`, `recovery_session_id`, `wrapped_key`, `ciphertext`, `wrapping_alg`, `session_public_key`, `decision`, and either `recovery_target` or the pair (`split_operation_id`, `source_target`)|`{ wrapped_key, ciphertext, wrapping_alg }`|Paired App only. Requires the prepared exact request and a server-signed archive-share decision before reading the account archive private key. Missing, expired, replayed or mismatched authority returns no output. The account receiving slot is used, never the org archive slot. Expiry is checked again after cryptography before output.|
|`archive_session_begin`|`app_login`, `org_id` (required, lowercase UUID), `begin_id?` (lowercase UUID)|`{ session_public_key, fingerprint, expires_at, begun_at, replayed }`|App only. Starts or replays a session under the owner and expiry rules in "Recovery-session key expiry". A conflicting live begin is refused with `archive_session_active`.|
|`archive_session_set_expiry`|`app_login`, `org_id` (required), `fingerprint`, `expires_at` (RFC 3339)|`{ expires_at }`|App only (a Native Messaging frame is refused). Applies the server session's `expires_at` to that organization's slot when its public key has `fingerprint`. The slot's expiry only moves earlier; the answer is the effective expiry. The fingerprint is compared before anything else: a fingerprint that is not that organization's session (another session of the same organization, any session of another organization, or no slot) → `not_found`, and nothing changes, even when the slot has expired or is untrusted. With the session's own fingerprint, reading the slot is a use: an expired slot → `archive_session_expired` (deleted), a slot without a trusted expiry or record → `archive_session_expiry_unknown` (kept); an `expires_at` already passed deletes the slot and answers `archive_session_expired`. When that delete does not complete it answers `storage_failure` instead (see "Recovery-session key expiry", Deletion). `fingerprint` must be 64 lowercase hex characters (`validation_error` otherwise, nothing read). Never reads the device-wide slot.|
|`archive_session_end`|`app_login`, `org_id` (required), `fingerprint` (required, 64 lowercase hex)|`{ ended, slot_without_expiry_kept? }`|App only (a Native Messaging frame is refused). Destroys the organization's recovery-session keypair and its index entry when the slot's key has `fingerprint` (the slot's fingerprint as `archive_session_status` reports it), live or expired. Idempotent: `ended=false` when the slot is empty or holds another key, so a late end of an earlier key never removes a newer session. When the slot's key has `fingerprint` but its expiry or record Keeper cannot trust, the slot is kept and answered with `slot_without_expiry_kept: true`; only `archive_session_discard` removes it. A delete that does not complete answers `storage_failure` (see "Recovery-session key expiry", Deletion). A request without `fingerprint`, or with one that is not lowercase hex, is `validation_error` and changes nothing: there is no form that ends whatever the slot holds. Never touches another organization's slot or the device-wide slot of earlier Keepers.|
|`archive_session_discard`|`app_login`, `org_id` (required), exactly one of `fingerprint` and `stored_digest` (64 lowercase hex), `confirm_discard` (must be `true`)|`{ discarded }`|App only. After confirmation, Keeper deletes a present slot only for its verified owner and matching fingerprint. A changed fingerprint or a digest-only request for an owned slot returns `archive_session_changed`. Unknown ownership returns `archive_session_owner_unknown` without slot data. An absent slot returns `discarded: false` for an authorized caller.|
|`archive_session_status`|`app_login`, `org_id` (required), `fingerprint?` (64 lowercase hex)|`{ state, fingerprint?, expires_at?, begun_at?, fingerprint_matches?, legacy_slot_present }`|App only. Reads the slot without writing, including when expired. Only the verified owner receives key metadata. This action does not emit `stored_digest`. See "Recovery-session key expiry".|
|`archive_session_legacy_discard`|`app_login`, `confirm_discard` (must be `true`)|`{ discarded }`|App only. When either half exists, returns `archive_session_legacy_slot_present` without data or mutation. Legacy formats carry no owner identity. An empty slot returns `discarded: false`.|
|`archive_reconfiguration_supplement_prepare`|`app_login`, `org_id`, `operation_id`, `config_digest`, `previous_session_id`, `previous_session_key_spki_fingerprint`, `previous_session_round`|`{ session_public_key, session_key_spki_fingerprint }`|Paired App only. The live source key and the previous round must match the journal. An identical retry returns its separately held candidate. Candidate preparation preserves the live key. The candidate is held as described under "Supplement candidate storage". A failed candidate write or delete returns `storage_failure`. An unreadable candidate is kept and prepare returns `not_found`.|
|`archive_reconfiguration_supplement_damage_status`|Same fields as supplement prepare.|`{ state, stored_digest? }`|Paired App only. Reads the local account binding and operation before inspecting a candidate. A damaged candidate yields `discardable` and a snapshot digest only if Keeper can attribute it to this owner, device, operation and source round. An unattributed damaged record yields `preserved` without a digest. A readable candidate yields `healthy`. An unavailable operation or candidate is refused.|
|`archive_reconfiguration_supplement_discard`|Same fields as supplement prepare, plus `stored_digest` and `confirm: true`.|`{ state: "discarded" }`|Paired App only. Under the process lock Keeper checks the login, stage, source key, candidate ownership and inspected snapshot again, then deletes only the damaged candidate. A changed or repaired candidate invalidates confirmation. A failed delete returns `storage_failure`.|
|`archive_reconfiguration_supplement_promote`|`app_login`, `acceptance_receipt`|`{ session_id, session_round, session_key_spki_fingerprint }`|Paired App only. Verify the server signature, current owner, operation, previous round and both local key fingerprints. Persist the accepted next round under the process lock. A partial write can resume with the same receipt. The candidate lifetime and server deadline both bound use. The promoted record carries no `begin_id`, so a resend of `archive_session_begin` with the original begin ID returns `archive_session_active` rather than a key other than the one that begin returned. A failed candidate delete after promotion returns `storage_failure`; the same receipt then completes it.|
|`archive_reconfiguration_session_key_proof`|`app_login`, `org_id`, `operation_id`, `session_id`, `config_digest`, `session_key_spki_fingerprint`|`{ keeper_key_signature }`|Paired App only. Verifies the operation journal and live session slot. Derives SPKI from its private key and checks the public half and expected fingerprint. Signs the length-prefixed domain `dragpass.archive.reconfiguration.session-key\|1` with the current device request key over account, device, org, operation, server session, config digest, and derived SPKI. The same live key can repeat its proof for the same session. Server disclosure additionally requires independent trust in the signing key.|
|`archive_reconfiguration_source_key_proof`|`app_login`, `org_id`, `operation_id`, `session_id`, `config_digest`, `session_key_spki_fingerprint`|`{ keeper_key_signature }`|Paired App only. Signs the length-prefixed domain `dragpass.archive.reconfiguration.source-key\|1` over the local account, device, organization, operation, server session, configuration digest, decimal journal round and derived session SPKI fingerprint. Round zero requires a live slot begun for this operation. A supplementary round requires the promoted key and recorded acceptance receipt digest. The rotation material endpoint verifies its own distinct domain.|
|`archive_recovery_session_key_proof`|Optional `session_id` (canonical UUID), `app_login`, `org_id`, `group_id`, `dek_version` (integer, at least 1), `session_key_spki_fingerprint` (64 lowercase hex, `sha256` of the session public key SPKI DER)|`{ keeper_key_signature }`|Paired App only (a Native Messaging frame is refused). Produces the proof the server requires to open an ordinary quorum recovery session. The App login must be the current account binding (`archive_session_login_unavailable` otherwise), and the slot must belong to that login: a slot of another account → `archive_session_other_owner`, a slot whose owner Keeper cannot establish → `archive_session_owner_unknown`, a slot of an earlier login of the same account → `archive_session_login_unavailable`; each keeps the slot. Reads only the session slot of `org_id`; another organization's slot and the device-wide slot of earlier Keepers never are. Missing slot → `not_found`; an expired slot → `archive_session_expired` (deleted; `storage_failure` when that delete does not complete); one without a trusted expiry or record → `archive_session_expiry_unknown` (kept). Derives SPKI from the slot's private key and requires it to match the slot's public half and `session_key_spki_fingerprint`; a mismatch is `not_found`. Signs the length-prefixed domain `dragpass.archive.recovery.session-key\|1` with the current device request key over the account of the App login's binding, this Keeper's stored device ID (the keychain `config.DeviceID` item), org, group, decimal DEK version, and derived SPKI, then reads the slot again under the same lock before output. With a session ID the signature uses version 2 of the domain and inserts the ID immediately after the org. A verifier requiring session binding must verify version 2 against the server-issued ID. The response carries only the standard Base64 Ed25519 signature. Server disclosure additionally requires independent trust in the signing key.|
|`archive_quorum_rotation_prepare`|`app_login`, `request`, `token_id`, decimal string `session_issued_at_nanos`|`{ challenge, request_digest, target_key_spki_fingerprint }`|Paired App only. Reads the split journal and its staged public key. Binds a fresh one-use challenge to the initiating login, device, operation, session, source grant ciphertexts and share envelopes. A share or grant without a known `wrapping_alg`, and a request whose commitment cannot be computed, return `validation_error`. Every other refusal returns `not_found` with no challenge recorded: an invalid `token_id` or `session_issued_at_nanos`, no current account binding or device ID, or a stage or split journal that is not this owner's open reconfiguration for the operation, organization, configuration digest and staged key. An unavailable archive slot lock returns `storage_failure`.|
|`archive_quorum_combine_to_staged`|`app_login`, `request`, `decision`|`{ grants: [{ grant_id, wrapped_old_group_dek, wrapping_alg, recipient_key_fingerprint }] }`|Paired App only. Checks the server rotation decision and consumes its challenge before reading the recovery session private key. The target comes from the local staged slot. Checks the source archive key fingerprint after reconstruction and preserves the source grant policy when rewrapping. Authority refusals return `not_found` with no output: an invalid, expired, unverified or mismatched decision, a missing or already consumed challenge, a changed stage or split journal, a reconstruction that does not match the source archive key, or a grant that does not rewrap, a known label that is not the opening key's included. Opening the session slot and reading it again before output answer with the session codes of `archive_quorum_combine_and_rewrap`: the owner codes (`archive_session_login_unavailable`, `archive_session_other_owner`, `archive_session_owner_unknown`), `not_found` for a missing or replaced slot, `archive_session_expired` (deleted; `storage_failure` when that delete does not complete) and `archive_session_expiry_unknown` (kept). An unavailable archive slot lock or a failed slot read returns `storage_failure`.|
|`archive_reconfigure_stage`|`org_id`, `operation_id` (lowercase UUIDs), `app_login` (initiating account ID and login generation, captured before opening the server operation)|`{ publickey, fingerprint }`|App only (a Native Messaging frame is refused). Stages a new org archive key for a legacy quorum reconfiguration (lv90) in the org's reconfiguration slot (`org_archive_private_key_reconfiguration:<org_id>` / `org_archive_public_key_reconfiguration:<org_id>`) and returns only the public key and `hex(sha256(publickey PEM))`. Needs no active archive key. Never reads or writes the active key, a rotation stage or another org's slots. Writes the org's reconfiguration journal (`archive_quorum_reconfiguration_pending:<org_id>`: `kind: "reconfiguration"`, `operation_id`, `org_id`, `owner_account_id`, `owner_device_id`, `target_key_fingerprint`; no secret) before the key, then the key, private half first, then the journal naming the key. States: a journal of another operation, of another kind, or one that does not parse, `archive_reconfiguration_pending`; key material with no journal, `archive_key_slot_incomplete`; this operation with its staged key present, that key is returned unchanged (a retry); an interrupted initial write with no recorded fingerprint may be retried. A completed journal with a missing key half or changed fingerprint returns `archive_key_slot_incomplete`. Each refusal writes nothing. Holds the archive slot mutex for the whole call; the key pair is generated outside the keychain process lock, and the journal re-check and the writes run inside it. Only the v2 split for this operation reads the staged private key. `archive_unwrap_and_rewrap`, the rotation actions, `archive_share_rewrap` and `archive_quorum_combine_and_rewrap` never consult it, so a grant wrapped to the staged key opens nowhere before finalization.|
|`archive_quorum_combine_and_rewrap`|`app_login`, `recovery_session_id`, `rewrapped_shares[]` (each `{ wrapped_key, ciphertext, wrapping_alg }` to the session key), `wrapped_old_dek_b64`, `wrapping_alg`, `grant_context`, `recipients[]` (`{ account_id, public_key, encryption_public_key?, encryption_key_signature?, rotation_statements?, enrollment_evidence?, encryption_key_evidence? }`, as on `dek_unwrap_and_rewrap_for_many`), `owner_account_id`, `decision`|`{ grants: [{ recipient_fingerprint, encrypted_group_dek_b64, wrapping_alg }] }`|App only (a Native Messaging frame is refused). The request must first be recorded by `group_rewrap_prepare` with `combine` (`operation: quorum_combine`, `source_kind: archive_quorum`). A server-signed decision for that exact prepared request, including the recovery session id, the exact share envelopes, the source grant, the grant context, the ordered recipient fingerprints, the live account binding, device and login, is verified and consumed once before any peer pin, session-key read or share combination. A missing, invalid, expired, replayed or mismatched decision returns `not_found` with no output and no keychain change; a member, share or direct regrant decision never authorizes a combine. The decision expiry and the challenge deadline are checked again before output. After authorization, every recipient naming an account is judged by its pin before anything is reassembled; one `changed` refuses the whole call. Coordinator unwraps the re-wrapped shares with the session private key, Shamir-reconstructs the archive private key, RSA-OAEP-unwraps the OLD Group DEK, and re-wraps it to each target member. Key material handling, as the code does it: the session private key PEM and the reconstructed archive key PEM are held in memguard locked buffers, but each is parsed through a Go string copy of the PEM, and neither that copy nor the parsed RSA key value is zeroed; the unwrapped shares, their share values and the raw Group DEK are zeroed before returning. None of it is logged or appears in a response, which carries only the new per-recipient wraps. Below-threshold or tampered shares reconstruct a non-parsable key → `crypto_failure` (no silent wrong-DEK leak). Only the session slot of `grant_context.org_id` (the organization the signed decision binds) is read; another organization's session and the device-wide slot of earlier Keepers never are. Missing session slot → `not_found`; an expired session slot → `archive_session_expired` (deleted; `storage_failure` when that delete does not complete), one without a trusted expiry or record → `archive_session_expiry_unknown` (kept). Right before output the combine takes the keychain process lock and reads the slot again: the grants leave only when it holds the same owner and the same private key (the same digest of the private key PEM; the expiry header is not part of it), still trusted and not expired now. Otherwise nothing is output: a changed account binding or slot owner → the owner codes (`archive_session_login_unavailable`, `archive_session_other_owner`, `archive_session_owner_unknown`), the slot untouched; no slot or another key in it (ended, discarded, set to a passed time, or replaced by a new begin while the combine ran) → `not_found`, the slot untouched; the same key expired → `archive_session_expired` (deleted; `storage_failure` when the delete does not complete); the same key no longer trusted → `archive_session_expiry_unknown` (kept); the lock unavailable → `storage_failure`.|

The rotation routes accept the same `request` with `org_id`, `operation_id`,
`session_id`, `config_digest`, `shares` and `grants`. Each share carries
`account_id`, `share_index`, `wrapped_key`, `ciphertext` and `wrapping_alg`,
ordered by increasing share index. Each grant carries `grant_id`, `group_id`,
`dek_version`, `wrapped_old_group_dek`, `wrapping_alg` and `grant_policy`. Grant order follows the grant IDs
sent for server authorization. A batch may contain zero to 97 grants.
The signed decision uses `dragpass.archive.quorum.rotation.decision|1`.
Keeper reads session and staged state again under one lock immediately before
returning ciphertext, including the current initiating login, session expiry,
challenge deadline and signed decision expiry.

### Supplement candidate storage

A supplementary round's candidate session key uses the session slot's
two-item layout under the name `<org_id>:supplement`, so every item stays
within the smallest keychain value size of the vendored go-keyring
(2560 bytes on Windows; a raw value over 3057 bytes fails on macOS after
Base64 encoding):

- `org_archive_session_private_key:<org_id>:supplement` holds a v3 session
  record (owner, times, fingerprint, no begin ID) and the candidate private
  key PEM.
- `org_archive_session_public_key:<org_id>:supplement` holds a version 1
  JSON header: the prepare request (org, operation, config digest, previous
  session ID and SPKI fingerprint), the round, SHA-256 digests of the prior
  session's private PEM and public PEM, the originating device and the
  candidate public key with its SPKI fingerprint.
- The session index names `<org_id>:supplement` so the startup sweep reaches
  the candidate.

Every read, write and delete runs under the keychain process lock. Prepare
writes the index entry, the header, then the private item; deletion removes
the private item, then the header, then the index entry. An interruption
therefore leaves either the complete candidate or a header without a private
item, which holds no secret: the next prepare overwrites it and the sweep
removes it. In prepare and promote, a failed delete of the private item or
the header stops and answers `storage_failure`; nothing that was not deleted
is reported as deleted. Two exceptions are not reported. A failed removal of
the index entry is ignored once both items are gone; the entry names an
organization only, and the next sweep drops an entry whose candidate holds
no private item. The startup and periodic sweep has no caller to answer: a
failed delete there (of a candidate, a lone header or an expired partial
promotion) leaves what was not deleted in place, writes no log line and is
retried at the next sweep.

Promotion writes the candidate's private record to the org's session slot,
then its public half, then the journal, then deletes the candidate. If it is
interrupted between the two halves, the same receipt resumes it. The sweep
deletes such a partial promotion only when it has expired, its public half
is the prior one named by the candidate header and its private bytes and
record equal the candidate's. A begin that replaced the source session after
prepare is never overwritten.

A missing, malformed or mismatched candidate header blocks prepare and
promotion. The sweep keeps unreadable candidates. When preparing a new
candidate Keeper first records a commitment to its entire private record,
operation, source round and original live key in the stage journal. The
damage status action checks that commitment and the Keeper-local owner before
returning a digest of the inspected candidate. The digest covers both
keychain items and distinguishes a missing header from an empty header.
The discard action repeats these checks under the same cross-process lock
used for promotion. An older journal without the commitment, an unknown
owner, a replaced live key or a partially promoted key cannot authorize
discard. An App can request another round after a confirmed discard.

Key material handling, as the code does it: the candidate private key PEM is
held in a memguard locked buffer, parsed from those bytes (the decoded DER is
zeroed) and written from them. The keychain returns the stored record, and
the RSA generator returns the new key, as Go strings that cannot be wiped,
and each keychain write passes the record as a Go string. These copies stay
in process memory until garbage collection. The session key proof and the
rotation read the session key the same way as `archive_quorum_combine_and_rewrap`.


### Split journal storage

`archive_key_split` keeps its result so that a retry of the same operation
returns the same shares. A result carries every wrapped share, about 3 KB
per recipient with RSA-2048 keys (94 KB for 32 recipients, the most a split
request accepts and the server's participant limit), so it cannot be one
keychain item: the vendored go-keyring refuses a value over 2560 bytes on
Windows and a raw value over 3057 bytes on macOS. The journal of a slot is a
manifest item and the JSON encoding of the result cut into parts:

- `archive_quorum_split_pending:<private slot>` holds the manifest
  (`"v": 2`): operation ID, split request digest, key PEM fingerprint,
  decision binding, state, share count, shares digest (the value a
  finalization receipt carries), the SHA-256 hex of the whole result
  encoding and the part count. It holds no share and measures about 830
  bytes (activation) or 1140 bytes (reconfiguration) at any recipient count.
- `archive_quorum_split_pending:<private slot>:part:<i>`, for `i` from 0 to
  the part count minus one, holds
  `dragpass.archive.split.part|1|<operation ID>|<result digest>|<i>|<count>|<data>`,
  where `data` is at most 2048 bytes of the result encoding. A part measures
  at most about 2190 bytes. The part count depends on the recipient count
  and the key lengths; 32 recipients with RSA-2048 recipient and archive
  keys make 46 parts.

The result is ciphertext to its recipients plus public proof keys and
fingerprints; neither item holds a private key, share plaintext or seed.
Only a split retry reads the parts. Status, finalization, closure, the
rotation actions and the reconfiguration readers read the manifest.

The manifest state is `writing` while parts are written, empty (prepared)
once all are written, and `deleting` or `cleanup_pending` once finalization
started. The split, status, finalization and closure actions run under the
archive slot mutex and the keychain process lock; the grant rotation and
supplement actions, which read the manifest only, run under the keychain
process lock alone. Each lock is held from the first read to the last write
or delete of the call.

Writing. A split writes the manifest in state `writing`, then the parts in
index order, then the manifest as prepared, and returns the result only
after that last write. A failed write answers `storage_failure` and leaves a
`writing` record or nothing. Because a `writing` record was never returned:
the next split of the slot, for any operation, deletes it before preparing
(`storage_failure` when that delete does not complete); `archive_split_status`
reports `none`; an activation closure for its operation removes it; a
reconfiguration closure or confirmed unregistered closure removes it with
the staged target and does not treat it as evidence of registration;
finalization and the rotation actions refuse it.

Retry. A prepared manifest must name the same operation, request digest and
binding, the current key and the requested recipient count. Each part `i`
must exist and its header must name the manifest's operation, result digest,
`i` and part count, with 1 to 2048 data bytes. No part may exist at the
index equal to the part count. The joined data must hash to the result
digest and decode to a result whose key fingerprint, share count and shares
digest equal the manifest's, and every share must carry a known
`wrapping_alg` and the `proof_key_alg` of a share proof key: a record
without them cannot be submitted to the server, so its operation is
cancelled and split again. Any mismatch, including a part of another
operation and a missing, extra, reordered or edited part, answers
`not_found` and writes and deletes nothing; a keychain read error answers
`storage_failure`.

Deleting. Keeper first looks for parts at and past the recorded count, then
deletes the parts from the highest index down, then the manifest. A delete
that does not complete stops the sequence; what was not deleted stays and
nothing is reported as deleted that was not. While the manifest exists the
remaining parts are a prefix, and no part outlives its manifest.
Finalization records `deleting`, deletes the archive private key, then the
journal; an incomplete delete records `cleanup_pending` and answers
`archive_split_cleanup_pending`, and the same receipt resumes. An activation
closure answers `storage_failure` for an incomplete delete; a split retry
then refuses the record once any part is gone, and the same receipt resumes.
A reconfiguration deletes the journal as part of the staged cleanup after
recording the signed facts in the stage journal; an incomplete delete
answers `archive_split_cleanup_pending`.

Inconsistent records are never repaired, replaced or deleted by a split.
A prepared record whose parts do not match its manifest, or whose shares
have no label, is ended by the
operation's signed closure or finalization, which read only the manifest. A
manifest that does not parse is refused by every activation action (status
answers `storage_failure`), by the grant rotation and supplement actions,
by a confirmed unregistered closure, and by a reconfiguration closure or
finalization that has not yet recorded its signed facts in the stage
journal. Once a
reconfiguration closure or finalization has recorded them, resuming it with
the same receipt removes the unparsable manifest and every part found from
index 0 upward with the staged target. No action removes an unparsable
activation manifest in this version.

Development builds before this layout stored the whole result in the
manifest item itself, without `"v"`. That item exceeds the macOS and Windows
limits, so only a Linux Secret Service keyring or an E2E mock can hold it.
Keeper reads it as a legacy record: a split never returns or replaces it
(`not_found`); status reports its state; a matching signed closure removes
it and keeps the key; a matching signed finalization deletes the key and the
record, writing its state change back in the same single-item form. Nothing
converts it.

Not verified: the items were written, read back and deleted through the
real go-keyring backend on macOS only (an opt-in test under a throwaway
service name). The Windows Credential Manager and Linux Secret Service
backends, and lock contention between separate Keeper processes, are not
exercised. On macOS go-keyring runs `/usr/bin/security` once per item: the
46 items of a 32-recipient record took about 2.0 s to write, 0.9 s to read
and 1.1 s to delete on the test machine. The split holds the keychain
process lock for that time, and another Keeper process waits for it at most
five seconds. A split accepts at most 32 recipients (`validation_error`
above that): a 255-recipient record took about 17 s to write on the same
machine, longer than that wait and than the ten-second split decision.

### Device-wide recovery-session slot before lv90

Keepers before lv90 kept one recovery-session keypair per device in
`org_archive_session_private_key` / `org_archive_session_public_key`. What the
code and history show (keeper `257927c`, 0.0.7, through `751c638`; App
`app/src/shared/group-dek/app-archive-quorum.ts`; ariadne
`internal/services/org/archive_quorum_session.go`):

- **Writer and content.** Only `archive_session_begin` wrote it: a fresh
  RSA-2048 pair on every call, overwriting the previous one. It is an
  ephemeral session key, never the org archive key, an account key or any
  other long-lived key. Its private half never left the slot.
- **Lifetime.** The App calls `archive_session_begin` when the owner opens a
  quorum recovery session and sends the public half to the server, which
  stores it on the session row (`session_public_key`). The server allows one
  open session per organization, and a session expires 30 minutes after it
  opens. The App calls `archive_session_end` after a successful re-grant,
  after a cancel and when the server refuses the open. Nothing ends it on
  expiry, a closed tab or a crash, so a leftover pair is possible.
- **What is sealed to it.** Each approving admin's `archive_share_rewrap`
  hybrid-wraps that admin's archive share to the session public key. The
  server stores these envelopes as `rewrapped_share` on the approval rows.
  The approval rows of a closed session stay until the org's quorum
  configuration is deleted. The private half is the only thing that opens
  them, and `archive_quorum_combine_and_rewrap` reconstructs the org archive
  key from N of them.
- **What deleting it loses.** If the leftover pair belongs to a recovery
  session that is still open on the server (opened under the earlier Keeper,
  less than 30 minutes ago), its approvals can no longer be combined. The
  owner cancels that session and opens a new one, and the approvers approve
  again. A leftover of an expired, cancelled or completed session loses
  nothing a client can still use. Keeping the private half means this device,
  together with the stored `rewrapped_share` envelopes of that session, can
  still reconstruct that org's archive key. The slot does not record which
  org that is.
- **Current behavior.** No action reads the slot as a session key or moves
  it into an organization slot; `archive_quorum_combine_and_rewrap` reads
  only `org_archive_session_private_key:<org_id>`. While either half exists,
  `archive_session_begin` for any organization returns
  `archive_session_legacy_slot_present` and changes nothing.
  `archive_session_end`, `archive_session_set_expiry`,
  `archive_session_discard`, `archive_session_status` (which only reports
  that it is present), the combine and the startup and periodic sweeps
  never touch it, and it is never in the session index. This
  holds whatever the slot holds: a bare key from a released Keeper, or a
  record with an expiry header from a development build of lv100 F1 that
  wrote the device-wide name, even one whose expiry has passed. Nothing
  deletes it automatically.
- **Owner unknown.** A confirmed `archive_session_legacy_discard` request
  leaves the slot intact and returns `archive_session_legacy_slot_present`.
  An empty slot returns `discarded: false`. While the slot exists, begin
  remains blocked for every organization.


### Server key distribution (Phase 13b)

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`refresh_server_keys`|`root_public_key_fingerprint`, `key_set` (`{ format, sequence, issued_at_unix, active_version, keys, root_signature }`)|`{ updated_versions, active_version, root_verified, rejected, sequence }`|Install the server key set from `GET /api/v1/system/server-keys` (the response `data` is the request). `keys` is an array of `{ version, public_key_pem, not_before_unix, not_after_unix }`. See below for the rules. `updated_versions` lists the set's versions, or for an identical resend only the slots that were rewritten (usually `[]`). `rejected` is reserved (always `[]`).|

The root key signs exactly these bytes (RSA-PSS, SHA-256, salt length equal
to the hash), one `key=` line per entry in ascending version order, each line
ending with one `\n`:

```text
dragpass-server-key-set-v2
sequence=<decimal>
issued_at=<unix seconds>
active_version=<decimal>
key=<version>|<lowercase hex SHA-256 of public_key_pem verbatim>|<not_before unix>|<not_after unix>
```

ariadne `rootsig.SetPayload` and Keeper `anchor.BuildServerKeySetPayload`
build the same bytes and pin one test vector. A key not in the set is retired;
there is no status field.

`refresh_server_keys` checks, in order (steps 1 to 3 run without a lock and
read no keychain state; steps 4 to 8 run under the keychain process lock, so
reading the installed set, comparing and installing cannot interleave with
another Keeper process):

1. Shape (`validation_error`): `format` is `dragpass-server-key-set-v2`;
   `sequence >= 1`; 1 to 8 keys in ascending unique versions `>= 1`;
   `active_version` is one of them; `not_before_unix < not_after_unix`, both
   `>= 0`; each `public_key_pem` is exactly one PKIX `PUBLIC KEY` PEM block
   holding an RSA key. A PKCS#1 `RSA PUBLIC KEY` block is refused: the
   verifier parses PKIX only, so it would install and never verify.
2. Root: a build with no root key built in answers `crypto_failure` and
   installs nothing; only a `keeper_e2e` build installs a set unverified
   (`root_verified: false`, step 3 skipped). With a root, a missing
   `root_public_key_fingerprint` is `validation_error` and one that is not the
   built-in root's is `crypto_failure`.
3. `root_signature` over the rebuilt payload: missing or not Base64 is
   `validation_error`, not verifying is `crypto_failure`.
4. Sequence against the installed set (`crypto_failure`): a lower sequence is
   refused; an equal sequence with another payload is refused. An equal
   sequence with the same payload is an identical resend: it rewrites only
   the slots that no longer hold their key and succeeds without rewriting the
   set record.
5. Version to key immutability (`crypto_failure`): a set that gives a
   version the installed set names another public key is refused, and so is
   a set with a version the installed set does not name that is not above
   the installed set's highest version. The server only adds versions above
   every existing one, so this refuses a retired version coming back,
   possibly with another key, without keeping more state.
6. Validity windows are not checked here; they are checked at use.
7. Install: every key's slot `server_public_key_v{N}`, then the set record
   `server_public_key_set` (the commit point; sequence, payload SHA-256,
   active version and per key the PEM SHA-256 and window, no PEMs), then the
   root fingerprint pin. Slots of versions the previous set named (and the
   bootstrap v1 slot) that the new set omits are then removed best effort.
8. A set record that does not parse, or cannot be read (any keychain error
   other than "not found"), answers `storage_failure`. Any refusal changes no
   slot, record or pin.

The legacy account `server_public_key_active_version` is neither read nor
written.

### An account's two keys

An account has a **signing key** and an **encryption key**, both RSA-2048.
No key does both jobs, and the two are replaced together by a rotation or a
recovery.

- The signing key is the account's identity: every account signature
  (RSA-PSS SHA-256), peer key pins, fingerprints shown to people, safety
  numbers, the rotation chain, Key Transparency and MLS leaf declarations are
  about it. `publickey`, `public_key`, `new_public_key` and `new_publickey`
  are this key.
- The encryption key is the only wrap target (RSA-OAEP SHA-256): Group DEK
  grants and the session code.

**The statement.** The signing key vouches for the encryption key by signing,
RSA-PSS SHA-256 over the UTF-8 bytes:

```text
dragpass.account-encryption-key|1|<account_id>|<signing_fp>|<encryption_fp>|<alg>
```

`signing_fp` and `encryption_fp` are the account key fingerprint of each key
(lowercase hex SHA-256 of its PEM bytes) and `alg` is `rsa-oaep-sha256-2048`,
the only label Keeper makes or accepts. The signature travels as standard
Base64. It names the signing key, so it does not carry over to the account's
next one. A statement whose encryption key is the signing key itself, in any
PEM spelling, fails.

|Value|Response fields|Request fields|
|---|---|---|
|Encryption key (PEM)|`encryption_public_key`, `new_encryption_public_key`|`encryption_public_key`, `other_encryption_public_key`, `recipient_encryption_public_key`|
|Statement signature|`encryption_key_signature`, `new_encryption_key_signature`|`encryption_key_signature`, `other_encryption_key_signature`, `recipient_encryption_key_signature`|
|Label|`encryption_key_alg`, `new_encryption_key_alg`|none|

**Wrapping to a peer.** The request names the peer's signing key, which is
judged by the pin, the rotation chain and Key Transparency. Only then does
Keeper verify the statement for that account id under that signing key, and
wrap to the encryption key. A missing or failing statement is
`peer_key_changed` without `data`: nothing is wrapped and no pin is written,
for any recipient of the call. `group_rewrap_prepare` refuses it the same way.
For a recipient that is this Keeper's own account, Keeper wraps to the
encryption key in its own keychain and ignores the two fields.

**One encryption key per signing key.** Signup, rotation and recovery each make
both keys together, so an account's signing key vouches for one encryption key
only. The peer key pin records the encryption key it accepted and the signing
key that vouched for it. Another encryption key under the same signing key,
with a valid statement, is `peer_key_changed` without `data`: nothing is
wrapped and no pin of the call is written. That holds with or without a Key
Transparency trust file. The peer's way out is a key rotation, which replaces
both keys; the record of the replaced signing key then no longer counts and the
next wrap overwrites it. A pin without the record accepts the key of the next
wrap and records it. This Keeper's own account and the org archive key are not
compared. `group_rewrap_prepare` consults no pin, so the refusal comes from the
wrap itself.

**The log's record.** With a Key Transparency trust file a wrap also needs the
log proof of the statement, see "The encryption key's log proof". The log
records each encryption key an account's signing key vouched for, and the App
shows the ones this device did not make, as far as the server lists them. A
server that hides an event is not detected.

**Challenges.** Keeper signs a challenge the caller hands over with an account
signing key only when it is an opaque token: 1 to 128 characters, each in
`[A-Za-z0-9_-]`. Anything else is `validation_error` before a key is read. The
server writes the challenge and everything the account key states for others
is text with a `|`, `.`, `:` or newline in it, so a challenge cannot be one of
those statements. The actions are `signchallengetoken`, `recoverysign`,
`auth_recovery_prepare`, `auth_login_pending_sign_challenge` and
`rotate_user_keypair_prepare`.

`signchallengetoken` alone also signs a **server request**: text the server
wrote in full that the account confirms by signing it as it came. It must
start with one of the listed domains, be at most 2048 bytes, and be printable
ASCII with no space:

|Domain prefix|Request|
|---|---|
|`dragpass.operatorhandoff\|1\|`|operator console handoff|
|`dragpass.orgipemergency\|1\|`|organization IP emergency request|
|`dragpass.orgipemergencyexec\|1\|`|organization IP emergency execution|
|`dragpass.orgipoperator\|1\|`|operator possession for an IP request|
|`dragpass.orgemergencycode\|1\|`|organization emergency code confirmation|

Only the server verifies these signatures. No statement Keeper builds for the
account key starts with a listed domain, and a statement domain is never
added to this list. A request of a new kind is listed here and in Keeper
before the server issues it.

**Storage.** Each slot is four keychain items, because two private keys do not
fit one item:

|Slot|Signing key|Encryption key|
|---|---|---|
|active|`keeper_private_key`, `keeper_public_key`|`keeper_encryption_private_key`, `keeper_encryption_public_key`|
|pending (signup, rotation)|`pending_keeper_private_key`, `pending_keeper_public_key`|`pending_keeper_encryption_private_key`, `pending_keeper_encryption_public_key`|
|pending recovery|`pending_recovery_keeper_private_key`, `pending_recovery_keeper_public_key`|`pending_recovery_keeper_encryption_private_key`, `pending_recovery_keeper_encryption_public_key`|

An encryption public item is the JSON record
`{ "v": 1, "account_id", "public_key", "alg", "signature" }`, so the statement
is stored with the key it is about. A slot counts only when its four items
belong together; half a staged slot is treated as none.

**Promotion.** First the pair is recorded as one this device made, in
`account-key-generation:<account_id>:<signing_fp>`:

```json
{"v":1,"account_id":"<uuid>","signing_fingerprint":"<hex64>","encryption_fingerprint":"<hex64>"}
```

A failed write of this record stops the promotion with nothing copied. Then the
staged slot is copied over the active one in this order:
encryption private key, encryption public record, signing public key, signing
private key. The staged slot is deleted only after all four are written, so a
promotion that stopped anywhere is repeated from it with the same result.
Every read of an active private key checks that the stored statement verifies
under the active signing key and that the private key is the other half of its
public key. Every read of an active key for use, as a wrap target too, also
checks that no promotion is unfinished.

A promotion is unfinished from the moment its record is written until the last
of the four items is copied. Keeper tells it by the staged slot: the slot is
complete, the active items are not all its own, and either some of them are or
the record names exactly its account, signing key and encryption key. So the
stop between the record and the first copy counts too. The active items are
then still the whole earlier pair, but the server has accepted the staged one,
so they are refused like the mixed ones after it. Keys that are only staged
have no record: they can be dropped, and the active keys stay usable. A record
whose pair is active, or whose pair is not staged, makes nothing unfinished.

While a promotion is unfinished:

- uses of the active keys answer `account_key_staged` when a recovery is
  staged and `account_key_rotation_pending` otherwise (the login alias answers
  `not_found`, see `signaliaswithtimestamp`);
- an abort, a new rotation prepare and a new `auth_recovery_prepare` over a
  staged recovery are refused with the same codes, because the staged slot is
  then the only complete set (another signup is `signup_pending`);
- the pending sign-in (`auth_login_pending_sign_alias`,
  `auth_login_pending_sign_challenge`) works with the staged keys;
- a repeated `rotate_user_keypair_promote` or `savesessioncode` finishes it;
- a recovery can still be staged and accepted over an unfinished rotation or
  signup. Once the recovered keys are active, the superseded staged slot is
  dropped.

A staged slot that is already wholly active, left by a crash before it was
deleted, is dropped before the next promotion copies anything.

The record holds no key material. One is kept for every generation, also after
the keys were replaced and after `reset_device_identity`, because
`key_transparency_monitor` tells this device's keys from others by them. Keys
promoted by a Keeper that wrote no record have none, and nothing adds one
later.

**Recovery bundle.** The plaintext of `recovery_wrapped_keeper`, encrypted
under the RK24 wrap key as Base64(IV(12) || AES-256-GCM), is

```json
{"v":2,"signing_key":"<PKCS#8 PEM>","encryption_key":"<PKCS#8 PEM>"}
```

The two are different keys. Anything else is refused with `crypto_failure`
before a recovery handle is opened, a bare PEM included.
`recovery_key_version` versions the key derivation, not this container.

### User keypair rotation (Phase 13e + 14a)

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`rotate_user_keypair_prepare`|`challenge_token`, `server_signature`, `server_key_version?`, `account_id`, `reason`, `rotated_at`|`{ new_public_key, new_encryption_public_key, new_encryption_key_signature, new_encryption_key_alg, old_signature, new_signature, rotation_statement }`|App only (a Native Messaging frame is refused). Generate new signing and encryption keys into the pending slot, sign challenge with both the OLD and the NEW signing key; `challenge_token` must be an opaque token (the form in "Challenges" under "An account's two keys"). The NEW signing key vouches for the new encryption key (see "An account's two keys"). ACTIVE remains OLD until promote. The three account key trust fields are **required** (0.0.31): a rotation with no statement leaves every peer holding a pin nothing explains, which turns their next wrap into `peer_key_changed`, so there is no path through this action that rotates without one. `reason` is `voluntary` or `compromise` — `recovery` belongs to the recovery flow and is not selectable here. `rotated_at` more than 300s ahead of the Keeper clock is `validation_error`; backdating is allowed, since the server records its own receipt time. The two challenge signatures are unchanged; `rotation_statement` is a separate signature over the §5 canonical, for peers who never see the challenge.|
|`rotate_user_keypair_promote`|`confirmation_token`, `confirmation_payload`, `confirmation_signature`, `server_key_version?`|`{ promoted, active_public_key }`|App only (a Native Messaging frame is refused). Verify signed confirmation payload, check the pending signing public key hash/expiry, promote both pending keys → active (see "An account's two keys"). `active_public_key` is the signing key.|
|`rotate_user_keypair_status`|_empty_|`{ has_pending, pending_public_key, active_public_key }`|Diagnose stuck state (Phase 14a). Both are signing keys.|
|`rotate_user_keypair_abort`|_empty_|`{ aborted }`|Discard pending slot (Phase 14a). `aborted=false` when nothing was pending (idempotent). Refused with `account_key_rotation_pending` while a promotion of the pending keys is unfinished.|

### MLS leaf declaration and leaf verification (chat v2, 0.0.43–0.0.45)

The leaf signature key is a per-device Ed25519 key, never the account RSA key.
Its private half lives in the keyring slot `mls_leaf_signature_key` next to the
`(account_id, device_id)` it was declared for, and never crosses IPC. The only
way the MLS layer gets a signer is `mls.NewDeviceSession`, which loads that
slot, so every group this device takes part in signs with the one declared key.
Its BasicCredential identity is `dragpass.mls.credential|1|<account_id>|<device_id>`.

**The declaration is stored with the key, and a new key is pending until the
server accepts it (0.0.45).** Each record — record version `3` — holds the key,
the identity, and the signed declaration as the exact extension payload bytes a
leaf carries, so one keyring write moves key and declaration together. There are
two slots: `mls_leaf_signature_key` is the **active** entry, the only one a
session, a KeyPackage or a group ever uses; `mls_leaf_signature_key_pending`
holds a key `mls_leaf_declare` minted that ariadne has not yet accepted. They are
separate keyring entries because two declarations with their account key PEMs
exceed the 2560-byte limit Windows Credential Manager puts on one. Promotion is
one write of the active slot; the pending slot is emptied afterwards, and a
pending entry holding the active key (a crash between the two) is recognised
and dropped rather than reported. Every read, mint, sign and write of the two
slots runs under one cross-process lock — the lock the personal key bundle
already uses, an in-process mutex in front of a file lock — so two Keeper
processes declaring at once cannot each mint a key. Only version `3` records
read; the version `1` and `2` records of unreleased development builds are
unreadable (`storage_failure`), and `reset_device_identity` clears them.
Records are decoded strictly: an unknown field or trailing bytes make one
unreadable.

**An own leaf of an earlier declaration is no leaf.** A record can outlive
the declaration version it was made with: the record reads, and the extension
inside it has a version below the current one ("The declaration travels inside
the leaf", below). No server and no peer takes such a leaf, so Keeper treats
the entry as absent, active or pending, and a new declaration replaces it.
`reset_device_identity` is not needed.

|Action|Earlier active entry|Earlier pending entry|
|---|---|---|
|`mls_leaf_status`|`has_active: false`|`has_pending: false`|
|`mls_leaf_declare`|not in the way: `enroll` and `rotate` both mint|not returned; the new entry overwrites it, and the log statement staged for it is removed|
|`mls_leaf_promote`|overwritten by the pending entry the acceptance names; its KeyPackages are dropped as at any promote. An acceptance that names it is `validation_error`|never promoted; an acceptance that names it is `validation_error`|
|`mls_leaf_abort`|not touched|removed with its staged statement, when the request names its key|

Nothing signs or builds with an earlier active entry. Each action that needs
an active leaf answers as on a device without one: `CHAT_MLS_FAILED` from the
MLS chat actions, `mls_device_revoke_sign` and `org_member_removal_sign`,
`not_found` from `mls_key_package_generate` and `mls_leaf_handover_sign`, and
`chat_online_decision_refused` where a handover's online decision is prepared.
Groups the device is already in hold their own copy of the old leaf and its
key. They open again once a new leaf is active and change to it with
`update_self`, as after any rotation. The old leaf in a group's tree does not
pass verification, so a device that joins such a group from a Welcome refuses
it until every old leaf there was replaced.

Only a whole extension with a lower version counts. One that does not decode,
or that names a version this Keeper does not know, is damaged: its record is
`storage_failure` wherever its declaration is read and is neither hidden nor
replaced. An entry declared for another account or device stays refused by
`mls_leaf_declare`, whatever its version.

**Two phases, like the account keypair rotation.** `mls_leaf_declare` (enroll
or rotate) writes pending and never touches active. While a pending entry
exists (one of the current declaration version), every declare returns that entry **byte for byte, signature included**,
and mints nothing — whatever its challenge, reason or window. RSA-PSS is
randomized, so re-signing would hand the server a second declaration for the
same key. This is what makes a lost response harmless: the retry returns the key
the server may already hold. The server posts back an acceptance
(`acceptance_token`, its `signature`, `server_key_version`, from a successful
`POST /account/mls-leaves`), which `mls_leaf_promote` takes as
`acceptance_token`, `server_signature`, `server_key_version`. Only an explicit
`mls_leaf_abort` that names the entry discards a pending entry of the current
version. ariadne stops accepting a retried
declaration once its `not_before` is more than 24 hours old or its `not_after`
has passed; `mls_leaf_status` reports the pending window so the caller can see
that, and the Keeper never aborts on its own.

**Canonical v3 and the validity window.** A declaration is signed over

```
dragpass.mls.leaf|3|<account_id>|<device_id>|<signature_key_alg>|<signature_key_fingerprint>|<not_before_unix>|<not_after_unix>|<reason>
```

— nine items, eight pipes, no trailing newline, pinned byte-for-byte in this
repo and ariadne. `signature_key_alg` is the label of `signature_key`, whose
raw bytes say nothing about themselves. It is `ed25519`; a declaration
without it or with another value is malformed. The field is part of the
declaration everywhere, directly after `signature_key`. `reason` is `enroll` or `rotate`; there is no `renew`, so
re-declaring before expiry is a `rotate` with a new key. The window requires
`not_before < not_after` and `not_after - not_before ≤ 2592000` (30 days, a
starting value). **An earlier version is refused** wherever it is met: a
declaration without `not_after` or `signature_key_alg` fails the strict
decode, and one signed over an earlier canonical does not verify. The acceptance ariadne signs names the declaration
by everything a verifier compares:

```
dragpass.mls.leaf.accepted|1|<account_id>|<device_id>|<signature_key_fingerprint>|<not_before_unix>|<not_after_unix>
```

**The declaration travels inside the leaf.** Every leaf this Keeper creates —
each KeyPackage and the first leaf of a group it creates — carries a LeafNode
extension of type **`0xF0D0`**, from RFC 9420 §17.3's private-use range
(`0xF000`–`0xFFFF`), so it cannot collide with a registered extension. It is a
LeafNode extension rather than a KeyPackage extension because the leaf's own key
signs it and it stays in the ratchet tree: whoever Adds the member, whoever
processes that Commit, and whoever joins later can check it without asking the
server, and a server that strips or edits it breaks the leaf signature. The
leaf's `capabilities` advertise the type, and every group this Keeper creates
lists it in `required_capabilities`, so mls-rs refuses a KeyPackage from a
client that does not carry it before any other check runs (fail closed). The
payload is JSON, at most 8192 bytes:
`{ "v": 2, "declaration": { account_id, device_id, signature_key, signature_key_alg, signature_key_fingerprint, not_before, not_after, reason, signature }, "account_public_key": "<PEM>" }`.
The declaration object is the `mls_leaf_declare` response verbatim, and the
PEM is the account public key exactly as the Keeper stores it — the account
fingerprint hashes those bytes. It is decoded with no unknown, duplicate or
missing key at any depth; anything malformed is a refusal. The version goes
up with the declaration, so an extension of version `1` is malformed: a
peer's leaf that carries one is `CHAT_MLS_LEAF_UNTRUSTED`.

**Every new leaf is verified (design §5.3).** Whenever a leaf enters this
device's view — building an Add, applying somebody else's Commit, and joining
from a Welcome, where the whole tree is judged, not just the committer — the
Keeper reads `(account_id, device_id)` from the credential identity, takes the
declaration from the extension, and checks the carried account key against the
pin: no pin → TOFU from the carried key (the same trust the directory would have
given), same key → kept, a rotation chain the existing evaluator accepts →
`rotated`, anything else → `changed`, which stops everything. It then verifies
the declaration's RSA-PSS signature with that key, requires the declaration's
`account_id` / `device_id` to equal the credential's, and requires its
fingerprint to equal the leaf's actual signature key. This owner's own devices
are judged against the account key this Keeper holds rather than against a pin.
**Superseded declarations are refused on entering leaves**: per
`(owner, account)` the Keeper keeps the newest declaration it has accepted
(`mls-leaf-newest:<owner>:<account>`, `not_before`, fingerprint and
`first_seen_at`, next to the pins), and an *entering* leaf — one an Add brings in, whether this device builds
it or applies somebody's Commit, or a member's replacement leaf in an update
path — whose declaration has an older `not_before`, or the same `not_before` and
a different key, is refused, and so is an entering leaf whose declaration's
`not_after` has passed on the Keeper clock (0.0.45; refused from the second
`not_after` names). Leaves a Welcome's tree already holds get the
binding checks above, **no** expiry check, and never move the record: a group
older than the 30-day window, whose declarations have all expired, stays
joinable. A member who rotated still sits in its older groups under the old
leaf until it replaces that leaf there with an Update Commit, so a tree leaf
whose declaration is older than the record (older `not_before`, or the same
`not_before` and a different key) is accepted for a **grace period `G` =
604800 s (7 days)** after this owner's Keeper first accepted the recorded
declaration, and refused with `CHAT_MLS_LEAF_UNTRUSTED` from the second after
(`now - first_seen_at > G`; 0.0.48). `G` is a starting value, not a measured
one. A tree leaf equal to the record or newer than it is not affected.
`first_seen_at` is the Keeper clock (Unix seconds) when the record moved to its
declaration; seeing the same declaration again does not change it, and a
Welcome never moves it. The record is version `2`, strictly decoded; a version
`1` record (unreleased development builds, no `first_seen_at`) is unreadable
and fails the verification.
Residual limits: a device that never saw the newer declaration accepts the
stale one at Add time, until that declaration's `not_after`, and in a Welcome's
tree without limit; and a device that did see it still accepts the stale tree
leaf for `G`. **All or nothing**:
one bad leaf and nothing is applied, nothing is persisted, and nothing is
recorded — pins a verification would create and newest-declaration records it
would advance are written only after the whole operation has succeeded, so a
Commit that adds one good and one bad leaf pins neither.

**Go verifies, Rust enforces.** The pin store and RSA verification live in Go;
mls-rs asks its IdentityProvider which leaves to accept. A handshake is
processed twice: a collect pass that admits every leaf, reports the new ones and
is thrown away (mls-rs persists nothing until the Keeper flushes), and, after Go
has judged them, an enforce pass whose provider admits exactly the verified
`(credential identity, signature key)` pairs — which is the same as
`(account_id, device_id, fingerprint)` — and whose result must match the
verified declaration bytes. The enforce pass is what decides. A caller that
skips the Go step meets a gate that admits only current members, so it gets a
refusal rather than an unverified member. A member's update may not change its
signature key or identity. Measured cost of the second pass for a one-member Add
Commit in a two-member group: about +0.17 ms (0.17 → 0.34 ms, macOS arm64,
release library).

**KeyPackages are a single-use pool.** There is no last-resort KeyPackage. Pool
size and replenishment are the Extension's and the server's; the Keeper only
produces them. Each one is at most 8192 bytes, because ariadne stores it in
`account_mls_key_packages.key_package VARBINARY(8192)`, and lives at most 89
days, a day inside the server's 90-day ceiling on the declared `not_after` —
and never longer than the active declaration it embeds (0.0.45): a
declaration's window is at most 30 days, so in practice each KeyPackage ends at
the declaration's `not_after`, and the response reports that real value. A real
one with an RSA-2048 account key is about 1.6 KB, about 1.2 KB of it the
extension.

**The KeyPackages' private keys are kept (0.0.45).** Each KeyPackage has two
private keys, the HPKE init key and the leaf encryption key; without them a
Welcome addressed to that KeyPackage cannot be opened. Until 0.0.44 they lived
only in the call that produced them. Now `mls_key_package_generate` seals them
into **one file per owner in the chat state directory**,
`<owner dir>/key-packages.pool`, before it builds the response: sealed under a
subkey of the owner's seal key (label `dragpass.chat.state.keypackages|1`,
AES-256-GCM, AAD `dragpass.chat.keypackage.pool|1|<owner_account_id>`), and
replaced whole through the same temp → fsync → rename → directory-fsync path
every chat state record takes, under its own file lock. Each entry is keyed by
the KeyPackage reference a Welcome names and stores the KeyPackage's
`not_after`. The pool holds at most 128 entries (ariadne serves at most 50
unconsumed ones per device); a write that would go over drops the entries that
expire soonest. Expired entries are dropped on every write and never served.
To join, the Keeper looks up the entry by the reference the Welcome names,
hands it to the MLS session for that one join, and wipes it; the group state is
written first and the pool entry deleted second. A crash between the two leaves
an entry behind, which is harmless — the server marked that KeyPackage consumed
when it served it and will not hand it out again — whereas the reverse order
could lose the invitation. mls-rs's own `key_package_repo.delete` after a join
(design §15's second atomicity unit) now lands on a per-session, in-memory
custody, so it is not a durable second write: the pool delete is the only one,
and it follows the group state. A restored older copy of the pool file brings
back only entries for KeyPackages the server will never serve again, so the
pool has no rollback anchor. Nothing about these keys reaches a log, a response
or an error message, not even their length. `reset_device_identity` removes the
pool with the rest of the chat state; so does `chat_state_purge` (below).

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`mls_leaf_declare`|`challenge_token`, `server_signature`, `server_key_version?`, `account_id`, `device_id`, `not_before`, `not_after`, `reason`|`{ account_id, device_id, signature_key, signature_key_alg, signature_key_fingerprint, not_before, not_after, reason, signature }`|Mint this device's leaf key — the first (`enroll`) or a replacement (`rotate`) — and sign a declaration for it with the account identity key, RSA-PSS SHA-256 over the v3 canonical above. Key and declaration go to the **pending** slot; the active slot does not change until `mls_leaf_promote`. **Gated by a purpose-bound challenge.** The server signature over `challenge_token` must verify, and then the token must be exactly `dragpass.mls.leaf.challenge\|1\|<account_id>\|<device_id>\|<nonce>\|<expires_at_unix>` as issued by `POST /account/mls-leaves/challenge` — six fields, that domain, version `1`, `nonce` 64 lowercase hex, `expires_at` a canonical decimal. Its `account_id` and `device_id` must equal the request's. It is refused at `expires_at` with no grace (as the chat permits are), and also when `expires_at` lies more than 300 + 5 seconds ahead: the issuer sets it to issue time + 300, so that is a token issued in the future beyond the 5s skew the chat permits allow on `issued_at`. A signed token for any other purpose — a rotation challenge, or the KeyPackage challenge — is refused. All of it is checked before the lock is taken and the slots are read, and every refusal is `validation_error`. Single use is the server's: it consumes the nonce with the declaration write, and the Keeper keeps no nonce list. `not_before` more than 300s ahead of the Keeper clock, a window that breaks the rule above, and a `not_after` already passed are `validation_error`. **With a pending entry of the current declaration version present the call returns it unchanged, byte for byte, and mints nothing**, whatever its challenge, reason or window (see above). Otherwise: `enroll` needs no usable active key (an entry of an earlier declaration version does not count) and is `validation_error` over one — rotate instead. `rotate` is accepted with or without one (0.0.51): without one it is a **takeover** (design M4.4) — a new machine, a reinstall, or a device after `reset_device_identity` taking over the account from whichever device holds its live declaration — and it mints into pending exactly as a normal rotate does, with the same acceptance and promote. This widens nothing: every declaration is signed with the account identity key, which a device must already hold to sign one, and whether the new declaration supersedes another device's is the server's to accept and every peer's §5.3 freshness check to enforce. (0.0.55) A takeover declaration alone moves no seat: no member builds, and no receiver applies, the replace that seats the new device without the old device's `mls_leaf_handover_sign` approval ("Device succession" below). (Before 0.0.51 a rotate without an active key was `not_found`.) `signature_key` is the raw 32-byte public key in Base64 and `signature_key_alg` its label, which Keeper writes; `signature_key_fingerprint` is lowercase `hex(sha256(those 32 bytes))` — **not** the account key formula, which hashes PEM bytes, and computed by a different function that refuses anything but a raw key. `device_id` is the caller's `X-Device-ID`; the Keeper does not check it against its own `device_id` slot (0.0.58, `device_id_ensure`), which adopts this record's id when it chooses one. A stored key, active or pending, for a different `(account_id, device_id)` is refused for both reasons — the way out is `reset_device_identity`. There is no revoke: a `rotate` declaration supersedes the previous one. Not on the MCP surface.|
|`mls_leaf_promote`|`acceptance_token`, `server_signature`, `server_key_version?`|`{ promoted, signature_key_fingerprint }`|Make the pending entry active. The server signature over `acceptance_token` must verify, and the token must parse strictly as the acceptance above — seven fields, that domain, version `1`, canonical decimals, a valid window — else `validation_error`. It must then name **exactly** the pending entry, one of an earlier declaration version not counting: account, device, fingerprint, `not_before`, `not_after`. Pending is copied over active in one keyring write and the pending slot is emptied; `promoted: true`. **Before that write** (0.0.50), every KeyPackage pool entry not minted under the promoted leaf is deleted: the previous leaf's entries, and any entry a Keeper before 0.0.50 wrote without recording its leaf, which is treated as belonging to no leaf. The server stops serving the previous leaf's unconsumed KeyPackages once the new declaration supersedes it, so both sides drop them together; a Welcome already on its way to one of them fails with `CHAT_MLS_WELCOME_UNUSABLE`. The pool goes first and the keyring second, under the same lock: if the pool write fails the call is `storage_failure` with pending still pending and the active slot untouched, and a retry of the same acceptance runs the whole promote again. A crash between the two leaves the old leaf active with its entries already gone, which the server agrees with; the other order could leave the new leaf active beside the old leaf's entries. An account with no chat state seal key has no pool, and none is created. A token naming the **current active** entry is a duplicate promote (a retry after a lost response) and succeeds with `promoted: false` and no write, even while a newer rotation is pending. Anything else is `validation_error` and changes nothing. Not on the MCP surface.|
|`mls_leaf_abort`|`account_id`, `binding_generation`, `pending_signature_key_fingerprint`|`{ aborted }`|App only, behind the chat runtime lease and the chat login generation like every gated action. Discard the pending entry the caller names, for the sign-in it names: `account_id` and `binding_generation` as `mls_leaf_status` reported them, and the pending entry's fingerprint as it reported it. Under the leaf lock, which is also the lock the account binding is written under, the Keeper deletes the pending entry and its staged Key Transparency event only when the account binding is present, not signed out, for `account_id`, at `binding_generation`, this device has an id, and the pending entry belongs to that account and this device and holds the key `pending_signature_key_fingerprint` names. Otherwise nothing is deleted: a binding that is signed out, for another account or at another generation is `CHAT_MLS_LEAF_BINDING_STALE` (a stale App after a sign-out or another sign-in); no pending entry, or one holding another key or of another account or device, is `CHAT_MLS_LEAF_PENDING_CHANGED` (it was promoted, replaced, aborted already, or a newer declare took its place since the caller read the status). A malformed request is `validation_error`. Success is always `aborted: true`. The active entry is never touched. A pending entry of an earlier declaration version can be named and removed; one whose declaration is damaged is `storage_failure` and stays. No online decision: the API defines no authority for it; the binding above is local. Not on the MCP surface.|
|`mls_leaf_status`|`account_id`|`{ account_id, binding_generation, has_active, active_signature_key_fingerprint, active_not_after, has_pending, pending_signature_key_fingerprint, pending_not_before, pending_not_after }`|App only (a Native Messaging frame is refused); on `/v1/chat/mls_leaf_status` the chat login generation header must be current. Which entries exist, by fingerprint and window; no key, no declaration. Answered only while the account binding is present, not signed out and for `account_id`, on a device with an id; otherwise `CHAT_MLS_LEAF_BINDING_STALE` with no data. A record of another account or device is not reported, nor is one of an earlier declaration version. `account_id` and `binding_generation` name the sign-in the answer is for; an abort decided on it carries them back. The pending window is what tells the caller the server will no longer take a retry. Not on the MCP surface.|
|`mls_leaf_handover_sign`|`account_id`, `old_signature_key_fingerprint`, `new_declaration` (a declaration as `mls_leaf_declare` returns it), `expires_at`|`{ handover: { account_id, old_device_id, old_signature_key_fingerprint, new_device_id, new_signature_key_fingerprint, issued_at, expires_at, signature } }`|App only (a Native Messaging frame is refused). (0.0.55, design Q1) **The old device's approval of a takeover.** This device holds the seat — its active leaf is the one every group tree holds for the account — and a person on it approved the takeover request the app shows. Before signing the Keeper checks, against what it holds: a usable active leaf for `account_id` (`not_found` otherwise, also for one of an earlier declaration version), which is the leaf `old_signature_key_fingerprint` names (checked under the leaf lock the signing key is read under, so a leaf replaced since the request was prepared signs nothing); `new_declaration` is a `rotate` for `account_id`, for **another** device, not yet ended, whose signature verifies under **this device's** account public key; and `now < expires_at <= now + 600 + 60`, where `expires_at` is the takeover request's own expiry. Any of those failing is `CHAT_MLS_HANDOVER_INVALID` and signs nothing; a malformed declaration, one of an earlier version or with another `signature_key_alg` included, is `validation_error` before anything is read. `issued_at` is now, and the handover's `expires_at` is `issued_at + 604800` (7 days, lv97), not the request's `expires_at`: the request window bounds when this device approves, the handover's window bounds when a replacement may be admitted. The signature is Ed25519 with the active leaf's key over `dragpass.mls.leaf.handover\|1\|<account_id>\|<old_device_id>\|<old_signature_key_fingerprint>\|<new_device_id>\|<new_signature_key_fingerprint>\|<issued_at>\|<expires_at>` (nine items, no trailing newline), standard Base64. Not gated by a server challenge: without a declaration this account's key signed there is nothing to approve, and a server can only relay one. Not on the MCP surface.|
|`mls_key_package_generate`|`challenge_token`, `server_signature`, `server_key_version?`, `account_id`, `device_id`, `count` (1..32)|`{ key_packages: [{ key_package_b64, not_after }], leaf_signature_key_fingerprint }`|Produce `count` single-use KeyPackages for this device's **active** leaf, each carrying the active declaration in the `0xF0D0` LeafNode extension, for the caller to upload. **Gated by a purpose-bound challenge, like `mls_leaf_declare`** (0.0.45; it was the conversation-state permit, which a new device with no conversation cannot have, so it could never make the KeyPackages it needs to be added to its first one). The server signature over `challenge_token` must verify, and then the token must be exactly `dragpass.mls.keypackage.challenge\|1\|<account_id>\|<device_id>\|<nonce>\|<expires_at_unix>` — six fields, that domain, version `1` — for the request's account and device, refused at `expires_at` and more than 300 + 5 seconds ahead, exactly the leaf challenge's rules. A leaf challenge does not open this gate and this challenge does not open the leaf gate. ariadne consumes it with the upload (`POST /account/mls-key-packages`). Every refusal is `validation_error` (the signature itself `crypto_failure`). The active leaf must have been declared for the same account and device (`validation_error` otherwise); no active leaf — none, only a pending one, or one of an earlier declaration version — is `not_found`; an active declaration whose `not_after` has passed is `validation_error` (rotate first). Each KeyPackage ends at the declaration's `not_after` when that comes before 89 days, and `not_after` in the response is the real value, which is what the upload declares. The private keys are sealed into the owner's KeyPackage pool before the response is built; if that write fails the call fails and nothing is returned. Each pool entry records the signature key fingerprint of the leaf it was minted under (0.0.50), strictly decoded (absent, or exactly 64 lowercase hex digits), so `mls_leaf_promote` can drop exactly the previous leaf's entries. `leaf_signature_key_fingerprint` (0.0.47) is the lowercase hex SHA-256 of the raw Ed25519 key every returned KeyPackage was built for, which is the active declaration's `signature_key_fingerprint`. The caller passes it to `POST /account/mls-key-packages`, and the server refuses the upload unless it is the fingerprint of the account's live declaration: the server cannot parse a KeyPackage, and without it a batch built for one leaf would be filed under whichever declaration is live when the upload arrives. The active slot is read once, and everything from that read to the pool write runs under the personal key bundle lock that `mls_leaf_declare` and `mls_leaf_promote` take, so a promote in another process lands before the read or after the pool write, never in between (0.0.47). A build without the MLS library is `CHAT_MLS_CAPABILITY_REQUIRED`. A KeyPackage over 8192 bytes fails the call rather than being dropped. Not on the MCP surface.|

|Code|Trigger|
|---|---|
|`CHAT_MLS_LEAF_UNTRUSTED`|A leaf that would enter the group is not vouched for by its account: no declaration, a malformed one, a signature that does not verify, a declaration for another account, device or key, a superseded declaration (on a leaf already in a Welcome's tree, only once the 7-day grace period since the newer one was first seen has passed; 0.0.48), or an account whose key the pin reports as `changed`. Nothing was applied and nothing was recorded. When the cause is a changed account key, `data` carries `{ observed_fingerprint, pinned_fingerprint }` as `peer_key_changed` does, so the UI can offer design §5.5's three paths. There is no "ignore and continue".|
|`CHAT_MLS_KEY_TRANSPARENCY_UNVERIFIED`|A trust file is loaded and an entering leaf, or an account-key rotation it rests on, has no matching log proof, or the proof, the log signature or the 2-of-3 witness quorum does not verify, or the checkpoint is stale. Nothing was applied. See "Key Transparency".|
|`CHAT_MLS_KEY_TRANSPARENCY_FORK`|The proof's checkpoint is inconsistent with, or older than, the one this Keeper persisted. Nothing was applied.|
|`CHAT_MLS_KEY_TRANSPARENCY_TRUST_INVALID`|A trust file is configured but could not be read or parsed. Every entering leaf is refused until it is fixed; there is no fallback to TOFU.|
|`CHAT_MLS_CAPABILITY_REQUIRED`|This Keeper was built without the MLS library.|

### Recovery (Phase 2)

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`recoverysign`|`challenge_token`, `signature`, `recovery_handle`, `server_key_version?`|`{ signature }`|Sign challenge, an opaque token (the form in "Challenges" under "An account's two keys"), with the recovered OLD signing key (the bundle is held in Keeper memguard via handle). `signature` (request) = server signature over `challenge_token`. `signature` (response) = OLD privkey signature over `challenge_token`.|
|`recovery_session_open`|`challenge_token`, `signature`, `wrapped_keeper_b64`, `wrap_key_b64`, `server_key_version?`|`{ recovery_handle, expires_at_ms }`|Verify challenge, decrypt the recovery bundle (both private keys) into memguard, return opaque handle. No private key crosses IPC.|
|`recovery_session_close`|`recovery_handle`|_empty_|App only (a Native Messaging frame is refused). Discard handle. Idempotent (no error if handle absent).|
|`auth_recovery_begin`|`alias`, `recovery_key`|`{ recovery_auth_seed, entered_recovery_key_handle, entered_recovery_key_expires_at_ms }`|App only (a Native Messaging frame is refused). Accepts the RK24 entered in the App, derives only the server authentication seed, and immediately stores the RK24 behind an opaque short-lived handle for the prepare step. The response never contains RK24 or its wrap key.|
|`auth_recovery_prepare`|`alias`, `entered_recovery_key_handle`, `challenge_token`, `signature`, `wrapped_keeper_b64`, `recovery_key_version`, `server_key_version?`, `new_recovery_key`, `account_id`, `rotated_at`|`{ old_challenge_signature, recovery_handle, recovery_expires_at_ms, new_publickey, new_encryption_public_key, new_encryption_key_signature, new_encryption_key_alg, new_recovery_auth_seed, new_recovery_wrapped_keeper, new_recovery_key_version, rotation_statement }`|App only (a Native Messaging frame is refused). Verifies the server-signed recovery challenge, restores both old private keys into a recovery session, and derives the replacement identity material from a request-only new RK24. Forwards `account_id` / `rotated_at` to the keypair step and returns its `rotation_statement` (0.0.31). The same 300s `rotated_at` bound applies and is checked before the recovery session opens, so a refused date does not consume the entered-key handle. There is no `recovery_handle` on this request surface: the composite opens its own session and uses that handle, so there is nothing for a caller to substitute. The new signing and encryption keys are **staged** in the recovery pending slots, not made active: the active keys, the session code and every other slot keep their bytes until `savesessioncode` opens the server's session code with the staged encryption key. Every refusal (server signature, `rotated_at`, a wrong RK24, an unreadable recovery bundle, a malformed new RK24) happens before the stage, so the keyring is byte-identical afterwards. A retried prepare replaces only the staged keys, and is `account_key_staged` while their promotion is unfinished. `challenge_token` must be an opaque token (the form in "Challenges" under "An account's two keys").|
|`org_emergency_seed_derive`|`org_id` (lowercase UUID), `code`|`{ seed }`|App only (a Native Messaging frame is refused). Derives the organization emergency recovery code seed `HKDF-SHA256(Normalize(code), salt="org:"+org_id, info="dragpass-org-emergency-auth-v1", L=32)`, Base64. The code is normalized like an RK24 and zeroized after use. Writes no Keychain slot and opens no handle: the code is not something the device holds. Golden vector: `internal/keystore/testdata/org-emergency-code-v1.json` (shared with ariadne and dragpass).|
|`auth_recovery_abort`|`new_public_key`|`{ discarded }`|App only (a Native Messaging frame is refused). After the server refused a recovery, drops the staged keys if their signing public key is `new_public_key`, returning the keyring to its pre-prepare bytes. Keys staged by a later prepare are left alone. Idempotent. Refused with `account_key_staged` while their promotion is unfinished.|
|`auth_login_pending_sign_alias`|`alias`|`{ timestamp, candidates: [{ public_key_fingerprint, signature }] }`|App only (a Native Messaging frame is refused). Sign-in for a device whose signup or recovery the server accepted but whose page was lost before `savesessioncode` promoted the staged key. Signs `alias:timestamp` (the `signaliaswithtimestamp` payload, Keeper clock) with each staged signing key: the recovery one first, then the one in the pending slot. `public_key_fingerprint` is the account key formula. No staged key → `not_found`. Writes nothing.|
|`auth_login_pending_sign_challenge`|`challenge_token`, `signature`, `server_key_version?`, `account_key_fingerprint`, `account_key_signature`, `account_key_server_key_version?`, `password`, `encrypted_dek_b64`|`{ signature }`|App only (a Native Messaging frame is refused). Signs the login challenge, an opaque token (the form in "Challenges" under "An account's two keys"), with the staged key the server says the account holds. Both server signatures must verify: `signature` over `challenge_token`, and `account_key_signature` over `"dragpass-login-account-key-v1\n" + challenge_token + "\n" + account_key_fingerprint` (ariadne's App-mode `/auth/login/request`), so the caller cannot choose the key. A fingerprint that is the active key's is `validation_error` (sign in normally), unless a stopped promotion left that key unusable, which this sign-in resumes; one that is no staged key's is `not_found`. Then `password` must open `encrypted_dek_b64` (the server's password-wrapped DEK), else `password_invalid`; nothing is stored. Only then is the challenge signed. Every refusal leaves the keyring byte-identical. Promotion stays in `savesessioncode`, which the App calls with the session code from `POST /account/session-code`: the staged keys become active only if that session code opens with the staged encryption key.|

### Operator recovery proof (unreleased, lv280)

A DragPass operator who is alone proves the recovery key (RK24) of an account
for an operator ceremony. The RK24 is typed only into `dragpass-keeper operator
recovery-key`, in a terminal. No request, answer, message or log line of Keeper
has a field for it. This is not an account recovery: nothing here writes a
keyring slot, and the values of the two cannot stand in for each other.

**Key pair.** `seed = HKDF-SHA256(Normalize(RK24), salt = "operator:" +
derivation_account_id, info = "dragpass-operator-replacement-proof-v1", 32
bytes)`; the key pair is Ed25519 from `seed`. The server holds the public key,
recorded beforehand (the verifier). The derivation needs no account on this
machine.

**Request.** One line, signed by the server key:

```text
dragpass.operatorrecoveryproof|1|<challenge id>|<step>|<deployment id>|<account id>|<derivation account id>|<operator id>|<replaced operator id>|<generation>|<ceremony id>|<console origin>|<account key fingerprint>|<verifier fingerprint>|<wrapped key hash>|<issued>|<expires>
```

Exactly 15 fields after the prefix, each in its one form:

|Field|Form|
|---|---|
|every id|lowercase hyphenated UUID, not nil|
|`step`|`record`, `start`, `complete`, `generation_claim` or `generation_complete`|
|`generation`|decimal from 1 to 4294967295, no leading zero or sign|
|console origin|`https://<lowercase DNS name with a dot>[:port]`, nothing after it|
|account key fingerprint|SHA-256 of the account's public key PEM, 64 lowercase hex|
|verifier fingerprint|SHA-256 of the raw 32-byte Ed25519 public key, 64 lowercase hex|
|wrapped key hash|SHA-256 of `recovery_wrapped_keeper` over its stored Base64 text, 64 lowercase hex|
|`issued`, `expires`|Unix seconds, decimal; `expires` is after `issued` by at most 600|

|Step|Account, operator|Derivation account|Replaced operator, generation|Verifier fingerprint|Wrapped key hash|
|---|---|---|---|---|---|
|`record`|the signed-in operator's|the same account|`-`|`-`|set|
|`start`, `complete`|the signed-in operator's|the same account|`-`|set|`-`|
|`generation_claim`, `generation_complete`|the candidate's, who is signed in|another account, the replaced operator's|both set; the replaced operator is not the new one|set|`-`|

The proof is the Ed25519 signature over the exact request bytes.
`testdata/operator-recovery-proof-v1.json` holds the vectors of the derivation
and of each step; ariadne carries the same file.

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`operator_recovery_proof_open`|`challenge_token`, `signature`, `server_key_version?`, `wrapped_keeper_b64` (only for `record`)|`{ expires_at_ms }`|App only. Checks the form and the step's rules, the server signature, the times (`issued` at most 5 s ahead of this computer's clock; otherwise the refusal says to check the clock), that `wrapped_keeper_b64` hashes to the signed hash, and that the account id and the account key fingerprint are those of the account this device is signed in to. Then it keeps the request, in memory only. One request is open at a time and the latest wins; opening the open one again is accepted. A request that was answered or cancelled does not open again in this process.|
|`operator_recovery_proof_result`|`challenge_id`|`{ state, proof?, verifier_public_key?, verifier_signature? }`|App only. `state` is `waiting`, `done`, `cancelled` or `expired`. `done` is given once, with `proof` (Base64 of the 64-byte signature, not logged) and `verifier_public_key` (Base64 of the raw 32 bytes); asking again is `not_found`. A proof not fetched before the request expires is dropped.|

Both refuse when the device is no longer signed in to the request's account or
holds another account key. Refusals: `validation_error` for the form, the
times, the account and a used request; `crypto_failure` for the server
signature; `storage_failure` when the keyring cannot be read; `not_found` when
no such request is open.

`verifier_signature` is set only for `record`: the account key signs
`dragpass.operatorrecoveryverifier|1|<challenge id>|<verifier_public_key>`
(RSA-PSS, SHA-256, Base64). The signature binds the verifier to a holder of the
account key. It does not prove that the account's recorded RK24 was typed,
because `auth_recovery_reissue_prepare` gives a paired App the account's
signing key (with its encryption key) wrapped under a recovery key of the
App's choosing (see the limit under
"Operator command channel"). The command makes this signature with the account key it opened with the
typed RK24, and only when that key has the fingerprint in the request. The
running Keeper verifies it with the public key of the signed-in account and
signs nothing itself.

**Every other action refuses such a request.** The shared check of a
server-signed token (`verifyServerSig`) answers `validation_error` for any
token that begins with `dragpass.operatorrecoveryproof|`, in any version, and
`operator_recovery_proof_open` takes no other token.

**The command.** `dragpass-keeper operator recovery-key` takes no arguments. It
refuses (before it reads anything) when its input or its output is not a
terminal. It reads the open request from the running Keeper, shows the purpose,
the console origin, the deployment, the ceremony, the operator, the account and
the expiry, and for a generation step also the generation, both accounts and
the replaced operator, then the request code, and asks for `yes`. Only then does
it ask for the key, with the echo off. It checks the typed key itself: for `record` the key must open
`wrapped_keeper_b64` (salted with the alias of this device's signed-in account)
and the signing key in that recovery bundle must have the account key fingerprint; for every other step
the derived public key must have the verifier fingerprint. A key that does not
match stays in the command. After five the command cancels the request, as it
does for any answer but `yes`, Ctrl+C, the end of the input, SIGTERM, SIGHUP
and SIGQUIT. When the request expires at the key prompt, the command says so,
keeps the echo off and discards what is typed until Enter, Ctrl+C or 30 seconds,
and then ends. However it ends, it puts the terminal back as it was and discards
what was typed but not read. What is typed after that goes to the shell: the
rest of a key when the person types on after Ctrl+C, after another signal or
after those 30 seconds. An end that it cannot catch (SIGKILL) leaves the echo
off and the request open until it expires.

**What the person compares.** The command prints two values that the operator
console shows too:

```text
Request code: 3f9a-0c21
Continue only if the operator console shows the same request code.
```

```text
Recovery key fingerprint:
  <64 lowercase hex>
The operator console shows this fingerprint when the second security key
confirms the recording; use that key only if the two are the same.
```

- The request code is the first eight characters of the challenge id, in two
  groups of four. It stands right above the first prompt, at every step. Two
  console sessions of one account can ask for requests that are the same in
  everything else the command shows, and the code tells them apart. A challenge
  id is always a lowercase UUID, so the code is always eight lowercase hex
  digits; a request with any other id is refused and nothing of it is printed.
- The recovery key fingerprint is the verifier fingerprint of the public key
  just made: SHA-256 of the raw 32 bytes, in lowercase hex. It is printed only
  at `record` and only after the running Keeper took the proof. It is the hash of
  a public key; nothing else derived from the recovery key is printed.

The limit: both values help only a person who compares them. Keeper does not
know what the console shows and does not ask whether the values are the same.

On macOS and Linux the command ignores Ctrl+Z from the first key prompt on,
because a shell turns the echo on when it brings a stopped command back. After a
SIGSTOP, which cannot be ignored, it turns the echo off again as soon as it
continues. Until then the terminal is the shell's: the part of a key typed
before the stop can be taken by the shell as input, shown, and run as a command
at the next Enter, and what is typed while the command is stopped can show. SIGTTIN and SIGTTOU stop it as
they stop any program, so in the background it neither reads the terminal nor
changes its mode. Windows has no such stop: there Ctrl+Z is a typed character or
the end of the input, which cancels.

**Memory of the command.** After each try it wipes the typed line (held in
protected memory), the normalized key, the wrap key, the opened recovery bundle
and the PEMs of both keys in it (it uses only the signing key), the private integers Go exposes of the parsed account key, the
seed and the Ed25519 private key. Not wiped, and possibly in its memory until
the process exits: the copies of the account key that decoding and parsing its
PEM make, and the one Go's RSA implementation keeps for its own use (all three
for `record` only); the expanded form of the Ed25519 key that Go's
`crypto/ed25519` caches; the AES key schedule expanded from the wrap key; and
the internal state of HMAC, HKDF and PBKDF2. The
Ed25519 key is an ordinary slice and not in protected memory, because that cache
fails on such memory. The process exits right after the last try. Core dumps are
turned off on macOS and Linux, with a warning if that fails; on Windows Keeper
does not change how the system handles a crash. None of this protects against
another process of the same OS user that reads its memory, replaces the program
or records the terminal.

### Group DEK

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`group_rewrap_prepare`|`operation`, `source_kind`, `token_id`, `session_issued_at_nanos` (decimal string), `member` (`dek_rewrap_for_member` request fields) or `many` (`dek_unwrap_and_rewrap_for_many` request fields)|`{ challenge, operation, org_id, group_id, dek_version, source_kind, source_grant_digest, source_policy, output_policy, request_digest, recipients_digest, recipient_account_id?, recipient_key_fingerprint? }`|App only. Records one exact member or ordered batch rewrap in a process-local, one-use challenge. It reads no private key, consults no peer pin, and creates no wrapped output. A nested request with a wrap that has no known label is `validation_error` (see "Wrap labels"). The challenge alone grants no rewrap authority.|
|`dek_rewrap_with_old_key_to_self`|`challenge_token`, `signature`, `recovery_handle`, `encrypted_group_dek`, `wrapping_alg`, `server_key_version?`, `grant_context?` (0.0.58)|`{ new_encrypted_group_dek, wrapping_alg }`|App only (a Native Messaging frame is refused). The recovery rewrap without a caller-chosen target. Unwraps with the recovered OLD encryption key behind `recovery_handle` and wraps to this Keeper's **active** encryption key. Refused while a recovery is still staged (the server has not been seen to accept the new key) and when the active key is still the recovered one, so the OLD key cannot place a grant anywhere but the account's own new key. The App path uses only this form. (0.0.58) `grant_context` opens and rewraps under the grant's label (see "Audit-only Group DEK versions").|
|`group_dek_generate_and_open`|`my_public_key`, `grant_context?` (0.0.58)|`{ group_handle, expires_at_ms, encrypted_for_me_b64, wrapping_alg }`|App only (a Native Messaging frame is refused; see "Group DEK rewrap targets"). Generate new 32B Group DEK + register as session + RSA-wrap with this Keeper's own encryption key. raw never leaves. `my_public_key` names whose key is meant and must be this Keeper's own signing key (see "Group DEK rewrap targets"); any other key is `validation_error` and no handle is opened. (0.0.58) With an `audit_only_v1` `grant_context` (the version the DEK will become) the wrap carries the grant label, the handle is audit-only, and Keeper opens its own wrap with its active encryption key before answering, so a grant nobody can open is never handed out.|
|`dek_rewrap_for_member`|`wrapped_for_me_b64`, `wrapping_alg`, `other_public_key`, `other_encryption_public_key`, `other_encryption_key_signature`, `owner_account_id`, `other_account_id`, `grant_context`, `operation`, `source_kind`, `decision`, `rotation_statements?`, `enrollment_evidence?`, `encryption_key_evidence?`|`{ encrypted_for_other_b64, wrapping_alg, pin_enforced, pin_state? }`|App only (a Native Messaging frame is refused; see "Group DEK rewrap targets"). The external action refuses a missing, invalid, expired, replayed, or request-mismatched server-signed decision before consulting a peer pin or unwrapping the source. The decision must match a pending process-local challenge, the live account binding, the exact source, recipient, grant context, operation and ordered recipient digest. A valid decision is consumed once. After authorization, the existing pin and unwrap checks still apply; an unexplained key change, an encryption key the peer's signing key does not vouch for, or a second one it does vouch for, closes the action with `peer_key_changed` and no wrap output. The raw Group DEK stays inside Keeper. Request capped at 512 KiB before decode. The App uses distinct decisions for the default-group invite (`member_invite` / `stored_member`), retained invite backfill (`member_backfill` / `retained_member`), and current or retained key refresh (`member_key_refresh_current` / `stored_member`, `member_key_refresh_retained` / `retained_member`). Backfill requires a pending invite and a policy permitting historical access. A key refresh requires an existing active target grant; it cannot create an older entitlement. The source grant and version must remain valid through the decision lifetime and the server revocation rounding/latency margin. New-key distribution uses a distinct generated-source batch decision; a member decision cannot authorize it.|
|`dek_rewrap_to_pending_key`|Keeper-bound `{ wrapped_for_me_b64, wrapping_alg, other_public_key, grant_context? }`|`{ encrypted_for_other_b64, wrapping_alg }`|App only. Used solely by the account-key rotation route after a pending key has been staged. Keeper supplies the pending signing public key and wraps to the pending encryption key; the App cannot choose a recipient key. This action cannot name another account and is not exposed to Native Messaging.|
|`dek_unwrap_and_rewrap_for_many`|`wrapped_for_me_b64`, `wrapping_alg`, `recipients[]` (`{ account_id?, public_key, encryption_public_key?, encryption_key_signature?, rotation_statements?, enrollment_evidence?, encryption_key_evidence?, org_archive? }`); `owner_account_id?`; `operation?`; `source_kind?`; `decision?`; `source_handle?`; `grant_context?` (0.0.58, every new wrap carries its label); `narrow_to_decrypt_only?` (0.0.58, bool: wrap every recipient under the `decrypt_only_v1` label of the same org / group / version instead; requires a `legacy` `grant_context`)|`{ encrypted_for_recipients_b64[], wrapping_algs[], pin_enforced, pin_states[]? }`|App only (a Native Messaging frame is refused; see "Group DEK rewrap targets"). The external action requires an exact prepared challenge and a server-signed batch decision before peer pin or DEK unwrap. Preparation binds the full ordered recipient list, source grant and output policy. The API issues current-version rotation decisions for the complete current member and archive set, and audit relabel decisions for the complete active retained-grant holder set. App requests both kinds before execution; archive and quorum actions remain outside this gate. The direct composite handler is not exposed by dispatch. Once an authorized batch path is connected, its cryptographic behavior is: unwrap my wrapped Group DEK once, RSA-OAEP re-wrap to each recipient's encryption key (`encryption_public_key` and `encryption_key_signature` are required for a peer) or to the org archive key; response lists are parallel to the request recipients, `wrapping_algs` included, which is always present. raw unwrapped once, stays in Keeper memory only. Used by the App's rotation to wrap the OLD Group DEK to every member + the archive key without the raw entering the JS heap. `recipients[]` is the pin-enforced shape (0.0.31); the pre-0.0.31 flat `recipient_public_keys[]` was removed in 0.0.58, and a request carrying only it has no recipients and is `validation_error`. With KT configured, first pins require a matching witnessed enrollment proof, and every encryption key its own log proof (see "The encryption key's log proof"). **Every recipient is judged before the first wrap**, so one refusal produces no partial output — a rotation that wrapped some members and refused others would split the org. A recipient with no `account_id` reports `exempt` and must be this Keeper's own key, or carry `org_archive: true` (at most one such recipient, with no chain, log evidence or encryption key fields): the org archive key, a resource rather than an account, which Keeper does not check (see "Group DEK rewrap targets"); any other account-less key is `validation_error` before the grant is unwrapped; several exempt recipients in one call are fine, but a non-empty `account_id` may not repeat, since the parallel lists would report two states for one peer and the second check would judge the first one's freshly written pin. Max 64 recipients, 32 statements each, 512 KiB per request.|
For `rotation_new_dek` / `keeper_generated`, Keeper records the digest of its own freshly wrapped DEK on the live handle, with the generating account, binding generation, group, version, and grant policy. Preparation and execution require that handle and exact ciphertext; an existing grant cannot be declared as a generated source. The API authorizes the next version, current recipient set, registered recipient keys and rotation policy. A process restart or handle expiry loses this provenance and the operation must start again from current server state. A signed decision is one use and is consumed before pin checks and unwrap. A prepared challenge expires after ten seconds measured by the local monotonic clock, independently of server wall-clock skew. Both external rewrap actions check the signed expiry and the original challenge deadline again before returning wrapped output; a decision that expires during key access or cryptography returns no output and its challenge remains consumed. Already submitted rotations must be discovered from server state before a new attempt; a lost response does not make the old decision reusable.

|`group_encrypt`|`group_handle`, `plaintext_b64`|error|(0.0.60) Refused with `TOKEN_LEGACY_REFUSED`: a token sealed without AAD has no authenticated expiry and no action opens it. Use `group_encrypt_bound` ("Bound drag tokens").|
|`group_encrypt_bound`|`group_handle`, `org_id`, `group_id`, `dek_version`, `audit_table_id?`, `token_expiry`, `plaintext_b64`|`{ iv_b64, ciphertext_b64 }`|(0.0.60) Seal a bound drag token under the raw Group DEK with the Keeper-built bound AAD ("Bound drag tokens"). Refused on an audit-only handle (`GROUP_POLICY_AUDIT_ONLY`) and a decrypt-only one (`GROUP_POLICY_DECRYPT_ONLY`). `plaintext_b64` is `secret`.|
|`group_encrypt_with_aad`|`group_handle`, `plaintext_b64`, `aad_b64`|`{ iv_b64, ciphertext_b64 }`|AAD-binding variant of `group_encrypt`. Binds the caller-supplied `aad_b64` (canonical context `scope_id\|entry_id\|payload_kind\|schema_version\|dek_version`; `scope_id` is `org_id` for org scope and `account_id` for personal scope, and the org serialisation is byte-identical to the older `org_id` form) into the GCM tag, so a ciphertext cannot be opened under a different context — a swap guard for sealed credential payloads. `aad_b64` is **required** (empty is what `group_encrypt` covers) and is public context material, not secret. Open with the byte-identical AAD to decrypt. `plaintext_b64` is `secret`; response is public material. plaintext / raw Group DEK echoed 0 times. (0.0.58) An AAD starting with a domain Keeper builds itself (`dragpass.drag.`, `dragpass.message`) is `validation_error`, in every Base64 alphabet; the credential sinks refuse the same. Allowed on an audit-only handle (the credential AAD is its own domain).|
|`dek_unwrap_and_encrypt_with_aad`|`encrypted_dek_b64?`, `plaintext_b64`, `aad_b64`|`{ iv_b64, ciphertext_b64 }`|Personal-scope sibling of `group_encrypt_with_aad`. Unwraps the device-wrapped personal DEK (device key from the Keychain, never IPC) and seals under it while binding the caller-supplied `aad_b64` (canonical context `account_id\|entry_id\|payload_kind\|schema_version\|dek_version`) into the GCM tag. Same swap guard, different key source. `aad_b64` is **required** (empty is what `dek_unwrap_and_encrypt` covers) and is public context material. `plaintext_b64` is `secret`; response is public material. plaintext / raw DEK echoed 0 times. (0.0.58) Empty `encrypted_dek_b64` uses the device master in the `personal_device_wrapped_dek` slot (see `dek_unwrap_and_encrypt`). A supplied `encrypted_dek_b64` serves this call only and is never written to the slot; before 0.0.58 it was, which `personal_dek_adopt` replaces.|

### Group session (Phase 12c)

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`group_session_open`|`encrypted_group_dek`, `wrapping_alg`, `org_id?` (0.0.58), `grant_context?` (0.0.58)|`{ group_handle, expires_at_ms }`|Unwrap with active privkey, store in memguard, return opaque handle. The only Group DEK open path — raw Group DEK never crosses IPC. `org_id` (lowercase UUID) names the org whose grant this is; Keeper cannot check it against the DEK; without `grant_context` nothing reads it. (0.0.58) `grant_context` opens the grant under its label and the handle keeps the policy for its life; an `audit_only_v1` grant that does not open under its label is `GROUP_GRANT_POLICY_MISMATCH`. With both, `org_id` must equal `grant_context.org_id`.|
|`group_session_close`|`group_handle`|_empty_|Discard. Idempotent. The pending challenges bound to the handle (secure-message reveal, Group display, change baseline and comparison) are dropped with it. Reads no keyring item: it runs on a locked Linux keyring without the unlock wait (see "Keyring unlock on Linux").|

### Group DEK rewrap targets

A Group DEK wrapped to a key the caller holds lets the caller open every
bound token of that version offline, outside the expiry and display checks
Keeper makes. Two rules keep that from a Native Messaging caller, which can
be any same-user process that starts Keeper on stdio:

- **App only.** `group_dek_generate_and_open`, `dek_rewrap_for_member`,
  `dek_rewrap_to_pending_key` and `dek_unwrap_and_rewrap_for_many` run only for the paired App (local RPC
  session). A Native Messaging frame (stdio, proxied, or a standalone host) is
  refused with `chat_app_caller_required` before the handler runs. The
  archive re-grant, quorum and split actions were already App-only. A
  `keeper_e2e` build serves the generate, member and batch wrap actions to Native Messaging for the
  Extension's E2E organization fixtures; no environment variable or config
  value does so in a release build.
- **Named or own target.** A target that carries an account id is judged by
  that account's peer key pin (see "Peer account key pins"). A target with no
  account id must name this Keeper's active signing key or the one staged by an
  account key rotation, compared as parsed keys against the keychain, and is
  wrapped to the encryption key of the same slot.
  `group_dek_generate_and_open` takes only that case for `my_public_key`.
  The one exception is a `dek_unwrap_and_rewrap_for_many` recipient marked
  `org_archive: true` (at most one, no chain, log evidence or encryption key
  fields).
  Anything else is `validation_error` with no output, and the grant is not
  unwrapped.

The archive re-grants name every target's account, the coordinator's own
included. In `archive_quorum_combine_and_rewrap` and the member target of
`archive_unwrap_and_rewrap`, a recipient whose account id equals
`owner_account_id` and whose key is this Keeper's active signing key
(compared as parsed keys) is this Keeper itself: it is wrapped to the active
encryption key in the keychain, is not pinned, needs no Key Transparency
proof or statement, and strict mode does not refuse it. The owner binding
is still checked. Any other key under the owner account, including the key
staged by an account key rotation, is judged by the pin and log proof like
any named peer.

In a rewrap decision the `key_fingerprint` of an account recipient (`kind`
`account` or `self`) is the hex SHA-256 of the SubjectPublicKeyInfo of its
**encryption** key, the key that is wrapped to; for an archive key it is that
key's.

A `keeper_killseam` build (the kill harness, never released) serves every
App-only action to Native Messaging.

Every action above that wraps an existing Group DEK or an archive share to
a key other than this Keeper's own (`dek_rewrap_for_member`,
`dek_unwrap_and_rewrap_for_many`, `archive_unwrap_and_rewrap`,
`archive_quorum_combine_and_rewrap`, `archive_share_rewrap`) runs only with a
server-signed decision for the exact prepared request, verified before any
pin, private-key read or unwrap. `archive_key_split` runs only with a
server-signed `archive_split` decision for the exact prepared request, verified
before any archive private-key read (`archive_split_authority_required`
otherwise).

Accepted gaps:

- A decision proves the server's authority check, not the honesty of the
  server. A malicious or compromised server can sign a decision for any key,
  including the `org_archive` recipient of a batch or an archive handoff
  target. Peer key pins (and Key Transparency when a trust file is
  configured) remain the check on named accounts; the org archive recipient
  has no pin (the "Accepted gap" under "Peer account key pins").
- A first observation of a named account is `tofu`. Without a Key
  Transparency trust file nothing ties the named account id to the key.
- A recipient keeps whatever it legitimately received; a later key rotation
  does not revoke it.

A compromised App, or any process holding a live paired App session, can
therefore obtain a wrap only for a request the server authorized for its
login, and only once per decision. The pairing proof and the App session are
what stand between other local processes and these routes.

### Wrap labels

A wrap names its construction, because neither the recipient's key nor the
bytes of the wrap say how it was made. The party that made the wrap writes
the label; Keeper made every wrap it returns, so every response that carries
one carries its label.

|Label|Construction|Used for|
|---|---|---|
|`rsa-oaep-sha256-2048`|RSA-OAEP with SHA-256|a Group DEK wrapped to an account's encryption key or an archive key|
|`rsa-oaep-sha256-2048-aes-256-gcm`|AES-256-GCM whose key is wrapped with RSA-OAEP and SHA-256|the hybrid envelope of an archive share or a requester proof, to an archive key or a recovery-session key|

**In a response** the label stands beside the wrap as `wrapping_alg` (in
`dek_unwrap_and_rewrap_for_many` as the parallel list `wrapping_algs`). It
comes from the key the value was wrapped to, never from the request.

**In a request** every wrap to open is followed by its `wrapping_alg`, a
required string: absent, `null` and empty are one case, and no default is
assumed. The label never selects an algorithm. Keeper takes that from the key
it opens the wrap with and compares.

- **Unknown label** (neither of the two above, or none): `validation_error`
  naming the field, `<field>: is not a known wrap label`. In a list the field
  carries its index (`rewrapped_shares[1].wrapping_alg`,
  `shares[1].wrapping_alg`, `grants[0].wrapping_alg`). This is the first
  check of each action, before its authorization: no key, pin or other
  keychain item is read, no challenge is consumed and nothing is written.
- **Known label that is not the opening key's**: the answer, and everything
  the action has done by then, is that of a wrap that does not open. The
  grant of an account whose key changed its algorithm is an ordinary stale
  grant.

|Where|Answer to a known label that is not the key's|
|---|---|
|`group_session_open`, `dek_rewrap_for_member`, `dek_rewrap_to_pending_key`, `dek_unwrap_and_rewrap_for_many`, `dek_rewrap_with_old_key_to_self`, `archive_unwrap_and_rewrap`, and the old grant of `archive_quorum_combine_and_rewrap`|`crypto_failure`; `GROUP_GRANT_POLICY_MISMATCH` with a policy-labelled `grant_context`|
|a share of `archive_quorum_combine_and_rewrap`; `archive_share_rewrap`; `archive_share_open_proof`|`crypto_failure`|
|a share or a grant of `archive_quorum_combine_to_staged`|`not_found`|
|the requester proof of `archive_share_rewrap`|`not_found`|

The requester proof inside a share decision, `decision.requester_proof` with
`{ wrapped_key, ciphertext, wrapping_alg }`, was labelled by the server. An
unknown label there is therefore not the caller's malformed request: it is
`not_found`, before the archive key is read or the challenge consumed.

A raw public key says nothing about itself either. `proof_key_alg` beside
`proof_public_key` is `ed25519`; any other value is `validation_error` under
the same rule as an unknown wrap label.

**What a label is bound by.** The request digests only Keeper computes cover
it: a label changed between `group_rewrap_prepare` and the execution is
refused as another request (`not_found`). The texts the server recomputes or
somebody signs do not: the share envelope digest, the split shares digest,
the share request and proof request digests, the requester proof digest, the
share decisions, the rotation texts, the combine source commitment, the
source grant digest and the recipients digest. The label of a share envelope
is thus not authenticated. Changing one can only cause a refusal, since no
reader selects an algorithm by it.

The symmetric wraps (`encrypted_dek_b64`, `device_wrapped_dek_b64` and the
other personal DEK fields) and `encrypted_session_code` have no label.

### Audit-only Group DEK versions (0.0.58)

An org that turns audit mode on rotates its default Access Group DEK to a
version whose policy is `audit_only_v1`. Keeper is the component that enforces
"tokens made with this version are audit tokens": the server declares the
policy and issues the grants, table receipts and decrypt permits, and the
Extension only decides which action to call. Nothing here reaches back. Tokens
made with earlier versions, and devices that already received an earlier
version's grant, keep opening those tokens; a modified Keeper that receives an
audit-only grant can do anything with the DEK.

**Grant context and label.** Every action that unwraps a Group DEK grant takes
an optional `grant_context`:
`{ policy: "legacy" | "audit_only_v1" | "decrypt_only_v1", org_id, group_id, dek_version }`
(lowercase UUIDs, `dek_version` 1..2147483647). Absent or `legacy` is the empty
RSA-OAEP label every grant used before. `audit_only_v1` is the label

```
dragpass.group-dek|1|policy=audit_only_v1|org=<org_id>|group=<group_id>|v=<dek_version>
```

`decrypt_only_v1` is the same canonical with `policy=decrypt_only_v1` (see
"Decrypt-only versions" below).

An audit-only grant does not open under the empty label and a legacy grant does
not open under an audit-only label, so neither the server nor the caller can
downgrade or upgrade a grant's policy, or move it to another org, group or
version: it fails instead. The rewrap actions (`dek_rewrap_for_member`,
`dek_unwrap_and_rewrap_for_many`, `dek_rewrap_with_old_key_to_self`,
`archive_unwrap_and_rewrap`, `archive_quorum_combine_and_rewrap`) wrap their
output under the label they opened the input with; no action takes an output
label. An older Keeper ignores `grant_context`, fails the empty-label open, and
therefore cannot use an audit-only version at all.

**Handle policy.** A handle opened (or generated) under an `audit_only_v1`
context remembers the policy, org, group and version for its life.
`group_encrypt_bound` and `group_decrypt_bound_to_clipboard` refuse it with
`GROUP_POLICY_AUDIT_ONLY` (0.0.60; the AAD-free drag actions are refused on
every handle, "Bound drag tokens"). The credential actions, `group_encrypt_with_aad`,
the Secure Message actions and `message_seal` accept it, because each binds its
own domain. The two audit actions accept only such
a handle, for exactly the org, group and version the request names
(`GROUP_POLICY_NOT_AUDIT_ONLY` otherwise).

**Decrypt-only versions.** When an org switches its default Access Group to an
audit-only version, the legacy versions it retires become `decrypt_only_v1`:
they keep opening the tokens made with them (within the old key retention) but
make no new ones. The switching client rewraps each retired version's grants
with `dek_unwrap_and_rewrap_for_many` and `narrow_to_decrypt_only: true`: the
input opens under its `legacy` context and every output is wrapped under the
`decrypt_only_v1` label of the same org, group and version. Narrowing is the
only way a label changes, and it only narrows: an `audit_only_v1` or
`decrypt_only_v1` input, or no `grant_context`, is `validation_error`.
`group_dek_generate_and_open` refuses a `decrypt_only_v1` context (a new DEK is
never decrypt-only). A decrypt-only grant does not open under the empty label
or the audit-only label (`GROUP_GRANT_POLICY_MISMATCH` under a wrong label,
`crypto_failure` with no context), and every rewrap of it stays decrypt-only.

A handle opened from a decrypt-only grant refuses everything that seals under
the Group DEK with `GROUP_POLICY_DECRYPT_ONLY`: `group_encrypt_bound`,
`group_encrypt_with_aad` and `message_seal`. The audit actions refuse it as
they refuse any non-audit handle (`GROUP_POLICY_NOT_AUDIT_ONLY`). It still
serves `group_decrypt_bound_to_clipboard` (0.0.60; before, the AAD-free
`group_decrypt_to_clipboard`), the credential sinks and the Secure
Message display. This holds only for grants Keeper receives
under the decrypt-only label. A device that kept an earlier, unlabeled copy of
the same version's grant can still open it as `legacy` and seal with it; that
copy cannot be revoked.

**Token AAD and key.** The audit actions never take an AAD or a key. Keeper
builds

```
AAD     = dragpass.drag.audit|1|<org_id>|<group_id>|<dek_version>|<table_id>
key_t   = HKDF-SHA256(ikm = Group DEK, salt = SHA-256(table), info = AAD, L = 32)
```

and seals or opens AES-256-GCM under `key_t` with that AAD. `table` is the
server's 256-byte audit shuffle table for `table_id` (`table_b64`). A token
sealed with the raw DEK (any other action) does not open here, and a token
sealed here opens only with the table it was made with. The token string
format is unchanged (`ENC[v{N}:A={table_id}:O={org}:L=...]`).

**Receipts and permits.** Sealing needs the server's table receipt, opening
needs a decrypt permit. Both are RSA-PSS SHA-256 signatures under a pinned
server key version, over:

```
dragpass.audit.table-receipt|1|table_id|account_id|org_id|group_id|dek_version|table_sha256|issued_at|expires_at|server_key_version
dragpass.audit.decrypt-permit|1|permit_id|table_id|account_id|org_id|group_id|dek_version|table_sha256|issued_at|expires_at|server_key_version
```

`table_sha256` is lowercase hex SHA-256 of the 256 table bytes. A receipt spans
exactly 60 s, a permit exactly 30 s; `issued_at <= now + 5` and `now <
expires_at`. Every field must equal the request (and the table's digest), the
signature must verify under the named version (no fallback), and the
authorization is then consumed in this process: a receipt by `table_id` (one
table seals one token), a permit by `permit_id` (one disclosure opens one
token once). Consumption happens after the signature and before the key is
used, so a forged authorization cannot burn a real one and a tag failure cannot
be retried. The record is process-local and not persisted (a restart inside
the window forgets it; another Keeper process never knew it).

`account_id` must be the account in this device's `account_binding`, and the
binding must not be `signed_out`; this is checked after the field binding and
before anything is consumed. A receipt or permit for another account is
`AUDIT_ACCOUNT_MISMATCH`; no binding, or a signed-out one, is
`AUDIT_ACCOUNT_UNBOUND`. Neither spends the authorization. The binding is a
hint any Native Messaging caller can rewrite (`account_binding_set`), so the
check keeps an honest device from spending another account's authorization
(the server would log that account as the reader or writer); it does not stop
a tampered caller that rewrites the binding first.

Requests are decoded strictly: unknown, duplicate or missing fields and
requests over 1 MiB are `AUDIT_INVALID_INPUT`.

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`group_encrypt_audit`|`group_handle`, `org_id`, `group_id`, `dek_version`, `table_id`, `table_b64` (256B), `token_expiry` (0.0.60), `receipt` (`{ table_id, account_id, org_id, group_id, dek_version, table_sha256, issued_at, expires_at, server_key_version, signature }`), `plaintext_b64`|`{ iv_b64, ciphertext_b64 }`|Seal one drag token. `plaintext_b64` is `secret`.|
|`group_decrypt_audit_to_clipboard`|the token context above, `permit` (`{ permit_id, table_id, account_id, org_id, group_id, dek_version, table_sha256, issued_at, expires_at, server_key_version, signature }`), `iv_b64` (12B), `ciphertext_b64`, `clipboard_ttl_ms`|`{ copied, clipboard_ttl_ms }`|Open one audit token into the Keeper clipboard. No plaintext echoed.|

Golden vectors: `internal/keystore/testdata/audit-dek-policy-v1.json` (the
same file is in ariadne and dragpass).

### Secure message seal (App only, 0.0.58)

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`message_seal`|`group_handle`, `org_id`, `group_id`, `dek_version`, `token_expires_at`, `plaintext_b64` (1..512B)|`{ iv_b64, ciphertext_b64 }`|Seals a Secure Message under the message AAD Keeper builds (`dragpass.message\|1\|...`). App-only. The App's `/v1/message/seal` route uses it; it used `group_encrypt_with_aad`, which now refuses the message domain.|

### Credential Control Plane (MCP)

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`credential_http_request`|exactly one of `group_handle`, `encrypted_dek_b64`, or `use_local_personal_dek=true`; `iv_b64`, `ciphertext_b64`, `aad_b64`, `target_url`, `method`, `header_template` (placeholders only), `query_template?` (placeholders only), `body_b64?`, signed `policy` (version 3)|`{ status_code, headers (redacted), body_b64 (redacted), truncated }`|Decrypt-to-tool HTTP sink. The local personal mode reads the device-wrapped personal DEK from the Keeper Keychain, so MCP receives no DEK material. Verifies the RSA-PSS server policy (version 3 only), checks the payload digest, enforces its exact target and request shape, compares the target as hostname plus effective port (an authority without a port means 443; an `allowed_hosts` entry without a port allows 443 only; HTTPS only, so no other default), compares `target_url`'s raw query byte for byte with `policy.target_query` (no fragment, no empty `?`, printable ASCII only) and the SHA-256 of the exact body bytes with `policy.body_sha256`, consumes the policy's execution nonce, blocks private-network SSRF and redirects, injects the decrypted credential locally, and returns only a bounded redacted response. `header_template` and `query_template` must each equal the signed policy's copy; at least one of the two must be non-empty. Rendered `query_template` values are appended to `target_url`'s query (`target_url` itself is never substituted) and join the redaction set. A transport failure after the request headers were written returns `credential_outcome_unknown`; the request may have reached the target and is not retried. With a personal key source (`encrypted_dek_b64` or `use_local_personal_dek`) the request also carries `execution_confirmation { execution_nonce, entry_id, expiry, signature, server_key_version, signature_alg }`: the server's signature, by the key that signs the policy, over `dragpass.credential-execution-confirmation\|1\|<len>:<execution_nonce>\|<len>:<entry_id>\|<expiry RFC3339>`, issued only while the token and the approval behind the policy are still good, naming this policy's nonce and entry, unexpired and expiring within 2 minutes. Without it the request is refused with `credential_confirmation_invalid` before the nonce is spent; nothing is opened or sent. `credential_exec_request` takes the same field under the same rule.|
|`credential_exec_request`|exactly one of `group_handle`, `encrypted_dek_b64`, or `use_local_personal_dek=true`; `iv_b64`, `ciphertext_b64`, `aad_b64`, `executable` (absolute path), `args?` (argv[1:]), `cwd` (absolute, must exist), `env_template` (placeholders only), signed `policy` (version 3)|`{ exit_code, stdout_b64 (redacted), stderr_b64 (redacted), truncated, timed_out }`|Decrypt-to-tool exec sink (0.0.28). Opens the same sealed payload the HTTP sink opens and injects the decrypted credential into one child process's environment. The signed policy carries `exec_executable` / `exec_argv` / `exec_cwd` / `env_template`, and all four must equal the request exactly or no process starts; the policy's execution nonce is consumed before the payload opens, so one policy starts at most one process — there is no network target to pin here, so what the signature binds is the command a human approved. No shell and no PATH lookup (the executable is spawned by absolute path); the child's environment is a fixed allowlist (`PATH HOME USER LOGNAME SHELL LANG LC_ALL TMPDIR TZ TERM`) plus the injected variable, so the caller's own `DRAGPASS_API_TOKEN` never reaches it; the secret goes to the environment and never to argv; the child runs in its own process group, killed as a group on the 60s timeout and again once the child has exited, so a grandchild left in that group does not outlive the request (one that calls `setsid` escapes); each stream is capped at 1 MiB with `truncated`; stdout and stderr are masked for any echo of the credential. A non-zero exit is data, not an error — it returns on a successful response. Refused with `unsupported` on Windows, which has no process-group kill.|
|`credential_execution_prepare`|none|`{ execution_nonce, expires_at }`|Mints a single-use execution nonce (32 CSPRNG bytes, 43 Base64URL characters) and keeps it in memory, in the App that serves the request, for 10 minutes (at most 256 live; a full map refuses rather than evicts). A Keeper launched for Native Messaging, MCP or `dragpass-run` proxies to the shared owner when one runs, so on one device and OS user those launches share the owner's map. The MCP client sends it with the resolve, the server signs it into the policy (`policy.execution_nonce`), and the two sinks consume it after the request matches the signed policy and before the payload opens. A consumed, expired, or unknown nonce is refused with `credential_nonce_invalid`, so one signed policy is usable once, and only through the nonce map that minted it. A Keeper serving from another map (another device or OS user, a standalone process) or a restarted one has no entry and refuses it; nothing in the signed policy names a device, so that refusal rests on the nonce being absent. Nothing is persisted.|

Signed credential policy, version 3. Keeper accepts only `policy_version: 3`
and refuses any other value before it checks the signature. The signing input
is

```text
dragpass.credential-policy|3|<len>:<execution_nonce>|<len>:<target_query>|<len>:<body_sha256>|<len>:<payload_sha256>|<body>
```

where `<len>` is the byte length, `body_sha256` is the lowercase hex SHA-256 of
the body bytes (empty for no body), `payload_sha256` is the lowercase hex
SHA-256 of IV || ciphertext of the sealed payload the server released with
the policy (lv84; required), and `<body>` is the field list from
`entry_id` through `expiry` plus the optional query-template and exec blocks
(`canonicalCredentialPolicyBody`). ariadne builds the same bytes; both
repositories assert the same literal on a shared fixture.

`policy.signature_alg` is outside the signing input. It must be the signature
scheme of the server key `policy.server_key_version` names (`rsa-pss-sha256`
for an RSA key): that key decides how the signature is verified, and any other
value is `validation_error`. The same holds for the execution confirmation's
`signature_alg` and its own `server_key_version`, refused with
`credential_confirmation_invalid`.

Both sinks compare
SHA-256(IV || ciphertext) of the request with `payload_sha256` after the
request matches the policy and before the nonce is spent, and refuse a
mismatch with `crypto_failure` ("sealed payload is not the one the signed
policy names"): an older ciphertext of the same item, which its AAD would
still open, is never opened under a newer policy. The server releases a
payload only while it was sealed from the item's current token, so the
binding carries that decision to Keeper; it trusts the server's decision and
is no protection against a malicious server.

**Test-only local target.** A build with both `keeper_e2e` and
`keeper_e2e_localtarget` (`make build-e2e-localtarget`) lets the HTTP sink
connect to a loopback address on the ports listed in
`KEEPER_E2E_LOCAL_TARGET_PORTS`, and adds the PEM in
`KEEPER_E2E_LOCAL_TARGET_CA_FILE` to a copy of the system roots. TLS
verification stays on, and the policy, target, query and body checks run
before any connection as in every other build. Every other build keeps the
connect-time refusal of loopback and private addresses and trusts only the
system roots; a release binary refuses to start with either variable set and
`make check-release-no-e2e` rejects the tagged binary.

### Secure message display (app-display plaintext carve-out)

Two actions, one reveal. `message_display_prepare` validates a message context
and mints a one-shot challenge; `group_decrypt_with_aad_for_app_display`
verifies a server-signed permit over that challenge and returns the plaintext.
Both are App-only: the App's `/v1/message/display-prepare` and
`/v1/message/display` routes run them, and a Native Messaging frame is refused
with `chat_app_caller_required` before the handler runs, so the plaintext goes
only to an authenticated App session.

This is the protocol's **only** plaintext-returning response and the first
`TestNoRawSecretInResponseTypes` carve-out since 0.0.11. Every clipboard action
still returns no plaintext, and there is no path from this action to the
clipboard. The approved scope of the exception is exactly
`GroupDecryptWithAadForAppDisplayResponseData.plaintext_b64`. The product-level
security model is the "Secure Message Overlay" section of the control-plane
`docs/agent-guide/security-model.md`.

What keeps it narrow is that the caller never says how the ciphertext is bound.
There is no `aad_b64`, `domain`, or canonical field in either request: Keeper
builds `dragpass.message|1|<org_id>|<group_id>|<dek_version>|<token_expires_at>`
from the structured fields it validated. A drag token (sealed with no AAD) and a
credential payload (sealed under the credential canonical) therefore fail the
GCM tag here even when the caller holds the right handle and names the right
org, group, and version.

Both requests are decoded strictly — unknown fields, duplicate JSON keys (the
nested `permit` included), missing fields, and payloads over 16 KiB are refused
before anything is opened. The dispatcher's shared decoder cannot refuse a
duplicate key, and a duplicate key in a signature-bound request means verifying
one value and decrypting under another, so these two actions own their decode
(`internal/keystore/handlers/strict_json.go`).

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`message_display_prepare`|`group_handle`, `org_id`, `group_id`, `dek_version`, `message_schema_version` (must be `1`), `token_expires_at`, `audit_table_id` (string or `null`, key required either way), `iv_b64` (12B), `ciphertext_b64` (ciphertext ‖ tag, 17..528B)|`{ challenge }`|Mints 32 CSPRNG bytes as unpadded Base64URL (43 chars) and remembers the whole context plus `SHA256(IV ‖ ciphertext ‖ tag)` (lowercase hex) for 30 seconds. Decrypts nothing; the handle is recorded, not opened. The challenge map is process-local and capped at 8 live entries — a ninth concurrent prepare is refused with `MESSAGE_DISPLAY_BUSY` rather than evicting somebody else's pending reveal. Entries are dropped when they expire, when their group handle is closed (`group_session_close` and `device_signout` purge them), and with the process; nothing is persisted.|
|`group_decrypt_with_aad_for_app_display`|the same nine fields, plus `permit`: `{ challenge, account_id, org_id, group_id, dek_version, message_schema_version, token_expires_at, audit_table_id, payload_sha256, issued_at, expires_at, server_key_version, signature }`|`{ plaintext_b64 }`|Opens one message for browser display. `signature` is Base64 RSA-PSS SHA-256 over the 14-item canonical `dragpass.message.display\|1\|challenge\|account_id\|org_id\|group_id\|dek_version\|1\|token_expires_at\|audit_table_id_or_-\|payload_sha256\|issued_at\|expires_at\|server_key_version` (no trailing newline; the schema slot is always `1`; an absent audit table writes `-`), verified under the pinned key of the named version — an unknown version fails closed, never falling back to the active key. The permit, the request, and the remembered challenge must agree field for field including the payload digest; `account_id` has no request counterpart and is held by the signature alone. Window: `issued_at <= now + 5`, `now < expires_at`, `expires_at - issued_at == 30`, plus the challenge's own 30 seconds. `now < token_expires_at` is required with **no** clock grace and re-checked immediately before the response, so a late answer cannot display an expired message. The challenge is then consumed atomically — after the permit verifies, so a bad signature cannot burn somebody's pending reveal, and before the decrypt, so a tag failure cannot be retried against the same authorization. Concurrent replays leave exactly one winner. The plaintext is zeroized after encoding and never logged.|

Domain error codes for these two actions are more specific than the coarse
taxonomy below and travel in the same `error_code` field. They are shared
verbatim with the server and the Extension:

|Code|Trigger|
|---|---|
|`MESSAGE_INVALID_INPUT`|Malformed syntax, wrong size, unknown / duplicate / missing field.|
|`MESSAGE_DISPLAY_BUSY`|The process-local challenge map is full (8 live entries).|
|`MESSAGE_DISPLAY_NOT_AUTHORIZED`|Signature, binding, challenge, permit window, or missing group handle. Deliberately one code for all of them — which check refused is not something an unauthorized caller gets to learn.|
|`MESSAGE_DECRYPT_FAILED`|GCM tag or UTF-8 failure, or a plaintext outside 1..512 bytes.|
|`MESSAGE_EXPIRED`|The message token's own expiry has passed.|

### Conversation state (chat v2 ratchet storage)

Two actions over the sealed directory the MLS actions keep their state in, and
**neither encrypts anything**: `chat_state_read_outbox` returns the bytes a
retransmission must reuse, and `chat_state_purge` erases an account's state.
The storage contract below is the durability and mutual-exclusion layer the
MLS send and receive transactions run on. Getting "who writes what, when"
wrong breaks forward secrecy no matter which library sits on top.

The pre-MLS actions that consumed and marked chain positions by hand
(`chat_state_reserve_send`, `chat_state_commit_outbox`,
`chat_state_mark_received`) were removed in 0.0.57. `mls_encrypt` and the
receive path consume and mark positions inside their own transactions, and no
client called the old actions. An old client that still sends one gets the
dispatcher's `unsupported` answer (`unknown action: <name>`).

**Where the state lives, and the trade.** `keychain.SecretStore` cannot hold
it: its whole interface is `Get` / `Set` / `Delete`, so no primitive changes the
state body and its rollback anchor together; a Windows Credential Manager entry
caps around 2.5 KB, which an MLS group state passes at realistic sizes; and it
cannot enumerate, which logout-time erasure needs. So the keyring keeps only the
two small things — a 32-byte seal key per owner account and a per-conversation
anchor — and the bulk moves to `os.UserConfigDir()/dragpass-keeper/chat-state/`
as owner-only sealed files. **This is a real step down in at-rest protection**: the
bulk is now guarded by file permissions plus the seal key rather than by the OS
keyring, and the files go into backups. The seal key staying in the keyring is
what keeps the files alone worthless, and it is a requirement of the design
rather than a convenience. The file name is an HMAC under a subkey of the seal
key, so neither the directory listing nor a keyring slot name carries a
conversation id — metadata hygiene, not a boundary, and not claimed as one.

**"Owner-only" is built differently on each platform, and it is not a mode
bit everywhere.** On macOS and Linux the files are `0600` and their directories
`0700`. Windows ignores those bits — `os.Chmod` there sets a read-only
attribute and nothing else, so the same call leaves a state file at `0666` and
carrying whatever its parent directory hands down. Since `dragpass-keeper.exe`
is a released artifact, the property is rebuilt on Windows out of what that
platform enforces: each state file and directory gets a DACL holding exactly one
access-allowed entry for the token user, applied with
`PROTECTED_DACL_SECURITY_INFORMATION` so nothing is inherited. The Keeper's own
tests assert this per platform rather than skipping on Windows, the mode bits
through `os.Stat` and the DACL through `GetNamedSecurityInfo`.

**What that buys on either platform is the same, and it is narrower than it
looks.** It keeps *other users of the machine* out of the state directory. It
does **not** separate processes running as the same user: they can read the
file, and they can read the seal key out of the keyring or Credential Manager
too. On Windows the file's owner additionally keeps implicit `WRITE_DAC`, so
same-user code can simply rewrite the ACL — which is the same statement said
from the other side. The file boundary is not a cryptographic boundary on any
platform; what it separates is "can make the Keeper do this" from "can read
these bytes off the disk".

**Four properties the layer owes its caller**, none of which MLS can restore
once broken:

- One conversation is written by one process at a time: an advisory file lock
  per conversation, never a global one, held across the whole read → modify →
  persist → fsync cycle, with nothing cached across it. There is no store-type
  bypass, deliberately — the one in `withPersonalKeyBundleLock` would leave the
  two-process tests running a path with no lock in it and passing.
- A state change is one whole-file replacement: temp file, fsync, rename,
  directory fsync. A crash leaves the old file or the new one. A temp file is
  never a load candidate and is swept when found, which is what makes a
  half-written one harmless. POSIX guarantees the rename; **the Windows
  equivalent is on the ADR's measure-first list and is not assumed**.
- A rewound state is refused, not continued, on two axes. The keyring anchor's
  monotonic `generation` catches a state file restored on its own, since a
  backup that restores the config directory does not restore the login keychain
  with it; the server watermark carried **inside the signed permit** catches a
  file and an anchor restored together. The refusal latches: nothing in the
  Keeper clears it, and the only ways out are a new epoch and
  `chat_state_purge`. There is no "retry anyway", because continuing on a
  rewound chain reuses `(key, nonce)` pairs and that is the one failure here
  that cannot be taken back.
- A chain position is consumed **before** the caller encrypts with it, and the
  ciphertext built from it is stored so a retransmission is the same bytes.

**The server is still UNTRUSTED.** The rule is "follow whichever of the
server's watermark and the local anchor is *higher*, never the lower", and both
move only forward. A server reporting a lower position changes nothing; a
server reporting a higher one can force a re-establishment but learns no
plaintext. The watermark is inside the signature rather than beside it because
a watermark carried as an ordinary request field could simply be omitted by a
caller that would rather not be checked against it. **Accepted gap:** restoring
the file and the anchor from the same moment *and* a cooperating server defeats
both axes. Local state alone cannot close it, and it is recorded rather than
hidden.

**Only this device's own chain is judged (0.0.55).** The server keeps its
watermark per (conversation, account), so a permit can name a chain that is not
this device's: another device of the same account, or the leaf a takeover
replaced on the same index. The record remembers this device's leaf and the
epoch it entered it at (`mls_group_create`: leaf 0 from epoch 0; `mls_join`: the
joined group's own member index from the join epoch). A watermark that has
accepted a position is judged only if it names that leaf at that epoch or later;
any other is treated as no watermark at all: it latches nothing and is not
merged into the anchor. Before 0.0.55 such a permit was refused with
`CHAT_STATE_NOT_AUTHORIZED` once the leaf was known, and a join judged the
watermark against the record before it entered the join epoch, which latched a
device that joined after epoch 0 for good. A join now judges the anchor's own
checks (generation, ceiling, epoch, missing file) on the record as it was, and
the watermark only once the record is on the join epoch and leaf, so a real
rewind of this device's chain still latches the join. A record whose leaf is
unknown (created or joined before 0.0.55 and not yet sent from) is judged as
before. No path clears a latch that is already set.

**Why every action but `chat_state_purge` demands a server-signed permit.** The
dispatcher has one action registry and the Keeper cannot tell who launched it —
the extension service worker, the popup, `@dragpass/mcp`, and `dragpass-run`
all speak the same protocol to the same binary. "MCP does not call these" is a
code convention, and a convention lasts until the PR that adds a call, which is
not what should stand between a prompt injection and a conversation's chain
state. A permit is issued on user-JWT routes only, and the `/api/v1/mcp/*`
service token cannot reach those routes, so an MCP process that frames these
requests by hand still cannot produce one. **What this does not stop** is a
local attacker who already holds a live user session, the same carve-out the
account key trust contract states about pins. The Keeper half of the boundary
is pinned by a test: the set of actions MCP calls is exactly six (`ping`,
`group_session_open`, `group_session_close`, `credential_execution_prepare`,
`credential_http_request`, `credential_exec_request`) and no `chat_state_*`
action is in it.

The permit canonical is its own domain:

```
dragpass.chat.state|5|<account_id>|<org_id>|<conversation_id>
  |<watermark_epoch>|<watermark_leaf_index>
  |<watermark_next_handshake>|<watermark_next_application>
  |<pending_removal_account_ids>|<pending_leaf_replacements>
  |<pending_device_revocations>
  |<issued_at>|<expires_at>|<server_key_version>
```

Fifteen items joined with `|`, no trailing newline, the schema slot always `5`
(0.0.55; a v4 or older permit is refused: it verifies against nothing, and its
JSON lacks a required key),
signed RSA-PSS SHA-256 and verified under the pinned key of the named version —
an unknown version fails closed, never falling back to the active key. Window:
`issued_at <= now + 5`, `now < expires_at`, `expires_at - issued_at == 300`.
`pending_removal_account_ids` is the
JSON array of the same name joined with `,` — lowercase UUIDs, ascending, no
duplicates, at most 64 — and the empty string when the array is `[]`. `null`,
an unsorted or duplicated list, an uppercase or malformed id, and a list over
the bound are all `CHAT_STATE_INVALID_INPUT`: the Keeper never sorts or
de-duplicates a list into one it would then verify.
`pending_leaf_replacements` (0.0.51) is a JSON array of
`{ account_id, new_signature_key_fp }`; in the canonical each entry is
`<account_id>:<new_signature_key_fp>`, joined with `,`, and the empty string
when the array is `[]`. The same rules hold: lowercase UUIDs, fingerprints of
exactly 64 lowercase hex digits, ascending by `account_id` with one entry per
account, at most 64 entries, and `null` refused, all
`CHAT_STATE_INVALID_INPUT` and never repaired.
`pending_device_revocations` (0.0.55) is a JSON array of
`{ account_id, device_id }`; in the canonical each entry is
`<account_id>:<device_id>`, joined with `,`, and the empty string when the
array is `[]`. Lowercase UUIDs, sorted by `account_id` then `device_id`, no
duplicates, at most 64, `null` refused, never repaired. The two goldens ariadne
must reproduce:

```
dragpass.chat.state|5|11111111-1111-4111-8111-111111111111|22222222-2222-4222-8222-222222222222|33333333-3333-4333-8333-333333333333|7|3|11|42|55555555-5555-4555-8555-555555555555,66666666-6666-4666-8666-666666666666|77777777-7777-4777-8777-777777777777:66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925|88888888-8888-4888-8888-888888888888:99999999-9999-4999-8999-999999999999|1788999000|1788999300|1

dragpass.chat.state|5|11111111-1111-4111-8111-111111111111|22222222-2222-4222-8222-222222222222|33333333-3333-4333-8333-333333333333|7|3|11|42||||1788999000|1788999300|1
```

**Pending device revocations latch encryption (0.0.55, design Q13).** An
account that revokes one of its devices signs a revocation of that device's
leaf; the permit's `pending_device_revocations` latches encryption while the
**confirmed** group state still holds a leaf with that `(account_id,
device_id)`, under S-1's rules exactly: judged in the same four group-loading
operations, stored in the record (`device_revoke_latch`), only ever added to by
a permit, and lifted only by the confirmed roster. A send is refused with
`CHAT_MLS_ROTATION_PENDING`. The Remove that lifts it rests on the account's
own signature, never on this list. A server that omits the entry is not
detected, as with S-1.

**Pending removals latch encryption (0.0.46, design §6.4.1 S-1).** The list is
the server's claim of which accounts left the organization and still await a
Remove Commit in this conversation. It can only add to a latch stored in the
conversation's record. The operations that load the MLS group — the in-process
send, receive, Commit build and Commit settlement — merge the permit's list into
the latch, keep only the accounts the **confirmed** group state still holds a
leaf for (credential identity `dragpass.mls.credential|1|<account_id>|<device_id>`,
parsed strictly), and write it in the same file replacement as the rest of the
record. While it is non-empty the send refuses to encrypt a new application
message with `CHAT_MLS_ROTATION_PENDING`, before it peeks or burns a ratchet
position. Receiving, re-reading and retransmitting stored bytes stay open, and
building, posting and settling Commits are never refused. An account leaves the
latch only when the confirmed roster no longer names it: after somebody else's
Commit is applied, or after this device's own Commit is confirmed. **A later
permit that omits the account does not release it**, a pending Commit that
would remove the leaf does not release it, and neither does a lost CAS whose
winner kept the leaf. **What S-1 cannot guarantee**: the trigger is the client
knowing about the removal, and today only the server tells it. A server that
omits the list gives the client no reason to latch. The guarantee is "a correct
client that has seen the removal does not send before the Remove Commit is
applied"; cryptographic exclusion holds from the epoch the removal produced.

**Pending leaf replacements latch encryption (0.0.51, design M4.4).** A
device that takes over an account declares a new leaf, and the remaining
members replace the account's old leaf with it through a `replace` Commit. The
old device may be lost or stolen and its leaf holds the current epoch keys, so
the permit's `pending_leaf_replacements` latches encryption exactly as the
removal list does, judged in the same four group-loading operations and stored
in the record next to the removal latch. The latch is keyed **by account** and
holds one expected fingerprint each. An entry `(account, fp)` latches while the
**confirmed** group state holds a leaf of that account whose signature key
fingerprint is not `fp`. A later entry for an account already latched
**replaces the expected fingerprint and lifts nothing**, so a takeover taken
over again (Bob → Bob2 → Bob3 before the first replace lands) waits for Bob3's
key. The latch is released only when every confirmed leaf of the account has
the expected fingerprint or the account has no leaf left. Every fingerprint the
latch has seen on a leaf being replaced is remembered, and an expected
fingerprint that is one of them never releases it: otherwise a permit naming
the old device's own key, the one key already in the tree, would lift the latch
with no replace. Any other key can only enter the confirmed tree through a
Commit whose new leaf passed §5.3, an account-key-signed declaration, which a
server cannot mint. While it
holds, the send refuses with `CHAT_MLS_LEAF_REPLACEMENT_PENDING`, before it
peeks or burns a position; with both latches held it reports
`CHAT_MLS_ROTATION_PENDING`. Commits are never refused. **A later permit that
omits the entry does not release it**, the server dropping the entry is never a
reason to resume, and a pending replace Commit releases nothing until it is
confirmed. The old device is latched by the same entry (its own leaf is the one
being replaced) and then removed by the Commit. **What this cannot guarantee**,
in S-1's words: the trigger is the client knowing about the takeover, and today
only the server tells it. A server that omits the list gives the client no
reason to latch. The record's schema version is not raised for the new field: a
Keeper old enough to drop it refuses every v4 permit, and this one refuses
every v3 permit, so no binary that would lose it ever rewrites a record once it
can be set. The request's `org_id` /
`conversation_id` must equal the permit's, and **the owner account is taken from
the permit, never from the request** — the state directory is partitioned by
owner, so letting a caller name its own owner would let it pick whose chain it
advances.

Requests are decoded strictly through the same
`internal/keystore/handlers/strict_json.go` the display actions use: unknown
fields, duplicate JSON keys (the nested `permit` included), missing fields, and
a request over 32 KiB are refused before anything is opened. A duplicate
`conversation_id` would otherwise verify against one value and advance the
chain of another. The full order is size cap → strict decode → structural
validation → request/permit binding → window → signature, and **only then** is
the state directory opened. An unauthorized call therefore leaves no trace:
not merely a failure code, but a state directory that was never created, which
is what the handler test asserts.

**The send and receive transactions (0.0.39), and why they are not actions.**
Since 0.0.39 this package also owns two whole transactions, `Store.Send` and
`Store.Receive`, which do encrypt and decrypt. **Neither is reachable over
Native Messaging** — no action calls them, the registered action count stays 85,
and the MLS half sits behind the `mls` build tag. They are documented here
because they replaced the reserve / commit pair (removed in 0.0.57): that pair
is the shape a chain needs when an external counter is the authority, and once
MLS is the chain it is not.

*Sending.* The order is "the record that says this position is being used
reaches the disk before the AEAD call that uses it" (design §7.2.1, T-c). The
encryption is **inside** the per-conversation lock, which the reserve path's
shape does not allow: reserving a number under the lock and encrypting after it
releases lets two processes take different numbers, load the same stored group
state, and encrypt at the same step of the ratchet — the number never decided
which key was used, the state did. So one critical section covers reading the
next position, writing the intent, encrypting, and writing the advanced state
with the ciphertext. The cost is lock occupancy across an AEAD call.

*The window that leaves.* A crash between the two writes leaves an intent with
no ciphertext behind it. Whether that position was consumed cannot be known from
the disk, so it is treated as consumed: the next send derives the key and throws
it away (`next_encryption_key`), and starts from the one after. A gap in the
chain is ordinary for MLS; handing the number out twice is the failure this
package exists to prevent. Burning is one-directional on purpose — a position
the ratchet has already passed is not burned again.

*Receiving.* Not a mirror. RFC 9420 §9.2 makes a decrypt consume the key and
requires its immediate deletion, so a success cannot be repeated: dying between
"the decrypt succeeded" and "the app has the plaintext" loses the message for
good, because the server's ciphertext is no longer openable by anyone. The
boundary is therefore atomicity rather than order. The advanced group state, the
delivery mark and a **sealed local copy** of the plaintext are one file
replacement, and a re-read is served from that copy rather than from the wire
(design §8.4 (a)). The copy is sealed under a third subkey of the owner's seal
key, is never written as plaintext, and lives inside the record because a
separate file would be a second atomicity unit. Its retention period, its
erasers beyond the ring, and whether the record is the right home are still
open (M4.6.1 / M4.6.2 / M4.6.3); the ring bound that ships is a file-size bound
and is not a retention promise.

*Generation declaration, fail-closed.* A sender puts `dragpass.chat.mls|1|a|<leaf
index>|<generation>` in the MLS `authenticated_data`, which the sender's
signature and the AEAD both cover, so a server that edits it breaks the message.
A receiver compares it against the generation the library actually derived keys
from. If the library reports **no** generation the delivery is refused rather
than read as zero: upstream reaches its `None` by folding an extraction failure
into a default, so a substituted zero would make "compared it" and "could not
look" the same answer. A missing declaration, a malformed one and a mismatch are
refused the same way, and a refusal returns an error, never an empty plaintext
and never a plaintext with a warning attached. A build assembled without
`export_key_generation` would therefore close the receive path completely, which
is asserted rather than assumed.

**The commit transactions (0.0.40), and why building one changes nothing.**
`Store.BeginCommit` and `Store.ConfirmCommit` join the two above. They are not
reachable over Native Messaging either, and the registered action count is
still 85.

RFC 9420 §14: "The generation of Commit messages MUST NOT modify a client's
state, since the client doesn't know at that time whether the changes implied by
the Commit message will conflict with another Commit or not." Two members can
build a Commit against one epoch and only one of them can have it. A device
that moved its confirmed state while building has nowhere to return to when it
turns out to be the other one. So `BeginCommit` writes the built Commit into
`Record.Pending` and leaves `Record.Epoch`, the send chain and the rollback
anchor exactly where they were; `ConfirmCommit` is the only call that moves
them, and only once the server has said which Commit its epoch took.

*Who decides.* There is no delivery service. The layer that promotes one Commit
per epoch is ariadne's compare-and-set on `expected_epoch`, and Keeper is the
half that takes the verdict. It never infers one.

*Three outcomes.* **Accepted**: the pending becomes confirmed, the epoch moves
to `expected_epoch + 1`, and the Welcome becomes releasable for the first time.
**Superseded**: the fork is dropped with the next-epoch secrets in it and the
winner's Commit is applied to the epoch this device never left — that is the
whole reason the confirmed state had to stay put. **Unresolved** is the absence
of a verdict, and it is not guessed at: the pending stays, `BeginCommit`, a new
`Send` and a new `Receive` are refused, and the caller settles it by asking the
server about `client_commit_id`, which is unique there. A retransmission and a
re-read from local history are not refused, because neither touches the ratchet
or the epoch.

*Where the fork lives.* Inside `Record.GroupState`, not beside it. mls-rs holds
a built Commit in `Group::pending_commit` and its `Snapshot` carries that field
through `write_to_storage` and back through `load_group`, so the record needs no
second serialization format and a restart finds the pending Commit where it left
it. Three things come with staying in the library's shape: a second build is
refused by the library (`MlsError::ExistingPendingCommit`) and not only by the
record, applying somebody else's Commit drops ours inside the same operation
that applies theirs, and there is no second blob to version. The cost is that
the confirmed state and the fork share one blob, which is why keeping the anchor
on the confirmed axis is code rather than layout — `Record.Epoch` never takes a
pending epoch. Written there, a lost race would read as `rec.Epoch < anchor.Epoch`
on the next load and latch a conversation for losing a race it is meant to lose
sometimes.

*What a pending Commit costs on disk.* A `PendingCommit` carries the next
epoch's state, epoch secrets and key schedule, so while one is outstanding the
file holds two epochs' worth of secrets. Measured on a two-member group:
**1505 bytes confirmed, 3770 with a pending Commit (+2265), 1890 once it is
settled** (the settled figure is above the first because applying a Commit
inserts the prior epoch). That is the concrete form of RFC 9420 §14's other
requirement, that a forked state be deleted as soon as it is not needed, and the
reason the three outcomes have to be reached quickly.

*No handshake ratchet is involved.* `encrypt_control_messages` is pinned false,
so a Commit goes out as a `PublicMessage` and derives nothing from the handshake
ratchet; it does not touch the application ratchet either. Design §7.3.4 says a
losing Commit's handshake generation is not reclaimed — under this setting there
is no generation to reclaim, which is asserted by comparing the send position
before and after a build. The rule is true on an empty set rather than removed:
flipping the setting brings the axis and the rule back together.

**Ordering rules that are not tunable.** A position is on disk and fsynced as
consumed before the AEAD call that uses it, so a crash loses a message and
never reuses a position; a gap in the chain is ordinary, a repeat is not
recoverable. A received position is persisted before the receive answers, for
the mirror reason: a redelivery must advance the state once, not twice.

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`chat_state_read_outbox`|`permit`, `org_id`, `conversation_id`, `client_message_id`|`{ epoch, chain_index, iv_b64, ciphertext_b64, leaf_index, content_type? }`|Returns the bytes a retransmission must send. Everything it returns is public material the transport already carries; the permit is required because the set of conversations this device holds state for is not. (0.0.55) An `mls_encrypt` entry also reports `leaf_index` and `content_type`, so `(epoch, leaf_index, content_type, chain_index)` is the whole position `POST /:id/messages` declares: an app whose process died after `mls_encrypt` wrote its entry and before it posted, and which keeps no plaintext, reposts the same bytes from here. It answers before the pending-Commit and latch checks, like a retransmission through `mls_encrypt`.|
|`chat_state_purge`|`owner_account_id`, `expected_generation`|`{ removed_conversations, purged }`; a failure after the erase steps ran carries `{ removed_conversations, purged: false, erase_incomplete: true }`|Erases one account's chat state only when `expected_generation` (the `chat_state_generation` from `account_binding_set` or `device_account_status`) is still that account's current chat state generation; otherwise it erases nothing and answers `purged: false`. A request without `expected_generation` is refused (`CHAT_STATE_INVALID_INPUT`) and erases nothing, so a late or misdirected logout cannot erase a newer sign-in's state. The chat runtime epoch moves (`chat_runtime_revoked`, reason `purged`) after a purge that erased (`purged: true`) and after a purge whose erase steps ran but one failed: that answer is a failure (`CHAT_STATE_STORAGE_FAILURE`) carrying `erase_incomplete: true` and `purged: false`, because part of the state may already be gone. A purge that erased nothing leaves the current runtime alone. It erases: the sealed files, the anchors, and the seal key. Logout calls it, because a logout knows whose state is going away: the App's logout over its paired route, and over Native Messaging only device-wide sign-out ("sign out on this device"), never the Extension's own sign-out; a device reset does not name an account, so `reset_device_identity` erases every owner's state in-process rather than through this action. Unlike `peer_key_pin`, which survives a logout so a human's out-of-band check is not thrown away, chat state must not: what is left behind is an entrance for a rewound chain later. The seal key goes **last**, and its removal is what makes the erasure final: a state file restored from a backup afterwards cannot be opened under the key that replaces it, so a purge cannot be used to clear a latched rekey requirement and then bring the rewound file back. **The one action here with no permit**: it only deletes, any local process can already delete these files with the filesystem, and requiring a server round trip would make erasure fail exactly when the user is logging out of a server they cannot reach. **It removes the KeyPackage pool** (0.0.45): the pool is sealed under the seal key this purge deletes, so it could not be opened afterwards anyway, and keeping the private keys of an account's outstanding KeyPackages on a device that has logged out of that account is the kind of leftover a logout exists to remove. The cost: KeyPackages already uploaded for this device become unjoinable, so after the next login the extension should replace its server-side pool rather than top it up. **It leaves the MLS leaf signature key alone** (0.0.43): that key is this device's identity, like the account keypair a logout also keeps, not conversation state; it signs and decrypts nothing on its own once the group state it would sign for is gone, and keeping it spares a re-login a rotation. `reset_device_identity` removes it.|

### Conditional account chat purge (unreleased)

`device_account_status` exposes `conditional_chat_purge: true` and the
current binding's optional `chat_state_generation`. `account_binding_set`
also returns `chat_state_generation`. This is opaque, random 16-byte
Base64URL concurrency metadata, stored per account separately from the
legacy binding record. A successful fresh binding write (`renew: true`) or
a changed binding rotates it under the keychain process lock. Restoring an
unchanged binding preserves it. Binding deletion and recreation do not
reuse it. It is not authentication and never replaces the paired caller,
lease, epoch or account permit.

`chat_state_purge` requires `expected_generation`. The Keeper compares it
to the named account's incarnation and erases under the same keychain
process lock that serializes binding changes. Equality returns
`purged: true` after successful erasure; inequality returns
`purged: false`, zero removed conversations, and erases nothing. When the
generation matched and an erase step failed, the remaining steps still run
(the seal key last) and the answer is a failure carrying
`erase_incomplete: true`: the state is no longer intact, but it is not
confirmed erased either, so a retry with the same generation is expected. Missing or
unreadable incarnation never authorizes an erasure. A request without
`expected_generation` is refused with `CHAT_STATE_INVALID_INPUT` and erases
nothing; explicit null, empty or malformed values are refused the same way.
There is no unconditional erasure through this action: an old client that
omits the generation gets the refusal, not a purge. An uncertain response
confirms neither erasure nor a no-op.

The chat runtime epoch moves (`chat_runtime_revoked`, reason `purged`) only
after the handler reports `purged: true` or a failure with
`erase_incomplete: true`. Admission does not revoke for this action, so a
purge that erased nothing (a generation mismatch, a refusal, or a failure
before any erase step ran) leaves the current runtime and its lease alone. A
partial erase fails closed: the runtime that was working on that state is
revoked, and the purge is still reported as failed. A client must not
clear its account records merely because a request answered `purged: false`.

Before its first erase step a purge writes a pending-purge marker beside the
owner directory, and it clears the marker only after every step succeeded.
If the marker cannot be written, no erase step runs: the answer is
`CHAT_STATE_STORAGE_FAILURE` without `erase_incomplete`, and the state is
untouched. While the marker exists, any action that opens that account's
chat state (including `mls_leaf_promote`, which drops the old leaf's KeyPackages)
first finishes the purge, and fails with `CHAT_STATE_STORAGE_FAILURE` while
it still cannot; it does not open the state under the seal key the purge
meant to delete. Purges, finishing a pending purge and minting a new seal key
are serialized by one lock in the chat state root, and a pending purge is
finished only if its marker is still there once that lock is held.
`reset_device_identity` finds owners by their directory and by this marker,
so a seal key whose directory is already gone (a locked Linux collection
removes the directory and refuses the key deletion) is still deleted by a
device reset. A purge for an account with no directory, no marker and no
seal key on this device writes nothing and answers `purged: true` with zero
conversations. This applies to `chat_state_purge_unversioned` the same way.
On Windows the marker's creation and removal are not flushed to the
directory (as for the state files), so a power loss can lose or restore a
marker.

Limits on Linux (Secret Service). Until a pending purge finishes, another
process of the same OS account can read the leftover seal key from an
unlocked collection without a prompt, as it can read the current seal key;
Keeper does not finish pending purges when it starts, only when a later
action opens that account's chat state, a purge is retried, or the device is
reset. A seal key left by a Keeper before 0.0.60 whose purge failed, with its
directory gone and no marker, is not found by a device reset and is adopted
by the next open of that account's chat state; the state directory it could
open is already gone.

The incarnation guarantee covers successful binding writes, not arbitrary
App logins: the App currently allows login after an unanswered or failed
binding write. A profile-wide cached incarnation also does not identify
which App session is ending. Conditional purge alone therefore does not
establish safe logout across fresh logins; session binding and admission
recovery remain unresolved. Older Keeper processes cannot rotate these
slots; login and cleanup across a downgrade are outside this guarantee.
An old Keeper has no atomic conditional erasure. A client must never fall
back to unconditional erasure after an uncertain conditional request.

### Erasing chat state with no generation (unreleased)

A Keeper before the generation slot (0.0.58) wrote chat state that no
generation names, and a client that signed out on it never learned one, so
`chat_state_purge` cannot erase that state. `chat_state_purge_unversioned`
is the separate, App-only action for it (a Native Messaging frame is refused
with `chat_app_caller_required` before the handler runs; it is gated by the
chat runtime lease like `chat_state_purge`).

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`chat_state_purge_unversioned`|`owner_account_id`, `require_no_generation: true`, `require_not_signed_in: true`|`{ removed_conversations, purged, kept? }`; a failure after the erase steps ran carries `{ removed_conversations, purged: false, erase_incomplete: true }`|Erases one account's chat state only when, read under the keychain process lock in the same hold as the erase, the account has no chat state generation slot **and** the binding is not that account signed in (another account, signed out, or no binding). Otherwise it erases nothing and answers `purged: false` with `kept: "generation_present"` or `kept: "account_signed_in"`, a definite answer that does not change on retry until the evidence does. A request that does not set both conditions to `true`, names no account, or carries any other field is refused (`CHAT_STATE_INVALID_INPUT`) and erases nothing. While a chat login is committing it is refused and erases nothing. The chat runtime epoch moves as for `chat_state_purge`: after `purged: true` or `erase_incomplete: true` only.|

Both conditions are needed. "No slot" alone also holds for a 0.0.58 binding
restored without `renew`, which never rotates the generation, so a live
session may be running on that state; the binding check keeps it. "Not
signed in" alone also holds for a newer sign-in's state after a sign-out,
which only `chat_state_purge` with that sign-in's generation may erase; the
slot check keeps it.

This is not a generation-less `chat_state_purge`. That action still refuses
a request without `expected_generation`, and a client must never retry an
uncertain conditional purge through this action. This action never erases
state that has a generation, whatever the request says, and it erases only
on evidence the Keeper reads itself under the lock that orders sign-ins, not
on the caller's word. A same-account sign-in on an updated Keeper gives the
account a slot, after which this action keeps that state and only a device
reset (`reset_device_identity`) removes it.


**No new plaintext carve-out.** Nothing in this group returns plaintext:
`ciphertext_b64` and `iv_b64` are the bytes that go on the wire, and `epoch` /
`chain_index` / `generation` / `sender_leaf_index` / `content_type` /
`client_message_id` are metadata. `TestNoRawSecretInResponseTypes` and
`TestNoRawSecretInRequestTypes` both pass unchanged. The serialized group state
is never carried in either direction: it is opaque bytes inside the sealed file
that only in-process Keeper code touches, and no action reads or writes it.

**Resending an unconfirmed message (no contract change).** When the App posted
a message and never learned whether the server stored it, the App resends from
`chat_state_read_outbox`, under the same `client_message_id`, and keeps no
plaintext for it. What the Keeper guarantees for that flow, all since 0.0.55:

- The entry is the bytes `mls_encrypt` built, at the position it consumed. It
  stays in the conversation's outbox ring (64 entries) across epochs, across
  `mls_mark_sent` and across restarts, until it falls off the ring or
  `chat_state_purge` erases the conversation. Off the ring it is
  `CHAT_STATE_NOT_FOUND` and the message is abandoned, never re-encrypted.
- `epoch` is the epoch the bytes were encrypted at, not the record's current
  one. A Commit applied since then does not change the entry, and `mls_encrypt`
  under the same id answers the same entry (`created: false`) rather than
  encrypting at the new epoch. Sending the message at the new epoch needs its
  plaintext and a new id; the Keeper does not do that on its own.
- Whether the bytes may still be posted is decided outside the Keeper, from
  that `epoch` and the declared position. ariadne answers a repost of a stored
  position with the stored row whatever the epoch has done since, refuses an
  unstored one at a past epoch with `CHAT_MLS_EPOCH_STALE`, and tells the
  sender whether a position of its own is stored without a post
  (`GET /conversations/:id/messages/by-position`). The App checks there first
  and offers a resend only while the entry's `epoch` is the conversation's
  current epoch.

Domain error codes for these actions are more specific than the coarse taxonomy
below and travel in the same `error_code` field. They are shared verbatim with
the server and the Extension:

|Code|Trigger|
|---|---|
|`CHAT_STATE_INVALID_INPUT`|Malformed syntax, wrong size, an unknown / duplicate / missing field, or a request over 32 KiB.|
|`CHAT_STATE_NOT_AUTHORIZED`|Permit signature, request/permit binding, or window failure. Deliberately one code for all three — which check refused is not something an unauthorized caller gets to learn. Nothing was read or written, and the state directory was not opened.|
|`CHAT_STATE_LOCK_TIMEOUT`|Another process held the conversation lock past the ceiling. Its own code so the caller never has to infer from a generic failure whether proceeding without the lock is an option. It is not: retry, or surface the failure.|
|`CHAT_STATE_CONFLICT`|The state changed between the read and the write inside one locked section, or the named position already carries a different message. In every case the write did not happen. A conflict under a held lock means the lock stopped working, so it surfaces as a failure rather than as an overwrite.|
|`CHAT_STATE_REKEY_REQUIRED`|The stored state is behind the anchor or behind the server's watermark. Sending is locked for this conversation for good. **No retry path and no bypass** — the latch is the feature. The decided recovery is a **new conversation** (0.0.50; see "Recovery from a rewind latch" under MLS chat below): the latched one stays read-only on this device, and its sealed local history stays readable. `chat_state_purge` erases it with the rest of the account's chat state.|
|`CHAT_STATE_NOT_FOUND`|No outbox entry for that `client_message_id`. A retransmission this late is abandoned, never re-encrypted.|
|`CHAT_MLS_ROTATION_PENDING`|A permit named an account this device's confirmed group still holds a leaf for as removed from the organization, and no Commit taking that leaf out has been applied here yet (design §6.4.1 S-1). Only encrypting a new application message is refused, and nothing was consumed. It clears on this device's confirmed state and never on a later permit. The server answers `POST /:id/messages` with the same code.|
|`CHAT_MLS_LEAF_REPLACEMENT_PENDING`|(0.0.51) A permit named an account as taken over by a new device, and this device's confirmed group still holds a leaf of that account under another key (design M4.4). Only encrypting a new application message is refused, and nothing was consumed. It clears on this device's confirmed state — after a `replace` Commit is confirmed or applied here — and never on a later permit. Show "참여자 기기 변경 반영 중" and build or wait for the `replace` Commit.|
|`CHAT_MLS_COMMIT_UNAUTHORIZED`|(0.0.55) A Commit this device was asked to build carries an Add or a Remove the Commit authority rules do not allow; nothing was built. A received Commit the rules refuse is not this code: it is `CHAT_MLS_ROW_REFUSED` (a sync block, not a latch).|
|`CHAT_MLS_ADMISSION_TIME_AHEAD`|(lv97) `mls_process`, or `mls_commit_confirm` (this device's accepted Commit, or a superseding winner), met a handover succession that is valid at the Commit's signed admission time, but that time is still ahead of this Keeper's clock. Nothing was applied or written, and no sync block was recorded. Retry the same row or confirm on a later sync; it is not a refusal of the committer. A handover outside its window at the admission time is not this code.|
|`CHAT_MLS_ROOM_RECREATE_REQUIRED`|(0.0.58) A Commit this device was asked to build is on a group whose context carries no roles, which takes no Commit (see "A group without roles takes no Commit"); nothing was built. The room must be recreated.|
|`CHAT_MLS_ROW_REFUSED`|(0.0.55, N3) A received Commit the authority rules refuse; nothing was applied. `data` is the sync block (`epoch`, `cause`, `committer_account_id`, `committer_device_id`, `commit_sha256`). The conversation stops at that epoch until a valid Commit for it is applied; it is not latched.|
|`CHAT_MLS_SYNC_BLOCKED`|(0.0.55, N3) A new message was refused because the conversation is stopped at a received Commit this device refused (`sync_blocked`). Nothing was consumed.|
|`CHAT_MLS_STATEMENT_UNVERIFIED`|(0.0.55) A signed statement in `mls_commit_build` (`org_removal_statements`, `leave_statements`, `device_revocations`) does not verify: bad signature, another organization or conversation, a changed admin key, or a revocation older than the leaf it names. Nothing was built.|
|`CHAT_MLS_ROLES_UNSUPPORTED`|(0.0.55) A member's leaf or KeyPackage does not advertise the room roles extension, which a group carrying roles requires of every leaf. That member's Keeper must update. Nothing was built.|
|`CHAT_MLS_REJOIN_UNVERIFIED`|(0.0.55) A `rejoin` in `mls_commit_build` carries a request that is not the account's own signed request for that KeyPackage's leaf and this conversation, or one outside its 30-day window; nothing was built.|
|`CHAT_MLS_HANDOVER_INVALID`|(0.0.55) A leaf handover does not verify or does not fit: at `mls_leaf_handover_sign`, an active leaf other than the one `old_signature_key_fingerprint` names, a declaration this account's key did not sign, one for this device or another account, an enroll, or a closed window; at `mls_commit_build`, a `replace` handover not signed by the leaf the replace removes or naming another new leaf than the KeyPackage's. Nothing was signed or built.|
|`CHAT_MLS_LEAF_PENDING_CHANGED`|`mls_leaf_abort` named a pending leaf that is not this sign-in's pending entry: none is there, or it holds another key, or it belongs to another account or device. Nothing was deleted; read `mls_leaf_status` again.|
|`CHAT_MLS_LEAF_BINDING_STALE`|`mls_leaf_abort` or `mls_leaf_status` named a sign-in that is not this Keeper's current one: no account binding, a signed-out one, another account, or (abort) another binding generation. Nothing was read or deleted.|
|`CHAT_MLS_PEER_UNVERIFIED`|(0.0.55) This device's strict policy (`require_verified_peers`) is on and the operation would bring in, or send to, another account whose pin is not `verified` (no pin counts): a local Add (`mls_group_create`, `mls_commit_build` add / replace / rejoin), a Join, or a send in a conversation that holds one. **Carries `data: { unverified_account_ids }`**. Nothing was built, joined, consumed or written. Reading is never refused, and neither is a received Commit (see "Strict policy in chat").|
|`CHAT_STATE_STORAGE_FAILURE`|The state directory or the keyring could not be read or written. Nothing was committed.|

### Online decision for protected App MLS actions (unreleased, lv78)

Capability `online_decision.v1` in `chat_capabilities`. These 15 actions run
only with an API-signed decision issued for that exact call:
`chat_state_read_outbox`, `mls_commit_build`, `mls_commit_confirm`,
`mls_conversation_status`, `mls_decrypt_batch_for_app_display`,
`mls_encrypt`, `mls_epoch_comparison`, `mls_group_create`, `mls_join`,
`mls_leave_request_sign`, `mls_mark_sent`, `mls_process`,
`mls_rejoin_request_sign`, `mls_room_name_open`, `mls_room_name_seal`
(`dispatch.OnlineDecisionActions`, pinned against the API issuer's set). On
their own `/v1/chat/<action>` route, and from any other caller, they are
refused before the handler with `chat_online_decision_required`. Cleanup
(`chat_state_purge`, `mls_group_discard_unaccepted`,
`mls_commit_discard_refused`, `mls_conversation_forget_removed`,
`mls_leaf_abort`) needs no decision; `mls_leaf_abort` is still bound locally
to the current sign-in and the pending leaf it names (see its row). The
account-level MLS actions take their own decision (next section).

The App runs a protected action in three steps; the chat runtime epoch and
login generation headers apply to all of them as to every chat route.

1. `POST /v1/chat/online/prepare` with `{action, request, token_id,
   session_issued_at_nanos}`. `request` is the exact JSON the action takes
   (its own cap and strict decode apply). Keeper requires its account binding
   (signed in, naming the permit's account) and its device id, draws a
   32-byte challenge and a 32-byte commitment key, and keeps them in process
   memory for 10 seconds (monotonic; at most 128 pending; a restart forgets
   all). Answer: `{challenge, request_commitment}` with
   `request_commitment = hex(HMAC-SHA256(key, "dragpass.chat.online.request|1|len:action|len:request"))`.
   The key never leaves Keeper.
2. The App sends `{action, challenge, request_commitment}` to
   `POST /api/v1/conversations/:id/keeper-online-decision` with its App session
   and receives the decision.
3. `POST /v1/chat/online/execute` with `{action, request, decision}`; `request`
   must be byte for byte the prepared one.

Decision: domain `dragpass.chat.online|1`, canonical
`domain|len:field|...` over `challenge`, `account_id`, `device_id`,
`token_id`, `session_issued_at_nanos` (decimal; a JSON string), `action`,
`org_id`, `conversation_id`, `request_commitment`, `issued_at`,
`expires_at`, `server_key_version`; RSA-PSS SHA-256 by the pinned server key
of the named version (0 is refused); `expires_at - issued_at == 10`.

Execute, under the request lock: (a) the decision's shape; its wall-clock
window (`issued_at <= now + 5`, `now < expires_at`); the challenge exists and
is before its deadline; the commitment recomputed over the request equals the
stored one and the decision's; action, account, device, token id, session
start, organization, conversation and login generation equal what the
challenge was minted for; the signature verifies; the binding and device id
are unchanged. Only then is the challenge consumed, so a refused decision
leaves it for the right one and two racing executions admit at most one.
(b) The action runs through the ordinary chat gate (lease, epoch, login
generation). (c) The challenge deadline and the decision expiry are checked
again; if either passed, the answer is replaced by
`chat_online_output_withheld` with no data. The action ran and state it wrote
stays written, so the App reads that state again (an unknown outcome, not a
refusal). Every refusal in (a) is `chat_online_decision_refused` without
saying which check failed, and means the action did not run.

A decision does not replace the chat state permit, which the action still
requires. It gates new Keeper work only: plaintext and signatures already
returned, and a response whose check (c) passed before a revocation, are not
recalled.

### Online decision for account-level MLS actions (unreleased, lv78 A1b)

Capability `account_online_decision.v1` in `chat_capabilities`. These six
actions use this device's leaf or account signing key, or create KeyPackage
private keys, and run only with an API-signed account decision issued for
that exact call: `mls_leaf_declare`, `mls_leaf_promote`,
`mls_key_package_generate`, `mls_leaf_handover_sign`,
`mls_device_revoke_sign`, `org_member_removal_sign`
(`dispatch.AccountOnlineDecisionActions`, pinned against the API issuer's
authority set). On their own `/v1/chat/<action>` route, and from any other
caller, they are refused before the handler with
`chat_online_decision_required`. A Native Messaging frame never runs them, in
any build: a `keeper_e2e` build has no exception for them either.
`mls_leaf_abort` and `mls_leaf_status` need no decision: the
API defines no authority for them; abort only drops a pending leaf and status
only reads. Being outside the decision does not exempt them from the local
binding: both answer only for the caller's current, signed-in account binding,
and abort deletes only the pending leaf it names (see their rows).

The three steps are those of the chat decision, on their own routes and with
their own challenges (a chat challenge is never executed here, nor an account
challenge on the chat path):

1. `POST /v1/chat/account-online/prepare` with `{action, request, token_id,
   session_issued_at_nanos, takeover_request_id?}`. Keeper requires its
   account binding and device id, and derives the target from the request:
   `device:<this device>` for `mls_leaf_declare` and
   `mls_key_package_generate` (whose request must name this account and this
   device) and `mls_leaf_promote`; `device:<device_id>` for
   `mls_device_revoke_sign` (request `account_id` must be this account);
   `org:<org_id>/account:<removed_account_id>` for `org_member_removal_sign`
   (`admin_account_id` must be this account); and
   `takeover:<takeover_request_id>/old_fp:<old_signature_key_fingerprint>/new_device:<device_id>/new_fp:<signature_key_fingerprint>/expires_at:<expires_at>`
   for `mls_leaf_handover_sign`, with the old fingerprint of this device's
   active leaf for this account (read under the leaf lock; the request's
   `old_signature_key_fingerprint` must equal it, else the prepare is
   refused), the new device and fingerprint from the request's
   `new_declaration` (whose `account_id` must be this account) and the
   request's `expires_at`. The request does not name the takeover
   request, so the App names it here (only for this action). Answer: `{challenge, request_commitment, target}` with
   `request_commitment = hex(HMAC-SHA256(key, "dragpass.mls.account_online.request|1|len:action|len:target|len:request"))`.
2. The App sends `{action, challenge, request_commitment, target}` to
   `POST /api/v1/account/mls-online-decision` with its App session; `target`
   is the object form the API takes (`device_id`, `takeover_request_id`, or
   `org_id` and `removed_account_id`).
3. `POST /v1/chat/account-online/execute` with `{action, request, decision}`.

Decision: domain `dragpass.mls.account_online|1`, canonical
`domain|len:field|...` over `challenge`, `account_id`, `device_id`,
`token_id`, `session_issued_at_nanos`, `action`, `target`,
`request_commitment`, `issued_at`, `expires_at`, `server_key_version`; the
same signature, key version and lifetime rules as the chat decision. Execute
runs the same phases (a) to (c), with `target` compared in place of
organization and conversation, the same refusal and
`chat_online_output_withheld` answers, and the same limits: it gates new
Keeper work only. For a handover the API checks this device holds the live
declaration of that pending takeover request and derives the new device,
fingerprint and expiry of the target from the request it stores, so a
decision admits only a handover naming that request's new device and new
key, signed while that request is open (the target's expiry is the
request's, the `expires_at` this action's request carries). The API's
approve endpoint compares the same device and key and refuses a handover
valid for more than 7 days. The API also
takes `old_fp` from the stored request's old leaf fingerprint, the one approve
compares, and Keeper binds the active leaf it read at prepare: phase (a)
reads the active leaf again and refuses before the consume when it is not the
bound one, and the handler signs only with the leaf the request names. So a
leaf replaced on this device within the same sign-in, between prepare and
execute, signs nothing with a held decision. A different sign-in, a sign-out
or a device reset is refused by the binding re-read as for every account
action. Peers check a handover against the signed Commit admission time
(see the succession rule), rather than the time an offline member catches up.
A decision target is at most 320 bytes.

### MLS chat (chat v2 MLS actions)

The MLS half of chat v2, on top of the conversation-state layer above: the
same sealed record, the same per-conversation lock, the same `permit`
(canonical v4) and the same gate, in the same order — size cap, strict decode,
validation, request/permit binding, window, server signature — before the
state directory is opened. Then the MLS library must be linked
(`CHAT_MLS_CAPABILITY_REQUIRED` otherwise), and the device session opens as the
device's **active** leaf key, which must belong to the permit's account. The
MLS group state inside the record is read and written by the Keeper only; **no
action carries the group state, a secret, or a key across IPC** in either
direction. The product-level model is the "In-App Chat (MLS)" section of the
control-plane `docs/agent-guide/security-model.md`.

**All or nothing.** Every action is one chatstate transaction and one file
replacement. A refusal at any step — permit, validation, §5.3 leaf
verification, MLS, storage — persists no group state, no pending Commit and no
KeyPackage pool deletion, and a refusal up to and including MLS writes no pin
and no newest-declaration record. The pins and
newest-declaration records a verification staged are written once the MLS
operation they belong to has succeeded, and **before** the chatstate write
(0.0.55). Until 0.0.54 they were written after it, and a crash between the two
left a group state holding a leaf whose account key was never pinned, so the
next leaf of that account was taken as a first use whatever key it carried.
In this order the worst a crash leaves is a pin whose state was not written,
which is the same key the retry pins again. A refusal that comes after the MLS
operation succeeded (the state write failing, a handshake that produced
another epoch than the log claimed, a Welcome of another conversation) leaves
its pins too: they are keys an operation MLS authenticated carried, which is
what a first use is taken from anyway. A refusal before it, by the verifier or
by MLS, still writes none.

**Off the MCP surface.** None of these is in the pinned MCP set, and
`registry_mcp_surface_test.go` fails if one is added to it or if an MLS chat
action is registered without being named in the guard.

**Request size.** The chat-state 32 KiB cap does not fit a KeyPackage batch, a
Commit or a Welcome, so the membership and handshake requests are capped at
1 MiB (`MLSChatMaxRequestBytes`): 32 KeyPackages of at most 8192 bytes, or one
Commit or Welcome of at most 262144 bytes (`chatstate.MaxCommitBytes`), in
Base64, with room for rotation chains.

**Pending and confirmed (§7.3).** `mls_group_create` and `mls_commit_build`
leave their Commit pending: the confirmed epoch, the send chain and the
rollback anchor do not move, and `welcome_releasable` is `false`. Post the
Commit (and Welcome) to `POST /:id/mls/commit`, then report the CAS verdict
through `mls_commit_confirm`. Until then a new Commit, a new send, a new MLS
open and a join are refused with `CHAT_MLS_COMMIT_PENDING`.

**Membership checks the credential, not only §5.3.** Each member to Add names
the `account_id` and `device_id` the caller asked the server for, and a
KeyPackage whose credential names anyone else is refused with
`CHAT_MLS_LEAF_UNTRUSTED`. §5.3 accepts any account whose declaration
verifies, so a server answering a request for Bob with Mallory's valid
KeyPackage would otherwise pass. Groups are named by their conversation id,
and `mls_join` refuses a Welcome whose group has another id.

**Rotation reaches existing groups through `update_self` (P3).** After
`mls_leaf_declare` (rotate) and `mls_leaf_promote`, groups this device is
already in still sign as the old leaf key. The next `update_self` Commit
replaces the leaf with the active key and its declaration
(`set_new_signing_identity` + `set_leaf_node_extensions` on the mls-rs 0.56
commit builder). Receivers see the replacement as an **entering** leaf: the
full §5.3 checks, the expiry check, and the newest-declaration check, which
advances their record. The Rust gate admits a new signature key for the same
credential identity only when the Go verifier approved it for that operation;
a changed identity is never a valid successor.

**Commit authority (0.0.55, design Q3, Q4, Q5 (b), Q13, Q27).** Every Commit
this Keeper builds or applies is judged on what it adds, removes and does to
the room roles, before the library applies it, from the authenticated group
state and from signatures by accounts whose keys this device pins — never on
the server's word alone (policy 5). mls-rs runs with custom `MlsRules`: its
`filter_proposals` admits Adds (the leaf gate judges those), exactly the Removes
the Go side approved for that one operation, and a GroupContextExtensions
proposal that changes nothing but the roles extension; it refuses every other
proposal type. The same rules check the room roles directly from the group
context, for a Commit this device builds and for one it receives alike.

**Room roles (Q3 phase 2).** A room carries its roles in the GroupContext
extension `0xF0D1`, set by its creator at `mls_group_create`, which requires
them (0.0.58):

```
dragpass.chat.roles|1|room|<account_id>:<role>,<account_id>:<role>,...
dragpass.chat.roles|1|dm|
```

accounts lowercase and sorted, roles `owner` or `admin`, exactly one owner; a
DM carries the `dm` marker and no roles. Every leaf this Keeper makes
advertises `0xF0D1` in its capabilities, which mls-rs requires of every leaf of
a group carrying it: a member whose Keeper predates this cannot be added to such
a group (`CHAT_MLS_ROLES_UNSUPPORTED`). The rules:

- A **roles change** is accepted only from the owner under the current roles.
  One exception, the **ownerless claim**: when the owner holds no leaf any
  more (removed with the org's signed statement), an admin under the current
  roles, or any member when no admin holds a leaf, may make itself owner and
  change nothing else. Roles are never dropped, a DM's never change, and every
  entry must name an account holding a leaf after the Commit.
- An **Add** in a room needs the committer to be owner or admin; in a DM there
  is none after the create; an Add paired with a Remove of the same account
  (R2: a replace or a rejoin) is always allowed. An added account that still
  holds a role entry needs the owner to reset the roles in the same Commit.
- **One active device per account**, in every group (room or DM), on
  receipt as on build, judged on the tree **after**
  the Commit (wave 5c, Q14, N1): every account in the candidate tree must
  hold at most one leaf once it is applied. That refuses a new leaf beside one
  the account keeps, two new leaves of one account in the same Commit, a
  re-seat that brings two leaves for the one it removes, and any Commit that
  keeps a duplicate a group already held from before the rule (an empty
  Update included; only a Commit that removes all but one of those leaves is
  accepted). Nothing repairs such a group on its own; its way on is a new
  group. A joiner holds a Welcome's tree to the same rule and does not join
  one that breaks it (`mls_join`). A second device takes the first one's seat (a handover replace, a
  recovery replace, or a rejoin); it never sits beside it. Two entering
  leaves of one account are usually refused
  earlier, by the leaf check: both declarations cannot be that account's
  newest.
- A **Remove** of account A's leaf by committer C is accepted when **R1** A is
  C's own account; **R2** the same Commit adds a leaf of A; **S** a verified
  statement the Commit carries covers that leaf (below); or **RR** C's role
  allows it: the owner removes anybody, an admin anybody but the owner and the
  admins.

**Signed statements.** Three account-key signatures (RSA-PSS SHA-256, the
rejoin request's shape):

```
dragpass.org.member.removal|1|<org_id>|<removed_account_id>|<admin_account_id>|<removed_at>
dragpass.chat.leave|1|<conversation_id>|<account_id>|<requested_at>
dragpass.mls.device.revoke|1|<account_id>|<device_id>|<revoked_at>
```

The Keeper that builds a Remove verifies the statements the request hands it
(`CHAT_MLS_STATEMENT_UNVERIFIED` otherwise, nothing built) and carries them in
the Commit's authenticated data ("Commit evidence" below). The committer's signature covers them, so a
receiver — catching up included — verifies the same bytes without asking the
server, and a server that strips or alters them breaks the Commit. A leave and
a device revocation verify under the account key in the removed leaf's own
declaration in the authenticated tree (pinned when the leaf entered); a
revocation covers only that device's leaf, and only one declared no later than
the revocation. An org removal verifies under the `admin_public_key` it
carries, held to this device's pin for the admin account (TOFU when none,
recorded; a changed key refuses), and must name this permit's organization.

**Commit evidence (0.0.55).** A Commit's MLS `authenticated_data` is empty or
exactly one JSON document:

```
{"v":1,"org_removals":[...],"leaves":[...],"device_revocations":[...],"handovers":[...]}
```

Every list is optional and omitted when empty; a document with all four
empty is not written (the Commit carries no data). `org_removals`, `leaves`
and `device_revocations` are the signed statements above (each ≤64), and
`handovers` the leaf handovers of "Device succession" below (≤32). One strict
decoder reads it for both rules: an unknown field, another `v`, trailing
bytes, a list past its bound or more than 1 MiB refuses the Commit (on
receipt it is blocked (`unauthorized_commit`, a sync block)), so data one rule wrote is never
read as "nothing" by the other. A Commit may carry both kinds at once: a
replace whose Remove also rests on a statement verifies under both rules from
the same bytes. The Keeper that builds a Commit writes one document holding
the statements its request handed in and the handovers of its `replace`
entries, and judges its own build over those bytes exactly as a receiver
will.

- A Commit this device **builds** is judged by the same rules over the change
  the plan would make. `user_initiated: true` gates the app's intent and is
  never authority: a local Add, a role-based Remove and an owner's roles change
  need it; a Remove on a signed statement, a migration and an ownerless claim do
  not. `replace` needs the permit's `pending_leaf_replacements` (as before);
  `rejoin` needs the account's own signed request and a leaf of the account in
  the authenticated tree (below). A refusal is `CHAT_MLS_COMMIT_UNAUTHORIZED`
  and builds nothing. A create is the group's first Commit and is judged by the
  library's rules against the roles it sets.

**What the client cannot know on its own.** Whether somebody left the
organization: a server that serves no statement keeps that account in the
group. Who the org admins are: the admin set is server-attested, and an admin's
first key is taken on trust. A replayed statement: a leave or a removal names
an account, not an epoch, so a server that serves an old one after the account
came back can have it removed again, for as long as the statement is inside its
window. **The window (Q10):** an org removal and a leave are valid for 30 days
(`MLSStatementMaxAgeSeconds`) after the time they were signed at (`removed_at`,
`requested_at`), read against the verifying Keeper's clock, at build and on
receipt. Past it the build is refused with `CHAT_MLS_STATEMENT_UNVERIFIED`, and a
received Commit whose Remove rests on it is refused and is blocked
(`unauthorized_commit`, a sync block). A device that was offline for more than 30 days and
catches up on a Commit whose Remove rested on a statement that was fresh when
it was built latches on it too: the receiver has no trusted time for when the
Commit was accepted (stated, not hidden). A statement dated ahead of the clock
is not refused, since only its signer can date it. The pending removal list in the permit is
only a reason to stop encrypting (S-1); it is no longer authority for a Remove.

**A group without roles takes no Commit (0.0.58).** Such a group was made by
an unreleased build before 0.0.55, or by an admin's create before 0.0.58.
Nothing in its authenticated state says who may change it, so it takes no
Commit at all, from anyone and of any kind (Add, Remove, update, signed
statement, re-seat, or roles set on it), on receipt as on build. A build is
refused with `CHAT_MLS_ROOM_RECREATE_REQUIRED` and nothing is built; a received
one is refused like any unauthorized Commit (`unauthorized_commit`, a sync
block). `mls_conversation_status` reports `authority: "roleless"`. Messages can
still be sent and read; the way on is a new room. This replaces the
`legacy_temporary` rules of 0.0.55–0.0.57.

**A Commit the rules refuse on receipt is not applied (Q4), and it does not latch the conversation (N3).** One bad row must never lock a conversation for good: a malicious server, or one member's modified client, can always produce such a Commit. The refusal is recorded as a **sync block** on that row instead, in the conversation's anchor (the keyring entry under `chat-state-anchor:`, field `sync_block`: `{ epoch, cause, committer_account_id, committer_device_id, commit_sha256 }`). Nothing else in the anchor moves (generation, reserved ceiling, epoch, watermark, the rekey fields) and the state file is not written, with one exception: when this device's own pending Commit lost its epoch to the refused one (`mls_commit_confirm` superseded), the lost pending is dropped and the confirmed state written back unchanged. The answer is `CHAT_MLS_ROW_REFUSED` with the block as `data` (a refusal by the leaf check keeps `CHAT_MLS_LEAF_UNTRUSTED` and records a block with `cause: "leaf_untrusted"`). While the block holds: nothing is applied past the confirmed epoch (a later row is `CHAT_MLS_EPOCH_STALE`); a new message is refused with `CHAT_MLS_SYNC_BLOCKED`; reading the history, and building this device's own Commit for that epoch, still work. It clears when a valid Commit for its epoch is applied: another row the server serves for that epoch, this device's own Commit once the server accepts it, or the same row re-judged once what refused it no longer does (a changed key the person has since verified). `mls_conversation_status` reports it as `sync_blocked` (null when none). What still latches (`needs_rekey`) is a real state problem: rollback, missing state, a watermark ahead, and a fork (the server serving, for an epoch this device already confirmed, another Commit than the one it applied). A block that no valid Commit ever clears leaves the conversation stopped, and the way on is a new group (room recovery).

**Device succession (0.0.55, design §0.3 policy 1, Q1).** A Commit that
removes a leaf of account A and adds a leaf of A under **another signature
key** hands A's seat to a different device. Built or received, it is allowed
only with a **leaf handover** for it: a statement naming the removed leaf
(device and key fingerprint) and the added leaf (device and key fingerprint),
signed with the **removed leaf's own signature key**, carried in the Commit's
MLS `authenticated_data` as the `handovers` list of the evidence document
("Commit evidence" above), each `{ account_id, old_device_id,
old_signature_key_fingerprint, new_device_id, new_signature_key_fingerprint,
issued_at, expires_at, signature }` (at most 32). The
removed leaf is read from the tree the Commit is applied to, so the key a
handover verifies under is the authenticated group's and never one a server
serves. `mls_leaf_handover_sign` is the only thing that makes one. A received
Commit whose succession no handover covers — none at all, data that is not
exactly an evidence document, one signed by any other key (the new leaf included), or
one naming another old or new leaf — is refused and is blocked
(`unauthorized_commit`, a sync block) like any other refusal above. A leaf of A re-added
under the **same** key (a rejoin) is a re-seat and is not judged here; a
`rejoin` whose KeyPackage carries another key than the account's leaf in the
tree is refused at build with `CHAT_MLS_COMMIT_UNAUTHORIZED`, since every
receiver would refuse it. **Time.** `issued_at < expires_at <= issued_at +
604800` (7 days, lv97; a zero-length window is refused); the old device signs `expires_at = issued_at + 7
days` and refuses to sign once the takeover request (600 s) expired. Every
verifier (`mls_leaf_handover_sign`'s own check, the wire decoder, the
succession rule and the API's approve endpoint) refuses a handover valid
for longer than 7 days. Building a new
replacement requires `issued_at <= now < expires_at`. Receiving a replacement
or confirming a local pending replacement requires
`issued_at <= admitted_at < expires_at`, where `admitted_at` comes from a
verified, separate server admission receipt. This permits an offline member to
apply a timely admitted Commit after expiry, but does not permit a new expired
replacement. Missing or invalid evidence preserves pending state and refuses
application. No expiry extension or automatic recovery is performed. The
`expires_at` the API compares at admission is the one the old device
signed, the same value this rule compares. **Server-side only:** the API
also refuses to admit a replacement (and the declaration that consumes the
approval) once either device was revoked, the account key changed, or the
account logged out of all devices after the approval it recorded. A
receiving Keeper cannot know about revocations, so that check is no
guarantee against a malicious server; within the 7 days such a server can
still deliver the succession the old leaf approved. **What
this closes**: a device that obtained the account key without the old device
(a password login) can declare a leaf, but no honest member builds its
replace and no honest receiver applies one. **What it cannot close**: whoever
holds the old device approves; a stolen unlocked old device approves too. The
device-lost path is account recovery, which is a new identity and never a
succession (Q2).

**Signed Commit admission.** The API includes an optional `admission` object
in a handshake row's `commit_attestation`: `{ admitted_at, server_key_version,
signature }`. The existing roster signature is unchanged. The separate
RSA-PSS signature covers:

```
dragpass.chat.commit.admission|1|<conversation_id>|<epoch>|<sha256hex>|<admitted_at>|<server_key_version>
```

The digest is over the exact decoded Commit bytes. Admission time is Unix
seconds sampled from the database inside the Commit transaction and persisted
on the row; fetching or replaying that row does not change it. The API checks
declared pending handovers against that same time before accepting the Commit.
Keeper verifies the receipt's signature, key version, conversation, epoch and
digest. An `admitted_at` ahead of the Keeper's clock still verifies, but no
handover is valid at it: a succession judged at that time (receiving a
replacement, or confirming a local pending one) is refused, and a Commit that
carries no handover is not refused for it, so a Keeper clock behind the
database does not stall chat. When every handover the succession relies on is
valid at the signed `admitted_at` itself, that refusal is retryable:
`CHAT_MLS_ADMISSION_TIME_AHEAD`, with nothing applied or written, no sync block
and no refusal of the committer, and the same row (or the same pending Commit)
is judged again on a later sync, once the clock reaches `admitted_at`. A
handover outside its window at `admitted_at` (at or past `expires_at`, before
`issued_at`) is refused as before, as an unauthorized Commit
(`CHAT_MLS_ROW_REFUSED` on receipt, `CHAT_MLS_COMMIT_UNAUTHORIZED` on
confirm), whatever the Keeper's clock. It still requires the old leaf's
signature and membership authority; a server timestamp grants neither. A
malicious server's deliberate backdating is outside this receipt's guarantee.

For own acceptance, App obtains the stored row and sends its attestation as
`accepted_attestation` on `mls_commit_confirm`. Keeper verifies it against its
sealed pending bytes under the conversation lock before promotion. Superseding
Commits use `winner_attestation`; received rows use `commit_attestation`.
App preserves pending state when a successful POST's receipt lookup fails.
Both peers advertise `handover_admission.v1`, and App requires it from the API
and Keeper before opening chat. This compatibility signal is not a substitute
for the per-operation checks. Non-handover Commits do not require admission
evidence, but any supplied receipt must verify.

**Strict policy in chat (0.0.55, design Q8 (a) + (ii)).** The device-local
`require_verified_peers` toggle (`peer_key_policy_set`, set only from the
extension options page, never read or written by the server) also governs
this device's MLS operations. "Unverified" is a pin in `tofu` or `rotated`, or
no pin at all; `changed` is refused whatever the policy says.

| | off | on |
|---|---|---|
|Local Add (create, add, replace, rejoin)|allowed if the leaf verifies|refused with `CHAT_MLS_PEER_UNVERIFIED` while any account it brings in is unverified|
|Join from a Welcome|allowed if every leaf verifies|refused while the tree holds an unverified account; the pool entry is kept|
|Send|allowed|refused while the confirmed tree holds an unverified account, naming them|
|Read (display, history)|allowed|allowed|
|A received Commit that brings in an unverified leaf|applied|applied, never refused (refusing it would fork this device off the group); sends are then refused by the rule above until that member is verified or removed|

The send check runs under the conversation lock on the state the send would
encrypt with (`chatstate.SendRequest.Admit`), so no Commit can slip in between
the check and the encryption. An unreadable policy record fails closed. Set by
an organization is future work: Q8 (c) needs a signed organization policy
first, and until then only this per-device setting exists. It is per device
and not per owner, like the wrap policy it is.

**Account recovery seats a new identity (0.0.55, design Q2).** RK24 recovery
registers a new account key, and the recovered device's leaf carries it. A
replace with **no handover** is allowed only for such a leaf: its account key
differs from the removed leaf's (and it verified at all only over a rotation
chain from the pinned key, so `rotation_statements` must carry the recovery
statement), and the committer is another account. Building one also needs
`user_initiated: true`: automation never seats a recovered identity, a person
does — in a DM the peer, once; in a room its owner or admin. In a room whose
group context carries roles, the Keeper holds that rule on both sides; a
group without roles seats nobody. Unauthorized received Commits are blocked
(`unauthorized_commit`, a sync block). It is not the old identity's succession: the peer's
pin for the account moves to `rotated` over the chain (never to `verified`),
and the leaf-replacement latch keeps every member's sends in that conversation
refused until the Commit is confirmed or applied. A device of the **same**
account key without a handover is refused whoever asks
(`CHAT_MLS_COMMIT_UNAUTHORIZED`). The recovered account's old device, if it
turns up, still holds the old account key and refuses the leaf that claims its
own account under the new one (`CHAT_MLS_LEAF_UNTRUSTED`); it is out of the
group either way.

**Commit attestation (0.0.55).** A handshake row may carry
`commit_attestation { member_account_ids, server_key_version, signature }`:
the server's RSA-PSS SHA-256 signature over

```
dragpass.chat.commit|1|<conversation_id>|<epoch>|<commit_sha256_hex>|<member_account_ids>|<server_key_version>
```

where `member_account_ids` is the member set the row's Commit declared, lowercase
UUIDs ascending joined with `,`, and `commit_sha256_hex` the SHA-256 of the
Commit bytes. `mls_process` takes it as `commit_attestation`, and
`mls_commit_confirm` (superseded) as `winner_attestation`, verified against the
epoch the pending Commit's winner produces. It describes the server's roster
claim but never authorizes an Add or Remove. One that does not verify is
`CHAT_STATE_NOT_AUTHORIZED` and applies nothing: a tampered row is never read as
an old one. Golden:

```
dragpass.chat.commit|1|33333333-3333-4333-8333-333333333333|7|66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925|11111111-1111-4111-8111-111111111111,55555555-5555-4555-8555-555555555555|2
```

**Signed rejoin (0.0.55, design Q6).** A device whose every Welcome was
unusable asks `mls_rejoin_request_sign` for a request signed with its account
key over

```
dragpass.mls.rejoin|1|<conversation_id>|<account_id>|<device_id>|<signature_key_fp>|<requested_at>
```

(its active leaf's key, now) and posts it to the server. A member that
re-seats the account passes it back in `mls_commit_build` `rejoin`. The Keeper
refuses it with `CHAT_MLS_REJOIN_UNVERIFIED` unless the KeyPackage's credential
names the request's account and device, its leaf signs with the key the
request names, the request verifies under the account key that leaf's
declaration carries (which the entering-leaf check then holds to this owner's
pin), and `requested_at` is within 30 days and not ahead of the clock. The
Commit removes every leaf the account holds and adds the KeyPackage in **one**
Commit, the R2 shape every receiver accepts. An account with **no leaf in the
authenticated tree is refused** (`CHAT_MLS_COMMIT_UNAUTHORIZED`) and never
added: the unusable-Welcome case always leaves its dead leaf there, and a
rejoin of any other account would let whoever lists rejoins pick an account to
add. There is no unsigned rejoin, no pure-Add fallback, and a bare Remove ahead
of a re-add is not authorized. Golden:

```
dragpass.mls.rejoin|1|33333333-3333-4333-8333-333333333333|11111111-1111-4111-8111-111111111111|d1111111-1111-4111-8111-111111111111|66687aadf862bd776c8fc18b8e9f8e20089714856ee233b3902a591d0d5f2925|1788999000
```

**Fork ring (0.0.55, design Q16).** The record keeps the epoch and SHA-256 of
the Commit behind each of the last 64 epochs this device confirmed from a
Commit it held (its own accepted ones, winners it applied, rows it processed).
A handshake for an epoch at or below the confirmed one is compared against it:
the same bytes are `CHAT_MLS_EPOCH_STALE` as before, other bytes latch the
conversation with `rekey_cause: "fork"` and `rekey_epoch`, with the latch data
above. No merge, no new conversation. An epoch older than the ring, and the
epoch this device joined at (it never held that Commit), cannot be compared.
`mls_group_create` is the exception to nothing here: its accepted create is
noted like any other.

**Handshakes apply in epoch order.** A handshake row from
`GET /:id/mls/handshake` is applied only if the epoch it produced is the one
after this device's confirmed epoch. The rule is on epochs, not on `seq`,
because handshakes and application messages share one gap-free `seq` axis, so
a gap between two handshake seqs is ordinary and says nothing about a skipped
handshake; the server keeps one handshake per epoch and MLS binds the epoch
into the Commit. A row already applied (including this device's own accepted
Commit coming back) and a row that comes after one not yet applied are both
`CHAT_MLS_EPOCH_STALE`, except an exact replay of a received Remove Commit at
the same `seq` and epoch. The latter returns its persisted
`removed_account_ids` receipt so a lost IPC response cannot hide the removal.
Replaying the same bytes at another `seq` remains stale.

`mls_decrypt_batch_for_app_display` also returns `epoch_unavailable` for a
message from a prior epoch whose local key is no longer retained. Its
`plaintext_b64` entry and sender fields are empty, and other messages in the
page may still open. Keeper uses at most 16 prior epochs for at most 30
days, whichever bound is reached first. Expired keys disappear from memory
on access and from the active sealed file on its next state write; an offline
file is not rewritten at the exact expiry time. A sealed state in the
`DPMLSGS1` format of unreleased development builds, which has no trusted
insertion times, is refused rather than loaded.

**A removed sender's earlier messages still open (0.0.58).** mls-rs keeps
only the signature public keys of a prior epoch, not its credentials. Once a
Commit removes the sender, replaces its leaf, re-keys it, or gives the index
to someone else, mls-rs refuses that sender's prior-epoch messages rather than
attribute them to the leaf's current holder. So every Commit this device
applies (its own accepted one, a winner, a processed row) first archives the
whole group state of the epoch it ends, without a pending Commit, inside the
sealed MLS state (`DPMLSGS3`; a `DPMLSGS2` blob reads as one with no archive).
A message mls-rs refuses that way is opened against the archive of its own
epoch: decrypted with that epoch's secret tree, its signature checked against
that epoch's tree, and its sender read from the credential that tree holds at
the sending leaf. Whether the sender was a member is judged as of that epoch,
never by the current roster. It is answered `shown` under that sender, with
its own epoch in `epoch`, sealed into the local history like any first
delivery, and the archive loses the key it consumed. The current group does
not change. An archive lives exactly as long as the prior epoch it belongs to
(16 epochs or 30 days), so it keeps nothing that epoch's retained secrets
did not already open; it does hold that epoch's whole state, including this
device's own leaf keys for it, which makes the stored state larger: about one
group state per retained epoch.

It returns `sender_unavailable` (0.0.58) for such a message only when it
cannot be opened that way: the epoch ended before this Keeper archived epochs
(no archive), or the message's `seq` is after the `seq` of the Commit that
ended its epoch. The server takes a message only in the epoch it currently
confirms, so a message of epoch E numbered after the Commit that produced E+1
was sent once E was over, and a member that Commit removed still holds E's
keys. The bound is known when this device applied that Commit through
`mls_process`, which records its `seq`; for a Commit this device confirmed as
its own the Keeper has no `seq`, and the message is judged on its epoch alone,
as mls-rs judges a prior-epoch message from a sender still in the group. A
position this device already delivered is not shown a second time from the
archive (it answers `sender_unavailable`). The entry is empty like the other
boundary states, nothing is opened or written for it, it answers the same on
every read, and the rest of the page proceeds. A message whose epoch is past
the retention is `epoch_unavailable`, archive or not. Before 0.0.58 the
refusal failed the whole batch, so a page holding one such message never
opened.

The `epoch` of a `shown` item is the epoch the message was sent in (0.0.58).
Before, a prior-epoch message opened from the retained secrets reported the
epoch the group was at when it was opened.

It returns `unsupported` (0.0.58) for a message that opens and holds anything
but non-empty, well-formed UTF-8: bytes a client of another version, or a
member running something other than this Keeper, put in it (`mls_encrypt`
itself still refuses anything that is not text). Its `plaintext_b64` entry is
`""`; the sender and position fields are the authenticated ones. It is opened
and sealed into the local history like any message, so its key is consumed
once and a re-read answers `unsupported` again with `from_history: true`. The
rest of the page proceeds. Before 0.0.58 such a message failed the whole
batch with `CHAT_MLS_FAILED`, so nothing after it in the room ever showed.

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`mls_group_create`|`permit`, `org_id`, `conversation_id`, `client_commit_id` (UUID), `members` (1..32 × `{ account_id, device_id, key_package_b64 (≤8192B) }`, one entry per device, not the caller), `rotation_statements?`, `room_name_plaintext_b64?` (1..256B, UTF-8; rooms only, 0.0.52), `app_context_b64?` (1..65536B; 0.0.55), `roles` (`{ kind: "room"\|"dm", entries: [{ account_id, role }] }`; a room names this account owner; 0.0.55, required 0.0.58)|`{ client_commit_id, expected_epoch (0), commit_b64, welcome_b64, welcome_releasable (false), created, generation, name_epoch?, name_iv_b64?, name_ciphertext_b64?, leaf_trust? }`|(0.0.55) `roles` is written into the group context at create (see "Room roles"); (0.0.58) it is required, and a request without it is `CHAT_STATE_INVALID_INPUT`. Creates the conversation's group at epoch 0, verifies every member (§5.3 plus the credential match), and builds the Add, pending, in one transaction. Idempotent on `client_commit_id`: a retry answers from the stored Commit with `created: false`. A conversation that already holds a group or a pending Commit is `CHAT_STATE_CONFLICT`. (0.0.52) With `room_name_plaintext_b64` the name is resealed for epoch 1 from the pending create and returned as `name_*` (see "Room names" below); a retry reseals it again under a fresh IV. (0.0.55) `app_context_b64` is the app's own description of the Commit, opaque to the Keeper and never a secret by contract; it is stored with the pending Commit and returned by `mls_conversation_status` as `pending_app_context_b64` until the verdict, and a retry under the same `client_commit_id` keeps the first one. The name the first build sealed is stored with the pending Commit too (ciphertext only) and reported by `mls_conversation_status` as `pending_name_epoch` / `pending_name_iv_b64` / `pending_name_ciphertext_b64`; a retried build still answers with a name only when it carries one. (0.0.55) `leaf_trust` lists how the leaf verifier judged each account this call let in (see "Trust state in MLS responses" below); absent when it let none in. A retry answered from the stored Commit judges nothing and carries none.|
|`mls_group_discard_unaccepted`|`permit`, `org_id`, `conversation_id`, `client_commit_id` (UUID)|`{ discarded, generation }`|(0.0.52) Drops this device's own group create that was never accepted, so `mls_join` can take the winning create's Welcome. Succeeds **only** when the pending Commit is the one named, was built against epoch 0 (the create), and the record was never confirmed past epoch 0; then the group state and the pending Commit are removed and nothing else changes. Every other state — another `client_commit_id`, a confirmed group, a joined group, a pending Commit that is not a create — is `CHAT_STATE_CONFLICT` and writes nothing. Idempotent: with no group and no pending Commit left it answers `discarded: false`. See "A lost create" below.|
|`mls_commit_discard_refused`|`permit`, `org_id`, `conversation_id`, `client_commit_id` (UUID), `expected_epoch` (>= 1), `refusal_code`|`{ discarded, generation }`|Drops this device's own pending Commit that the server definitively refused. `refusal_code` must be one of `CHAT_ACCESS_DENIED`, `CHAT_MLS_MEMBER_SET_STALE`, `CHAT_MLS_REMOVAL_PENDING`, `CHAT_ROOM_MEMBER_LIMIT`, `CHAT_ROOM_OWNER_LEAVING`, `CHAT_ROOM_ROLE_REQUIRED`, `CHAT_SELF_REMOVE_REFUSED` (`CHAT_STATE_INVALID_INPUT` otherwise). `CHAT_MLS_EPOCH_STALE` and `CHAT_MLS_REMOVAL_IN_PROGRESS` are refused before that list is read: each means the server holds or may take the Commit. Succeeds **only** when the pending Commit is the one named, was built on `expected_epoch`, the group's confirmed epoch is still that epoch, and the Commit was built under the chat login generation current now (read under the keychain process lock); then the pending Commit is dropped and the confirmed state is written back unchanged. Every other state, including nothing pending, is `CHAT_STATE_CONFLICT` and writes nothing. Not idempotent. See "A refused Commit" below.|
|`mls_epoch_comparison`|`permit`, `org_id`, `conversation_id`|`{ epoch, digest_b64 }`|(0.0.56) App only (a Native Messaging frame is refused). Returns a room- and confirmed-epoch-bound SHA-256 digest derived inside the Rust MLS boundary from the MLS epoch authenticator. The raw authenticator never crosses the C ABI or Go. Refuses when a Commit is pending, no group exists, or the loaded MLS epoch disagrees with the sealed record. This is an App-only manual comparison aid: matching values observed and compared through an independent channel provide evidence that the participants hold the same MLS state at that epoch. It is not a server-independent identity proof, is not persisted as a verified status, and does not automatically detect a split view. The typed App Local RPC route exposes it to the App; no Extension caller is added, and the action stays off the MCP surface.|
|`mls_conversation_forget_removed`|`permit`, `org_id`, `conversation_id`|`{ forgotten, generation }`|(0.0.53) Drops the group state of a conversation this device was removed from, so a later `mls_join` lands in a clean record. Succeeds **only** when the last Commit applied to the confirmed state removed this device's leaf (`mls_process` or `mls_commit_confirm` answered `removed: true`, and no join or create has replaced the group since); then the group state, the pending Commit, the removal latch and the leaf-replacement latch are removed. The sealed local history, the received marks, the outbox and the confirmed epoch stay, so a re-read keeps working and the rollback anchor is judged as before. Every other state is `CHAT_STATE_CONFLICT` and writes nothing, and a record latched `NeedsRekey` is `CHAT_STATE_REKEY_REQUIRED`. Idempotent: with no group and no pending Commit left it answers `forgotten: false`. Call it **before** `mls_join`. See "Switching back after a takeover" below.|
|`mls_commit_build`|`permit`, `org_id`, `conversation_id`, `client_commit_id`, `expected_epoch` (≥1), exactly one of `add` (1..32 members), `remove_account_ids` (1..64 UUIDs; every leaf of each account), `replace` (1..32 × `{ account_id, key_package_b64 (≤8192B), handover? }`, one entry per account; 0.0.51, `handover` 0.0.55), `rejoin` (1..32 × `{ account_id, device_id, key_package_b64 (≤8192B), request }`, one entry per account, `request` as `mls_rejoin_request_sign` returns it; 0.0.55), `revoke_devices` (1..64 × `{ account_id, device_id }`; 0.0.55), `update_self: true`, or `set_roles` alone; `set_roles?` (the complete new role list; alone, or with `add`, `remove_account_ids` or `revoke_devices`; 0.0.55); `org_removal_statements?`, `leave_statements?`, `device_revocations?` (each ≤64; 0.0.55); `user_initiated?` (`add`, `remove_account_ids`, `set_roles`, `replace`; 0.0.55); `rotation_statements?`; `app_context_b64?` (1..65536B; 0.0.55); `room_name_plaintext_b64?` (1..256B, UTF-8; rooms only, 0.0.52)|as `mls_group_create`; `welcome_b64` empty unless the Commit adds; `leaf_trust` only for `add` and `replace` (0.0.55)|One pending Commit of one kind. A plan that mixes kinds is refused (validation, and `chatstate.CommitPlan` below it). `expected_epoch` is checked against the confirmed epoch before anything is built (`CHAT_MLS_EPOCH_STALE`). A Remove never refuses on the S-1 latch: it is the way out of it. A Remove naming an account with no leaf in the group is `CHAT_MLS_FAILED` rather than a smaller Commit. **`replace`** (design M4.4) is the way out of the leaf-replacement latch: for each entry, one Commit removes every leaf of the account whose signature key fingerprint is not the replacement's and adds the given KeyPackage. Every account must be one this permit lists in `pending_leaf_replacements` (`CHAT_STATE_INVALID_INPUT` otherwise, before anything is opened). The KeyPackage's credential must name that account, and its leaf's signature key fingerprint must equal the `new_signature_key_fp` the **current permit** lists for it: any other key — the old device's, or one substituted — is `CHAT_MLS_LEAF_UNTRUSTED`. It then passes the full §5.3 verification as an entering leaf, freshness included. An account with no leaf under another key is `CHAT_MLS_FAILED`: there is nothing it replaces. (0.0.55) Each entry needs the old device's `handover` ("Device succession" above): it must be signed by the leaf the replace removes and name the KeyPackage's leaf (`CHAT_MLS_HANDOVER_INVALID` otherwise), and it rides in the Commit's authenticated data ("Commit evidence" above). An entry without one is an account recovery ("Account recovery seats a new identity" above): it needs `user_initiated: true` and a leaf carrying another account key than the one it replaces, and is `CHAT_MLS_COMMIT_UNAUTHORIZED` otherwise. Several accounts in one `replace` are fine. A refusal builds and writes nothing. A device the replace removes still processes the Commit (the leaf it adds is verified like any entering leaf) and sees `removed: true`. (0.0.52) With `room_name_plaintext_b64` — the name as this device last opened it — the name is resealed for `expected_epoch + 1` from the pending Commit, before the CAS, and returned as `name_epoch` / `name_iv_b64` / `name_ciphertext_b64` for `POST /:id/mls/commit` to store atomically with the Commit. A reseal that fails refuses the build and persists no Commit. (0.0.55) `app_context_b64` and the stored first name as for `mls_group_create`: an app that lost its own note of a pending Commit reads the description and the name back from `mls_conversation_status` and rebuilds the same request, which answers with the stored Commit and Welcome, so it can post the Commit again rather than leave the conversation `commit_pending` for good. (0.0.55) Every kind is held to the Commit authority rules above before anything is built, over the change it would make: the group's roles, the signed statements handed in (verified first: `CHAT_MLS_STATEMENT_UNVERIFIED`, and carried in the Commit together with any handovers as one evidence document), and `user_initiated` as the app's intent; a refusal is `CHAT_MLS_COMMIT_UNAUTHORIZED`. **`revoke_devices`** removes exactly the leaf of each `(account_id, device_id)`, on a matching signed `device_revocations` entry; a device with no leaf is `CHAT_MLS_FAILED`. **`set_roles`** writes the new roles into the group context (a GroupContextExtensions proposal the rules judge); a member whose leaf lacks `0xF0D1` makes it `CHAT_MLS_ROLES_UNSUPPORTED`. **`rejoin`** re-seats each account in one Commit (every leaf it holds out, the KeyPackage in) after verifying its signed request (see "Signed rejoin" above; `CHAT_MLS_REJOIN_UNVERIFIED` otherwise); an account with no leaf in the group is `CHAT_MLS_COMMIT_UNAUTHORIZED`. The Removes a build makes are exactly the ones approved to the library's rules for that build.|
|`mls_commit_confirm`|`permit`, `org_id`, `conversation_id`, `client_commit_id`, `outcome` (`accepted` \| `superseded` \| `unknown`), `winner_commit_b64` (superseded only, ≤262144B), `winner_attestation?` (superseded only; 0.0.55), `rotation_statements?`|`{ outcome, epoch, welcome_releasable, removed, commit_b64, generation, leaf_trust?, winner_added_account_ids?, winner_removed_account_ids? }`|`accepted` promotes the pending Commit; `welcome_releasable` is `true` only here and only for an Add. `superseded` drops the fork and applies the winner's Commit (verified like any inbound Commit) to the epoch that never moved; `removed` says the winner took this device out. `unknown` writes nothing and returns the pending Commit in `commit_b64` and the epoch it was built against, so the caller can ask the server by `client_commit_id` and repost if needed. An id other than the pending one is `CHAT_STATE_CONFLICT`. (0.0.55) `leaf_trust` lists how the leaf verifier judged each account this call let in (see "Trust state in MLS responses" below); absent when it let none in. Only `superseded` can carry it, for the accounts the winner brought in. (0.0.55) The winner is judged by the Commit authority rules with `winner_attestation` as its evidence; a winner they refuse is blocked (`unauthorized_commit`, a sync block) instead of being applied, and the pending Commit stays as it was. `winner_added_account_ids` / `winner_removed_account_ids` are the accounts the winner added and removed a leaf of, one entry each and sorted, so a caller whose Commit lost can stop when the winner touched the accounts it was about instead of rebuilding (design Q20).|
|`mls_process`|`permit`, `org_id`, `conversation_id`, `seq`, `epoch` (the row's: the epoch the Commit produced), `commit_b64` (an MLS `PublicMessage`, ≤262144B), `commit_attestation?` (0.0.55), `rotation_statements?`|`{ seq, epoch, removed, generation, leaf_trust? }`|Applies somebody else's Commit through `ProcessVerified`: every leaf it brings in is verified, the replacement leaf of an Update included. Epoch order as above. A message that is not a `PublicMessage` is `CHAT_STATE_INVALID_INPUT`; application messages belong to the display path. While this device has a pending Commit it is `CHAT_MLS_COMMIT_PENDING`: the winner goes through `mls_commit_confirm` instead. (0.0.55) `leaf_trust` lists how the leaf verifier judged each account this call let in (see "Trust state in MLS responses" below); absent when it let none in. (0.0.55) The Commit is judged by the Commit authority rules with `commit_attestation` as its evidence; one they refuse is blocked (`unauthorized_commit`, a sync block) (see above). A row for an epoch already confirmed is compared against the fork ring and latches `fork` when it is another Commit; the check runs before the pending-Commit refusal, since it feeds MLS nothing.|
|`mls_join`|`permit`, `org_id`, `conversation_id`, `welcome_b64` (≤262144B), `rotation_statements?`|`{ epoch, leaf_trust? }`|Joins from a Welcome addressed to one of this device's KeyPackages (`JoinFromPool`), verifying every leaf of the tree, and records the epoch it joined at. A tree in which any account holds more than one leaf is refused with `CHAT_MLS_FAILED` before a leaf is verified (one active device per account, "Room roles" above): no group, no pin, and the pool entry is kept. The group state is written first and the pool entry deleted second. (0.0.55) Before the state write the entry is claimed for the conversation, and the joined record names the KeyPackage it consumed, in the same write as the group state; a crash before the delete therefore leaves proof, and the next open of the pool deletes that entry's private keys. A claim whose join never wrote keeps its entry. Refused with `CHAT_MLS_WELCOME_UNUSABLE` when no pool entry matches (the KeyPackage expired, was already used, or belonged to a leaf a promote has since replaced) or when the matching entry records another leaf than the active one (0.0.50; the entry is kept and the next promote drops it), with `CHAT_MLS_FAILED` when the group is another conversation's, with `CHAT_MLS_COMMIT_PENDING` over a pending Commit, and with `CHAT_STATE_REKEY_REQUIRED` on a latched conversation; nothing is written and the pool entry is kept on every refusal. (0.0.55) `leaf_trust` lists how the leaf verifier judged each account this call let in (see "Trust state in MLS responses" below); absent when it let none in. A join lists every other account in the Welcome's tree. (0.0.55) Under the strict policy a Welcome whose tree holds another account whose pin is not `verified` is refused with `CHAT_MLS_PEER_UNVERIFIED`; the pool entry is kept, so the same Welcome joins once those members are verified.|
|`mls_encrypt`|`permit`, `org_id`, `conversation_id`, `client_message_id` (UUID), `expected_epoch` (≥1), `plaintext_b64` (1..6144B, UTF-8)|`{ client_message_id, ciphertext_b64, epoch, leaf_index, content_type ("application"), generation, created }`|Design §7.2.1 T-c through `chatstate.Store.Send`: the position is recorded as in use and fsynced, the message is encrypted at it, and the advanced state and ciphertext are persisted, all inside one hold of the conversation lock. The response is what `POST /:id/messages` needs, including the position the library actually used (leaf, axis, generation) for the W2 watermark; the caller never picks it. Idempotent on `client_message_id`: a retransmission returns the stored ciphertext with `created: false`. Refused with `CHAT_MLS_ROTATION_PENDING` while the S-1 latch holds, or `CHAT_MLS_LEAF_REPLACEMENT_PENDING` while the leaf-replacement latch holds (0.0.51), before any position is peeked or burned, and with `CHAT_MLS_COMMIT_PENDING` while a Commit of this device is unsettled. (0.0.55) Under the strict policy it is also refused with `CHAT_MLS_PEER_UNVERIFIED` (naming them in `data`) while the confirmed tree holds another account whose pin is not `verified`, judged under the conversation lock on the state the send would encrypt with, before any position is peeked or burned. 6144 bytes is the plaintext bound because the StepFunction padding and the MLS framing must fit the 8208-byte stored ciphertext. (0.0.52) The plaintext is also sealed into the local history **in the same record write as the outbox entry**, at the send position and under this device's own account and device, keyed by `client_message_id` until `mls_mark_sent` gives it the server's seq; a retransmission seals nothing again.|
|`mls_mark_sent`|`permit`, `org_id`, `conversation_id`, `client_message_id` (UUID), `seq` (≥1)|`{ client_message_id, seq, bound, generation }`|(0.0.52) Binds the sealed copy `mls_encrypt` made to the seq `POST /:id/messages` returned, so a display batch answers that seq from the copy. Idempotent: the same pair again is `bound: false` and writes nothing. `CHAT_STATE_CONFLICT` when the seq already carries another message's copy (sent or delivered) or the message is already bound to another seq; `CHAT_STATE_NOT_FOUND` when this device holds no copy for the id (evicted by the history ring or age bound, or sent before 0.0.52). A refusal writes nothing.|
|`mls_decrypt_batch_for_app_display`|`permit`, `org_id`, `conversation_id`, `messages` (1..200 × `{ seq, ciphertext_b64 (an MLS PrivateMessage, ≤8208B) }`, distinct seqs)|`{ plaintext_b64: string[], items: [{ seq, state, sender_account_id, sender_device_id, epoch, sender_leaf_index, content_type, generation, from_history }] }`|Opens a page through `chatstate.Store.ReceiveBatch`: every message is opened, its declared position checked against the generation the library derived, and sealed into the local history in memory, and the record is replaced once. A seq already delivered is answered from the sealed copy with `from_history: true` and no MLS key. The sender is the credential of the sending leaf in the group's own tree, never a server field. **All or nothing**: a message that does not open, does not match its declaration, or is a handshake refuses the whole batch with no plaintext and nothing written. (0.0.58) A message that opens and is not non-empty UTF-8 is `state: "unsupported"` instead, and the batch proceeds (see above the table). On a conversation latched `NeedsRekey` (0.0.50) a batch whose every seq is in the local history is still answered from it, `from_history: true`, with no MLS call and nothing written; a batch holding even one seq the history does not have is refused whole with `CHAT_STATE_REKEY_REQUIRED`, by the same all-or-nothing rule. `plaintext_b64` is the only plaintext field. (0.0.52) A seq this device sent and bound with `mls_mark_sent` is answered from its sealed copy the same way, `from_history: true`, with this device as the sender. **The one exception to all or nothing**: a message this device sent whose seq has no sealed copy here is first bound to that seq when `mls_mark_sent` never ran and its bytes are exactly those of an unbound outbox entry (0.0.53), and is then shown from the copy with `from_history: true`; one still without a copy (evicted, or already bound to another seq) is reported as `state: "own_without_local_copy"` with `""` at its `plaintext_b64` index, this device as the sender and zero position fields, and the rest of the batch proceeds; every other item is `state: "shown"`. See "A device reads its own messages" below. **The second exception (0.0.55)**: a seq this device already opened with MLS whose sealed copy the local history has since evicted (the ring holds 64) is reported as `state: "history_unavailable"`, with `""` at its `plaintext_b64` index, empty sender fields and zero position fields, and the rest of the batch proceeds. Its key was consumed at that first delivery, so it is never handed to MLS again. The record keeps the set of seqs MLS opened here (merged ranges, at most 256; on overflow the lowest gap is filled, so a skipped seq in it reads as opened), which is what separates such a seq from one nobody has opened, and the new one still goes to MLS. A record from before 0.0.55 has no such set; when its history ring is full, every seq below its oldest held delivered copy is taken as opened. On a latched conversation an evicted seq is answered the same way, and a seq never opened here still refuses the batch with `CHAT_STATE_REKEY_REQUIRED`. An integrity failure (a message that does not open, a declaration mismatch) still refuses the whole batch. **The third exception (0.0.55)**: a seq never opened here whose PrivateMessage header claims an epoch before the one this device's leaf entered the group at (the join epoch the record keeps; 0 for the device that created the group) is reported as `state: "before_join"`, with `""` at its `plaintext_b64` index, empty sender fields and zero position fields, and is not handed to MLS: this device never held its key. It is neither an error nor lost history (`history_unavailable`), and nothing is written for it, so it reads the same way every time. The same holds on a latched conversation. The epoch is the header's cleartext claim; a false one hides that message from this device, which a server that withholds it can do anyway. A record from before 0.0.55, or one whose group was created or joined before the join epoch was recorded, cannot tell and hands the message to MLS as before.|
|`mls_room_name_seal`|`permit`, `org_id`, `conversation_id`, `plaintext_b64` (1..256B, UTF-8)|`{ epoch, name_iv_b64, name_ciphertext_b64 }`|(0.0.52) App only (a Native Messaging frame is refused). Seals a room's name under the **confirmed** epoch's exporter, for a rename (`PATCH` of the room name) and for the epoch 0 name a v2 room is created with, which is sealed while the create is still pending. Writes nothing.|
|`mls_room_name_open`|`permit`, `org_id`, `conversation_id`, `epoch` (the server's `name_epoch`), `name_iv_b64` (12B), `name_ciphertext_b64` (17..272B)|`{ plaintext_b64: [name] }` — the display batch's response type, one entry, no `items`|(0.0.52) Opens a room's name for the app's own screen. Only a name sealed for **this device's confirmed epoch** opens; any other epoch is `CHAT_MLS_EPOCH_STALE` before a key is derived, because an older epoch's exporter is gone once the group has left it. A tag failure or a name that is not UTF-8 is `CHAT_MLS_FAILED` with no plaintext. Writes nothing. The display carve-out, widened (below).|
|`mls_conversation_status`|`permit`, `org_id`, `conversation_id`|`{ epoch, has_group_state, commit_pending, pending_client_commit_id, pending_app_context_b64?, pending_name_epoch?, pending_name_iv_b64?, pending_name_ciphertext_b64?, removal_latch_account_ids, leaf_replacement_latch: [{ account_id, new_signature_key_fp }], device_revoke_latch: [{ account_id, device_id }], authority, roles: [{ account_id, role }], needs_rekey, sync_blocked, rekey_cause?, rekey_epoch?, rekey_committer_account_id?, rekey_committer_device_id?, removed_from_group, member_trust?, require_verified_peers, unverified_account_ids }`|(0.0.55) App only (a Native Messaging frame is refused). `rekey_cause` is present only with `needs_rekey: true` and says which check latched it: `rollback_detected` (the state file is behind the keyring anchor: a restored or copied file), `state_missing` (the file is gone while the anchor says it was used), `watermark_ahead` (the server says this device's own leaf sent further than the file knows), `anchor_unreadable`, `unauthorized_commit` (a received Commit the authority rules refused; `rekey_epoch` and `rekey_committer_*` name it), `fork` (another Commit served for an epoch already confirmed; `rekey_epoch` names it), or `unknown` for a latch set before the cause was recorded. The first cause is kept. The recovery is the same for all of them. Read-only. The confirmed epoch, the pending Commit's id, the accounts a send would be refused for right now (the stored S-1 latch plus this permit's list, judged on the confirmed roster and not written), the same for the leaf-replacement latch (0.0.51; empty, never null), whether the record is latched `NeedsRekey` (then every other field is zero, and the conversation's history is still readable through `mls_decrypt_batch_for_app_display`), whether a group exists, and `removed_from_group` (0.0.53): the last Commit applied here removed this device, so `mls_conversation_forget_removed` has to run before `mls_join`. It is the record's own mark, reported and never changed by this read, so an app that restarted and no longer holds the `removed: true` it saw on `mls_process` / `mls_commit_confirm` can still keep that order; it goes false once the forget, a join or a create replaces the group. Lets the app show "참여자 변경 반영 중" before it tries to send. It passes through the same rollback judgement as every read, so a rewind it finds is latched by it. Returns no secret and nothing derived from one. (0.0.55) `pending_app_context_b64` is the `app_context_b64` the pending Commit was built with, and `pending_name_*` the room name its first build sealed (the `name_*` that build answered with); each is absent when no Commit is pending or it was built without one (every Commit built before 0.0.55). (0.0.55) `member_trust` is every other account in the confirmed tree held against its pin as it now stands (see "Trust state in MLS responses" below). Absent with `needs_rekey`, without a group, and when the pins could not be read; it is a display hint, so that read never fails the status. (0.0.55) `device_revoke_latch` is the device revocation latch as `removal_latch_account_ids` is S-1's. `authority` names the rules the group is judged by — `roles`, `dm`, `roleless` (0.0.58: a group without roles, which takes no Commit), or `""` without a group, with `needs_rekey`, or when the group context could not be read — and `roles` is a room's owner and admins from its group context (`[]` otherwise). (0.0.58) `roles_migratable` is gone: nothing migrates a group without roles any more. (0.0.55) `require_verified_peers` is this device's strict policy and `unverified_account_ids`, under it, every other account in the confirmed tree whose pin is not `verified` (a missing pin included): what a send would be refused for now with `CHAT_MLS_PEER_UNVERIFIED`. Empty, never null, when the policy is off, when every member is verified, and without a group. Unlike `member_trust` it is a gate, so a policy record or pins that cannot be read fail the status (`storage_failure`). `sync_blocked` (N3) is the received Commit this conversation is stopped at, or null: `{ epoch, cause, committer_account_id?, committer_device_id?, commit_sha256 }`. It is not a latch, and the rest of the status is read as usual.|
|`mls_rejoin_request_sign`|`permit`, `org_id`, `conversation_id`|`{ request: { conversation_id, account_id, device_id, signature_key_fp, requested_at, signature } }`|(0.0.55) App only (a Native Messaging frame is refused). This device's signed request to be re-seated (see "Signed rejoin" above): the permit's account, the active leaf's device and key, now, signed with the account key. Writes nothing.|
|`mls_leave_request_sign`|`permit`, `org_id`, `conversation_id`|`{ statement: { conversation_id, account_id, requested_at, signature } }`|(0.0.55) App only (a Native Messaging frame is refused). This account's signed request to leave the conversation (see "Signed statements"): the permit's account, now, signed with the account key. Any remaining member's Keeper accepts a Remove of this account that carries it. Writes nothing.|
|`org_member_removal_sign`|`org_id`, `removed_account_id`, `admin_account_id` (this device's account)|`{ statement: { org_id, removed_account_id, admin_account_id, removed_at, signature } }`|(0.0.55) An org admin's signed statement that an account was removed from the organization. `admin_account_id` must be the account of this device's active leaf; signing for another account is `CHAT_STATE_INVALID_INPUT`-class validation. The server stores it and serves it, with the admin's public key, alongside the pending removals. Writes nothing. App-only (lv78): a Native Messaging frame is refused with `chat_app_caller_required` before the handler reads any key, in every build, `keeper_e2e` included.|
|`mls_device_revoke_sign`|`account_id` (this device's account), `device_id`|`{ statement: { account_id, device_id, revoked_at, signature } }`|(0.0.55) App only (a Native Messaging frame is refused). This account's signed revocation of one of its devices' leaves. Writes nothing.|

`rotation_statements` is the flat list of `KeyRotationStatement`s (the shape
the wrap actions take) for any account whose pinned key differs from the one
its leaf declaration carries. A leaf extension has no room for the chain.

Error codes these actions add, in the same `error_code` field:

|Code|Trigger|
|---|---|
|`CHAT_MLS_COMMIT_PENDING`|This device has a Commit whose CAS outcome it has not been told (§7.3.2). A new Commit, a new send, a new MLS open and a join are refused until `mls_commit_confirm` settles it. A retransmission and a local-history re-read are not.|
|`CHAT_MLS_EPOCH_STALE`|Keeper-side meaning: the request does not continue this device's confirmed epoch. A Commit or send built for another epoch than the group is on, or a handshake already applied or one that comes after a handshake not yet applied. The server's CAS failure carries the same code with the server-side meaning.|
|`CHAT_MLS_FAILED`|The MLS operation itself failed or refused, and nothing was written: a message that does not open or is not text, a history copy that cannot name its sender, a Welcome for another conversation, a Remove of an account with no leaf, a declaration that does not match the position, a conversation with no group on this device, or a device with no active leaf key.|
|`CHAT_MLS_WELCOME_UNUSABLE`|(0.0.50) This device holds no usable private keys for any KeyPackage the Welcome is addressed to: it expired, was already used, belonged to a leaf `mls_leaf_promote` has since replaced, or its pool entry records another leaf than the active one. The invitation cannot be used on this device and no retry changes that: show "this invitation cannot be used; ask to be invited again", and the inviter adds the member again with a KeyPackage of the current leaf. Nothing was written and the pool is unchanged.|
|`CHAT_MLS_LEAF_UNTRUSTED`|As in the leaf verification section, and additionally a KeyPackage whose credential names another account or device than the member it was requested for.|
|`CHAT_MLS_CAPABILITY_REQUIRED`|This binary was built without the MLS library.|

**Recovery from a rewind latch is a new conversation.** `mls_establish_epoch`
will not be built (decided for 0.0.50). A conversation latched `NeedsRekey`
stays latched: nothing in `chatstate` clears the latch per conversation, and
re-keying the same conversation would need a second group under one
conversation id, which neither the permit's watermark nor the server's
handshake log can express. The way on is a new conversation with the same
members. For a DM, ariadne supersedes the latched conversation with a new one
(a server endpoint, not Keeper work); the Keeper side is an ordinary
`mls_group_create` / `mls_join` for the new conversation id.

The latched conversation stays **read-only on this device**:

- **Readable:** its sealed local history, which is genuine data up to the
  rollback point. `mls_decrypt_batch_for_app_display` answers a batch whose
  every seq is in the history from it, `from_history: true` (and
  `chatstate.Store.ReadHistory` does the same for one seq). A re-read encrypts
  nothing, consumes no position and advances no MLS state, which is everything
  the latch protects. Each entry is sealed under the owner's history key with
  its seq, position and sender bound into the AAD, so a rewound record can
  offer only entries this device sealed at their first delivery; it can bring
  back an entry the current copy had evicted from its ring, which is accepted
  for the same reason a backup of the file is.
- **Refused with `CHAT_STATE_REKEY_REQUIRED`, exactly as before:** everything
  that touches MLS — opening a new message, encrypting, building or confirming
  a Commit, processing a handshake, joining. A display batch that mixes
  history hits and new messages is refused as a whole, because the
  all-or-nothing rule is unchanged.
- `mls_conversation_status` reports `needs_rekey: true`, so the app can
  show the conversation as closed and offer the new one before a send is
  refused.

`chat_state_purge` still erases the latched conversation together with the
rest of the account's chat state.

**Trust state in MLS responses (0.0.55).** The Keeper is the only place
that judges an account's key for a leaf, so it is the only place that can say
what the judgement was. `leaf_trust` and `member_trust` are lists of
`{ account_id, state }`, sorted by account id, with `state` one of the
peer-key pin states:

|state|on `leaf_trust`|on `member_trust`|
|---|---|---|
|`tofu`|the pinned key, or the key this call pinned because there was none; nobody has compared it|the leaf carries the pinned key, which nobody has compared|
|`verified`|the pinned key, compared out of band|the same|
|`rotated`|a different key, explained by a verified rotation chain; the pin moved|the pinned key after a rotation, or the key the pin last rotated from (a member still under its old leaf here)|
|`changed`|never: a changed key is refused with `CHAT_MLS_LEAF_UNTRUSTED` and nothing enters|any other key: nothing the Keeper holds explains it|

This account's own leaves are never listed. Neither is an account with no pin
on `member_trust`: the Keeper has nothing to judge it by, and the app shows it
as unknown, never as a first use. Several leaves of one account report the
worst of them (`changed` > `rotated` > `tofu` > `verified`). No strict policy
reads these values; they are for display.

**A device reads its own messages from its local history (0.0.52).** mls-rs
refuses to process a message from the device's own leaf
(`CantProcessMessageFromSelf`), so the ciphertext on the server can never show
its sender what it sent. The history model is the local encrypted history
(design §8.4, D1 = (a)), and sent messages are in it too: `mls_encrypt` seals
the plaintext in the same write as the outbox entry, and `mls_mark_sent` binds
that copy to the seq once the server has assigned one. Sent copies share the
received history's ring and age bound (`chatstate.HistoryPolicy`) and its
erasure. A sent copy's AAD binds its `client_message_id` under its own domain
(`dragpass.chat.state.history.sent`) instead of the seq, which does not exist
when it is sealed; the seq binding is covered by the record's own seal.

In a display batch the all-or-nothing rule has exactly one exception, and it is
narrow on purpose: the MLS layer refused the message **because this device's
leaf sent it** (the FFI's own status, `DPMLS_ERR_FROM_SELF`, raised after the
sender data is opened and before any content key is derived, so nothing is
consumed). That item is `own_without_local_copy` and nothing is written for it.

One case of it is closed (0.0.53): the process died after `POST /:id/messages`
succeeded and before `mls_mark_sent`, which left the copy unbound and the
message `own_without_local_copy` for good. When such an item's ciphertext is
**byte for byte** an outbox entry whose sent copy is unbound, the batch binds
that copy to the item's seq, shows it from history, and carries the bind in its
one record write, so a batch refused later binds nothing. Byte equality with
the device's own outbox is enough: those are the exact bytes `mls_encrypt`
built and stored, an MLS PrivateMessage carries a fresh nonce and this leaf's
signature so no other message has them, and the server cannot produce a match
without having received them from this device. The server still picks the
seq, exactly as it does for `mls_mark_sent`, which takes the seq from the POST
response. A copy already bound to another seq is not moved, and every other
item keeps the all-or-nothing rule.
Any other failure, including in the same batch, still refuses the whole batch.
A member who forges sender data naming this device's leaf can make a
placeholder appear under this device's name with no content, which is no more
than sending garbage lets it do. On a conversation latched `NeedsRekey` there is
no MLS call, so an unbound own message is a seq the history does not have and
the batch is refused as before.

**A lost create (0.0.52).** When two members open the same v2 DM at the same
moment, both build a create for the one conversation id and the server accepts
one. The loser's create stays pending, and nothing settles it: the winner's
Commit belongs to another group (`mls_commit_confirm` superseded fails with
`CHAT_MLS_FAILED`), and the pending create refuses `mls_join` with
`CHAT_MLS_COMMIT_PENDING`. `mls_group_discard_unaccepted` is the way out. It
cannot discard real state: until a create is accepted the group exists on this
device alone — its Welcome is served only for an accepted row (RFC 9420 §14),
nothing is encrypted while a Commit is pending, and epoch 0 has no other
member. What the Keeper cannot check is the server's verdict: an accepted create
whose answer was lost looks the same locally, so call it only after the server
gave the epoch to another create (ask by `client_commit_id` when unsure).

**A refused Commit (lv78).** The server can refuse a Commit for good and store
nothing: a member removal is pending in the conversation
(`CHAT_MLS_REMOVAL_PENDING`, when the pending removal is not this caller's own
Remove Commit), the caller is no longer a member or lacks the room role
(`CHAT_ACCESS_DENIED`, `CHAT_ROOM_ROLE_REQUIRED`), the Commit names a leaving
member as owner (`CHAT_ROOM_OWNER_LEAVING`), the room's member set moved
(`CHAT_MLS_MEMBER_SET_STALE`), or the Commit is malformed for the room
(`CHAT_ROOM_MEMBER_LIMIT`, `CHAT_SELF_REMOVE_REFUSED`). Not every one of
these answers proves that the server holds no Commit under that
`client_commit_id`: ariadne checks conversation access before its replay
lookup, so `CHAT_ACCESS_DENIED` also answers a Commit that was accepted before
the caller lost access. The handshake log check below is what settles it. The
remover's own Remove Commit that is still waiting is answered with
`CHAT_MLS_REMOVAL_IN_PROGRESS`, not `CHAT_MLS_REMOVAL_PENDING`: the server
holds that Commit and applies it when the wait ends unless a recheck cancels
it, so it is never a discard reason and the Keeper refuses it as a
`refusal_code`. Left pending, such a Commit would be posted again by whatever
the person does next and could land once the reason went away, so a change the
person was told was refused would be applied later without a new request.
After one of these answers the App reads the handshake log: a row at
`expected_epoch + 1` settles the Commit as accepted or superseded as usual;
with no row it calls `mls_commit_discard_refused`, may rebuild from the same
intent at the latest epoch within the same user action, and otherwise reports
the change as not applied. A lost or unreadable answer, a 5xx, a 429, a
timeout, `CHAT_MLS_EPOCH_STALE` and `CHAT_MLS_REMOVAL_IN_PROGRESS` are never
a reason to discard; the Commit stays pending for the check-log-then-resend path.

The Keeper cannot see the log. What it enforces is the binding: the named id
and epoch, a confirmed epoch nothing has moved, and the login generation the
Commit was built under (`mls_commit_build` records it), so a discard decided in
one sign-in never reaches a Commit of the next. An accepted Commit is
confirmed and no longer pending, so a discard after the confirm is refused.
The action takes no online decision: it releases nothing and uses no key
outward, and the refusals it follows include the loss of the authority a
decision would require, which would leave the refused Commit pending.
Accepted limit: an earlier post of the same Commit still in flight when the
log was read could land after the discard; the device then holds no secrets
for that epoch and the next sync stops on the Commit it cannot apply, failing
closed rather than applying anything.

**Definitive refusal codes.** The list below is the complete set of codes
accepted as a reason to discard a pending Commit. A code outside it, a missing
code, or an answer without a code (a lost answer, a timeout, a 5xx, a 429, a
403 or 404 that carries no code) is never a reason to discard: the Commit stays
pending. Changing the list is a protocol change made in both components
together.

- Keeper (`proto.MLSCommitDiscardRefusedDefinitiveCodes`, pinned by
  `TestMLSCommitDiscardRefused_AllowedCodesArePinned`): `CHAT_ACCESS_DENIED`,
  `CHAT_MLS_MEMBER_SET_STALE`, `CHAT_MLS_REMOVAL_PENDING`,
  `CHAT_ROOM_MEMBER_LIMIT`, `CHAT_ROOM_OWNER_LEAVING`,
  `CHAT_ROOM_ROLE_REQUIRED`, `CHAT_SELF_REMOVE_REFUSED`. Any other
  `refusal_code` is refused with `CHAT_STATE_INVALID_INPUT` and nothing is
  written. `CHAT_MLS_EPOCH_STALE` and `CHAT_MLS_REMOVAL_IN_PROGRESS`
  (`proto.MLSCommitNeverDiscardCodes`) are refused before the list is read,
  even if one were added to it.
- App (`DEFINITIVE_COMMIT_REFUSALS` in the dragpass repository,
  `packages/chat-core/lib/mls/mls-commit-refusal.ts`, pinned by its test): the
  same seven codes. The App asks for a discard only after the handshake log
  shows no row at `expected_epoch + 1`, and for `CHAT_MLS_REMOVAL_PENDING` only
  once the pending removal is known not to be this device's own Remove
  operation; the Keeper cannot check either condition.

**Switching back after a takeover (0.0.53).** A takeover undone, Bob → Bob2 →
Bob, leaves the old device a record that blocks the new group. The replace
Commit removed Bob's leaf, and mls-rs leaves a removed member's group at the
epoch before the Commit, so the Welcome that adds Bob again is still joined.
But a send Bob tried while the takeover was listed stored the leaf-replacement
latch waiting for Bob2's key. The server deletes the pending row once the
replace lands, so no permit re-points it, and in the new group every send is
refused with `CHAT_MLS_LEAF_REPLACEMENT_PENDING` for good (reproduced with the
real library in `TestMLSChatE2E_ASwitchBackWithoutForgettingStaysLatched`).
`mls_conversation_forget_removed` is the way out, and it has to come before the
join (`mls_conversation_status` reports `removed_from_group` for an app that
restarted since it saw `removed: true`): a join replaces the removed group, after which the record is no longer
one this device was removed from and the forget is refused. Forgetting is safe
because every other member is past the epoch the removed group was left at, and
a Commit pending on it can never win an epoch. What it costs is any message of
that last epoch the device had not opened yet: it cannot be opened afterwards.

**Room names (0.0.52, user-decided).** A v2 room's name keeps the server's
`name_iv` / `name_ciphertext` column shape, and the server still never sees it.
The key is `MLS-Exporter(label = "dragpass room name", context = conversation_id
bytes, length = 32)` of one epoch; the name is sealed with AES-256-GCM under a
random 12-byte IV and the AAD `dragpass.room.name|1|<conversation_id>|<epoch>`.
Every member of that epoch derives the key, nobody outside it does, and it
changes with every Commit. So the **committer reseals the name inside the
Commit**: `mls_group_create` and `mls_commit_build` take the name as input and
compute the **new** epoch's exporter before the CAS, by applying the pending
Commit to an in-memory copy of the group and discarding the copy, the same
round trip the collect pass makes (FFI `dpmls_group_export_pending_secret`; the
Commit stays pending and the confirmed epoch does not move). The server stores
the resealed name with the Commit. The committer after `accepted`, every member
that processes the Commit, and a joiner from its Welcome all open it at the new
epoch; the previous epoch's name no longer opens anywhere. Names are opened
only for the confirmed epoch.

**Accepted gap: the server cannot tell a reseal from a rename.** Any member can
put any name into a Commit it builds, and a member with a modified client can
change the name that way; every member will open it, because it is sealed
correctly for the epoch. Normal clients reseal the name they just opened. The
same holds for `mls_room_name_seal`: the Keeper does not know what the name
was, only that the caller is a member of the epoch.

**The display carve-out (M6.3).**
`mls_decrypt_batch_for_app_display` returns `MLSDisplayResponseData`, with an
`items` array of metadata parallel to `plaintext_b64`; it is the second of the
two carve-out entries, and its rationale names this action. Before anything is
opened a server-signed conversation-state permit is checked; the request is
decoded strictly and bounded (200 messages, 8208 bytes each, 3 MiB request);
the caller supplies no binding (MLS framing and the sender's declaration bind
each message); and every plaintext must be UTF-8, one failure refuses the
whole batch, buffers are zeroized, and neither plaintext nor its length is
logged. There is no read permit (decision R2: the Keeper opens these with MLS
keys the server never held) and no group handle (the key never leaves the
Keeper). `MLSEncryptRequest.plaintext_b64` is an encrypt-direction request
carve-out like the Group DEK encrypt actions'. (0.0.52) `mls_room_name_open`
widens the same carve-out once more: one `plaintext_b64` entry, the same
permit, a Keeper-built AAD in its own domain, and a key from the confirmed
epoch's MLS exporter. The entry and its scope test name it; no carve-out entry
is added. The name inputs (`MLSRoomNameSealRequest.plaintext_b64`,
`room_name_plaintext_b64` of the two Commit requests) are encrypt-direction
request carve-outs. (0.0.54) The v1 chat reveal
`conversation_decrypt_batch_for_app_display`, which this carve-out first
covered, is removed; the response type it shared is now
`MLSDisplayResponseData`.

The chat-state codes above keep their meaning: `CHAT_STATE_NOT_AUTHORIZED` for
the gate (nothing opened), `CHAT_STATE_INVALID_INPUT` for size and shape,
`CHAT_STATE_CONFLICT` for a group that already exists, a confirm for a
Commit that is not the pending one, a discard of anything but this device's
unaccepted create, or a `mls_mark_sent` that would rebind a seq or a message, `CHAT_STATE_REKEY_REQUIRED` for a rewound
record, `CHAT_MLS_ROTATION_PENDING` for the S-1 latch,
`CHAT_MLS_LEAF_REPLACEMENT_PENDING` for the M4.4 latch.

### Peer account key pins (account key trust v1)

Every Group DEK wrapped to a member is wrapped to a key the **server** relayed.
The pin is about the member's signing key (`GET /orgs/:id/members` →
`public_key`), which then has to vouch for the encryption key the wrap goes to
(see "An account's two keys"). Nothing used to
check that the server kept choosing the same one. A pin is that check: one
keyring entry per (owner account, peer account) holding the fingerprint the
owner already accepted and how much trust it carries.

The check lives in the Keeper rather than in the server API or the Extension,
because what it defends against is a malicious server, not a malicious
Extension. An Extension already under an attacker's control has easier routes
than omitting an account id. A server, on the other hand, can swap a key while
the Extension behaves perfectly, and the only place that swapped key is
actually *used* is the Keeper's wrap. Putting the check there means "wrap to
the key the server gave me" cannot happen without passing it.

**Fingerprint.** `hex(sha256(pem bytes))`, over the PEM exactly as received.
Nothing is trimmed or re-encoded first: the Extension, the server, and the
Keeper hash the same bytes, and one added newline would split the three results
without anything failing loudly. This is deliberately *not* the
`account_device_keys` formula, which hashes the Base64 string; that one stays an
internal identifier. `internal/keystore/testdata/account-key-trust-v1.json` pins both
values so an implementation that reaches for the wrong one is caught.

**States.** `tofu` (first observation, nobody checked it), `verified` (a human
compared it out of band), `rotated` (a signed chain moved the pin forward),
`changed` (the key differs and nothing explains it). `changed` is never stored:
it is a verdict, and the pin it was measured against is left exactly as it was.

**The rotation statement** is how a key change explains itself to everyone who
pinned the old key. Canonical, seven items, no newlines:

```text
dragpass.keyrotation|1|<account_id>|<old_fingerprint>|<new_fingerprint>|<rotated_at_unix>|<reason>
```

Both signatures are RSA-PSS SHA-256 over the identical bytes: `old_signature`
by the key being left, `new_signature` by the key being taken up. `reason` is
`voluntary`, `recovery`, or `compromise`. The domain prefix puts it in the
`dragpass.` family alongside `dragpass.chat.state` and
`dragpass.message`, so a statement signature verifies nowhere else.

**What the wrap path does** with (pin, observed fingerprint, claimed chain):

1. No pin → `tofu`, allow, remember it.
2. Pin matches → keep the state, allow, touch `last_seen_at`.
3. Pin differs → verify the chain. It has to start at the pinned fingerprint,
   end at the observed one, link end to end, name this account in every
   statement, carry fingerprints that its own public keys actually hash to, and
   have both signatures verify. No signing key may appear in it twice, compared
   as a key and not as PEM text: one key in another PEM spelling has another
   fingerprint, and a move to it is not a rotation. Then the pin advances to `rotated` and
   `verified_at` is dropped: a human checked the previous key, not this one.
4. Anything else → `peer_key_changed`. No wrap output, no pin mutation, no
   retry that launders it. Only `peer_key_pin_verify` moves a pin across a
   change the chain does not explain.

Once the signing key is accepted, the encryption key is judged: its statement
verifies, it is not a second one under this signing key ("An account's two
keys"), and with a trust file the log proves it ("The encryption key's log
proof"). Pins are written only after every recipient of the call passed.

`compromise` anywhere in a chain forces `changed`, because the holder is saying
the old key is in someone else's hands and the earlier links may be the
attacker's. `recovery` is an ordinary operational event and succeeds exactly
like `voluntary`.

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`key_transparency_status`|_empty_|`{ configured, first_pin_enforced, trust_error?, anchored, origin?, tree_size?, root_hash? }`|Report whether fixed log and 2-of-3 witness trust is loaded, first peer pins require enrollment proof, and the highest checkpoint this Keeper verified and persisted. `trust_error: "invalid"` means a trust file is configured but unusable and every key change is being refused. The status makes no claim about witness independence: a verified proof is a server-side record, and clients label it that way. The status does not fetch or refresh the log. The App receives status metadata only, not `root_hash`.|
|`key_transparency_monitor` (App local RPC only)|`account_id`, `events: [{ event_id, source_type, evidence }]`|`{ account_id, checked, checkpoint_size, events: [{ event_id, source_type, device_id?, fingerprint, reason, known_on_this_device }] }`|For each self-account event, verifies the statement and its signatures, inclusion proof, fresh witness quorum, and checkpoint monotonicity. `source_type` is `account_key_enrollment`, `account_key_rotation`, `account_encryption_key`, `mls_leaf_binding` or `device_request_key_binding`, and has to be the kind of the signed statement. An event is known when its statement digest has one of this device's locally accepted-event markers. Without a marker, an enrollment is known when it is of the account key this Keeper holds or of one this device promoted (a generation record, see "An account's two keys"), and a request key binding when it names this device's id and request key and is signed by the account key this Keeper holds. An `account_encryption_key` event is known only when this device promoted exactly this pair of signing and encryption key; a marker or the signing key being the active one does not count. For that kind `fingerprint` is the encryption key's and `reason` is `enroll`. A malformed generation record is `storage_failure`. `known_on_this_device:false` means first seen here, not malicious. This does not prove the server returned a complete event list or prove non-inclusion. It is deliberately not a Native Messaging action.|
|`peer_key_pin_list`|`owner_account_id`|`{ pins: [{ account_id, fingerprint, state, first_seen_at, last_seen_at, verified_at?, key_transparency_verified, encryption_key_transparency_verified }] }`|App only (a Native Messaging frame is refused). Every pin this owner holds on this device, in index order. No pins is an empty list, not an error. Only the count is logged.|
|`peer_key_pin_get`|`owner_account_id`, `account_id`|`{ found, pin? }`|One pin. Absence is data rather than `not_found` — the caller uses it to decide whether fetching a rotation chain is worth it at all, since a first observation is trust-on-first-use and a chain would prove nothing. `key_transparency_verified` (0.0.60) says whether a verified log proof stands behind the pinned key for this owner; when it is `false` and a trust file is configured, the caller fetches the enrollment proof for a wrap to that key (see "Pinned is not proven"). `encryption_key_transparency_verified` says the same of the encryption key the pin records under that key; when it is `false` and a trust file is configured, the caller fetches the encryption key's proof (see "The encryption key's log proof"). `pin` has the fields listed under `peer_key_pin_list`, and both flags are always present.|
|`peer_key_pin_verify`|`owner_account_id`, `account_id`, `fingerprint` (hex 64), `public_key` (PEM), `safety_number_b64?` (32 bytes; 0.0.55)|`{ state: "verified", fingerprint }`|App only (a Native Messaging frame is refused). Settle a fingerprint a human compared out of band. The Keeper recomputes the fingerprint from the PEM and refuses with `crypto_failure` if it differs, leaving the pin untouched: if the user checked A while the server is serving B, promoting B would launder exactly the substitution the model exists to catch. Works on a peer with no pin yet. (0.0.55, design Q10) With `safety_number_b64` — the pairwise safety number a human compared or scanned — the Keeper also recomputes the number from its own key and `public_key` and refuses a mismatch with `crypto_failure`, leaving the pin untouched: a number read off another pair, or off a key the server has since swapped, settles nothing.|
|`peer_key_safety_number`|`owner_account_id`, `account_id` (≠ owner), `public_key` (PEM, the peer key as the directory serves it)|`{ safety_number, safety_number_b64, own_fingerprint, peer_fingerprint }`|App only (a Native Messaging frame is refused). (0.0.55, design Q10 (a)) The pairwise safety number: `SHA-256("dragpass.safety_number\|1\|" + a1 + "\|" + fp1 + "\|" + a2 + "\|" + fp2)` where `(a1, fp1)` and `(a2, fp2)` are the owner and the peer with their account key fingerprints (`hex(sha256(PEM bytes))`), sorted by account id, so both sides of the pair compute the same value. The owner's half comes from this Keeper's own key, never from the request. `safety_number` is the value as a big-endian integer mod 10^60, zero-padded to 60 digits (shown as 12 groups of 5); `safety_number_b64` is the 32-byte value, which a QR code carries as the text `DPSN1:` + that Base64. Confirming it goes through `peer_key_pin_verify` with `safety_number_b64`. It shows that two devices hold the same pair of keys, not who is behind either. Carries nothing secret. Owner-checked like the pin actions.|
|`peer_key_pin_forget`|`owner_account_id`, `account_id`|`{ forgotten }`|App only (a Native Messaging frame is refused), and no App route exposes it, so no client reaches it (lv143). Discard a pin. The only path that removes one — account reset and logout leave pins alone, so a human's verification survives signing back in on the same device. Idempotent (`forgotten:false` when there was none) and still prunes a stale index entry. (0.0.55, design Q9) Not a way out of `changed`, and the app does not offer it where a key reads `changed`: forgetting would let the next observation take the new key as a first use, overwriting the pin without the re-verification policy 3 requires. The Keeper cannot enforce this on its own, because `changed` is never stored in a pin (the pin keeps the old key and `changed` is a verdict on each observation), so the rule is the app's.|

All four take lowercase hyphenated UUIDs and reject the nil UUID. `fingerprint`
must be 64 lowercase hex characters; uppercase is rejected rather than folded,
since two spellings of one fingerprint would compare unequal somewhere
downstream.

**Key Transparency (unreleased).** `DRAGPASS_KEY_TRANSPARENCY_TRUST_FILE` points to a
local JSON trust file containing the fixed log origin, log verifier, three
witness verifiers, a 2-of-3 quorum, maximum checkpoint age, and future clock
skew. Unknown keys make the file invalid. That includes `independent_witnesses`:
a trust file cannot declare its witnesses independent, because the Keeper has no
way to check who runs them. The file is not fetched from Ariadne. The file
decides the gate:

|Trust file|Key changes|`key_transparency_status`|
|---|---|---|
|unset or empty variable|The pre-transparency rules: first observation is TOFU, a pinned key moves only on a valid signed rotation chain. No log proof is asked for.|`configured: false`|
|present and valid|Every pinned account-key rotation and every entering MLS leaf needs a matching log proof, as below. A wrap also needs one for the peer's signing key and one for its encryption key (see "First peer pin with Key Transparency").|`configured: true`|
|present but unreadable or invalid|Refused, fail closed: `key_transparency_trust_invalid` (peer key actions) or `CHAT_MLS_KEY_TRANSPARENCY_TRUST_INVALID` (MLS). There is no fallback to the pre-transparency rules, so corrupting the file cannot switch verification off. The process keeps running and logs the reason.|`configured: false`, `trust_error: "invalid"`|

A verified proof shows that the server's log and the configured witnesses
recorded the key. Account enrollment statements bind the proposed account UUID
and account-key fingerprint under `dragpass.keyenrollment|1|<account_id>|<fingerprint>`.
Until an independent witness exists, that is a server-side record, not an
independent verification. The
`key_transparency_status` action reports the persisted checkpoint but does not
refresh it.

Account rotation evidence is attached to each `rotation_statements` item as
`transparency_evidence`. MLS state permits carry
`key_transparency_evidence`, a bounded list of the same evidence structure:
`statement_b64`, `salt_b64`, `checkpoint_b64`, `leaf_index`,
`inclusion_proof_b64`, and `consistency_proof_b64`. The Keeper reconstructs the
canonical account-rotation or MLS-leaf statement from the operation's own
validated fields and requires byte-for-byte equality before checking the leaf
commitment, RFC 6962 inclusion proof, log signature, fresh witness quorum, and
monotonic consistency against its locally persisted checkpoint. Evidence is
not included in the existing chat-state permit signature canonical; its
authority comes from the log and witness signatures. The list must hold a
proof for every leaf the operation brings in, so the app gathers it for the
conversation's current members plus the accounts the operation adds: the
invitees of an Add or create this device builds (`mls_group_create`,
`mls_commit_build` `add`, `replace`, `rejoin`), and the members a received
Commit declares in its `commit_attestation` (`mls_process`,
`mls_commit_confirm` `superseded`). The leaves a Welcome's tree already holds
are not entering leaves and need none (`mls_join`): the joiner still pins
their account keys on first use, but those pins carry no log proof, so the
DEK wrap path does not trust them without one (see "Pinned is not proven"
under "First peer pin with Key Transparency"). The app sends the proofs of
one permit under one checkpoint. A mismatch,
missing proof, stale quorum, rollback, or fork fails closed before a pin or MLS
state change is persisted. This does not verify first-observation TOFU and does
not by itself provide independent client gossip or protect against a quorum
that colludes with the log.

Locally signed rotation and MLS-leaf statements are staged in the OS keychain
by a hash of their new public key. A server-confirmed rotation, recovery, or
leaf acceptance promotes only the statement digest to a local known-event
record; abort removes the staged record. The statement itself is not retained
in this record. This is provenance for the account self-monitoring flow, not a
proof that the server returned a complete event list.

**Storage.** `peer-pin:<owner>:<peer>` holds the record (up to about
1.2 KB, refused over 2048 bytes);
`peer-pin-index:<owner>:<n>` holds up to 48 peer ids per chunk, because
`SecretStore` has no listing operation and the Windows Credential Manager caps
an entry at roughly 2.5 KB. Chunk numbers are assigned once and never reused or
renumbered: enumeration walks upward from 0 and stops at the first missing
number, so renumbering would silently truncate the set. A delete empties its
slot in place.

**The owner id is scoping, not authorization.** It exists so two accounts
sharing a machine keep separate trust records. A caller naming someone else's
id reaches that owner's pins only if they are already on this device under this
OS user, and what it would learn is a list of fingerprints.

**Owner trust-on-first-use (0.0.33).** The owner half of that name arrives as a
request field whose original source is the server (`GET /account/me` → account
id). Until 0.0.33 nothing checked it, and that was one lie short of a bypass:
swap a member's public key *and* report a different account id, and the Keeper
reads a namespace nothing was ever written to. Every peer is a first
observation, TOFU allows the wrap, and the fingerprints a human verified sit in
the old namespace where nothing consults them — `changed` never fires. The same
lie empties `peer_key_pin_list`, so the SPA's blocked banner loses the rows it
would have drawn.

So the Keeper records the first owner id it is ever given, in a single
`peer-key-owner` entry under `config.Service` alongside `peer-key-policy`, and
refuses every request carrying a different one with `peer_key_owner_mismatch`.
The check runs before anything else in each handler, so a mismatch reads no
pin, writes no pin, and produces no wrap output. Recording on first use is not
a pin mutation and happens even when the call goes on to be refused for another
reason.

|Takes an owner id, so it is checked|Does not, so it is not|
|---|---|
|`dek_rewrap_for_member`, `dek_unwrap_and_rewrap_for_many` (when `owner_account_id` is present — a pre-0.0.31 call has no namespace to be steered into), the four `peer_key_pin_*` actions, `peer_key_chain_evaluate`|`peer_key_policy_get` / `peer_key_policy_set` (the policy is a device setting), `peer_key_owner_reset`|

**Be exact about what this buys.** It stops a server that *switches* the id
later, which is the attack above, because the pins worth bypassing were written
under the first id. It does **not** stop a server that lies consistently from
the very first use: that server picks the namespace, and the Keeper has no
independent source for an account id to check a first claim against — the id is
a server-side concept and nothing in the Keychain derives it. That residual
case is harmless, though, because the namespace is only a label. The pins
written inside it are real pins over real peer fingerprints, so substituting a
peer key later still lands on `changed`.

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`peer_key_owner_reset`|none|`{ reset }`|Forget which account this device's pins belong to, so the next request binds a new one. Idempotent (`reset:false` when there was nothing recorded). Pins are left where they are, so signing back in as a previous owner finds the verifications already made. The cleared id is deliberately not echoed.|

**`peer_key_owner_reset` must be reachable only from the extension options
surface.** No SPA route, no content script, no path a server response can
steer: a caller who can clear the record can then pick the namespace the owner
check exists to fix. **The Keeper cannot enforce this itself.** Four surfaces
spawn the same binary over the same stdio loop and it does not know which one
is on the other end, so this is a client-side
obligation stated here rather than a check made in Go. A client must also never
call it automatically on `peer_key_owner_mismatch` — that code is exactly the
signal the reset would erase.

**The `peer_key_changed` refusal carries data.** It is the only failure
response in the protocol that does, because the caller's next move is to put
the two fingerprints in front of a human and ask which one is right:

```json
{ "success": false, "error_code": "peer_key_changed",
  "data": { "observed_fingerprint": "<hex 64>", "pinned_fingerprint": "<hex 64>" } }
```

`observed_fingerprint` is the key the server is serving now; `pinned_fingerprint`
is the one this owner had already accepted, and it stays the stored value
until `peer_key_pin_verify` settles the difference. Both are hashes of public
keys, so the payload adds nothing the refusal did not already imply, and it
saves the SPA from re-fetching the very key the refusal is about.

**Accepted gap.** A recipient with no account id that is not this Keeper's
own key — the org archive key, which is an org resource rather than an
account — is exempt. A server that swaps the archive public key can still
receive an OLD Group DEK. A paired App cannot name another key as the archive
key on its own: the batch decision binds the archive recipient's key
fingerprint (see "Group DEK rewrap targets").

**Evaluating without wrapping (0.0.33).** The pin only advanced to `rotated`
inside a wrap, and the SPA blocks all four wrap entry points — invite, DEK
rotation, retained backfill, DM open — while the pinned fingerprint differs
from the key the server is serving. A peer who rotated legitimately therefore
locked the org: the signed chain that explains the change existed, and no call
could put it in front of the Keeper. The banner's two exits were both wrong.
Out-of-band verify asks a human to redo work a signature already did, lands on
`verified` rather than `rotated`, and drops `last_rotation_fingerprint`, so the
"this key changed" signal disappears — and the same button launders a genuine
substitution just as readily. Forget deletes the pin so the next wrap is TOFU,
which is discarding the protection.

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`peer_key_chain_evaluate`|`owner_account_id`, `account_id`, `public_key` (PEM the server is serving now), `rotation_statements?` (each may carry `transparency_evidence`), `enrollment_evidence?`, `require_transparency?`, `encryption_public_key?` and `encryption_key_signature?` (both or neither), `encryption_key_evidence?` (with them only)|`{ state, fingerprint, advanced, pinned_fingerprint?, transparency_verified?, encryption_key_fingerprint? }`|App only (a Native Messaging frame is refused). Run the trust state machine for one peer and report the verdict, wrapping nothing. With the two encryption fields it also judges the peer's encryption key, see "Evaluating an encryption key" below. `state` is one of the four; `fingerprint` is what the Keeper computed from the PEM, never a value the caller sent; `advanced` reports whether the stored pin moved. With a trust file, when a pinned key changes, each rotation statement must include an exact matching signed-log proof and a fresh 2-of-3 witness checkpoint. The checkpoint is monotonically persisted before the pin can advance, and missing, invalid, stale, or forked evidence refuses the change. An unusable trust file refuses it with `key_transparency_trust_invalid`. Without a trust file no log proof is asked for, unless `require_transparency` is set, which then refuses. Initial TOFU is not a rotation proof. Same caps as the wrap actions: 32 statements, 512 KiB per request, checked before the decode.|

It runs **the same** state machine the wrap path runs, on the same inputs, and
persists the pin the same way: a valid chain advances the pin to `rotated`,
clears `verified_at`, and sets `last_rotation_fingerprint`; a refusal reports
`changed` with both fingerprints and changes nothing. There is no second copy
of the logic, which is the point — the wrap's answer and this answer have to be
the same answer.

The verdict rides the **success** envelope even when `state` is `changed`,
unlike the wrap refusal. The action succeeded at what it was asked to do, and
`changed` is a verdict rather than a failed evaluation. Nothing is lost by
that: the wrap is still the enforcement point, so a caller that ignores `state`
and wraps anyway is refused there with `peer_key_changed` exactly as before.

`advanced` is false when the observed key was already the pinned one (only
`last_seen_at` moved) and false on every refusal. A peer with no pin yet is
recorded as `tofu` with `advanced:true`, the same as a first wrap would.

**Evaluating an encryption key.** With `encryption_public_key` (PEM) and
`encryption_key_signature` (Base64), Keeper verifies the statement of "An
account's two keys" for `account_id` under `public_key`, once the state machine
has accepted `public_key`. One field without the other is `validation_error`.

- It verifies: `encryption_key_fingerprint` is the lowercase hex SHA-256 of the
  encryption key's PEM bytes, computed by Keeper. The rest of the answer is the
  one a request without the fields gets.
- It does not verify, or the pin records another encryption key under the same
  signing key: `peer_key_changed` without `data`, as in a wrap, and no pin is
  created or moved. This is an error, not `state: "changed"`.
- With a trust file it also needs the log proof a wrap needs, in
  `encryption_key_evidence` or recorded in the pin.
- The accepted key and its proof are recorded in the pin. A request without the
  two fields compares nothing and leaves that record as it is.
- `state` is `changed`: the answer has no `encryption_key_fingerprint`.

For this Keeper's own account (`account_id` is `owner_account_id`) the key
comes from the keychain and the values of the two fields are ignored.
`public_key` has to be the active signing key, otherwise the answer is
`peer_key_changed` without `data`. No pin is written, `advanced` is false, and
neither a pin on another key nor a missing log proof refuses it. `state` is that
of the self pin when there is one for this key, otherwise `tofu`. With
`require_transparency` the full evaluation runs for the own account as well.
While a promotion is unfinished the answer is `account_key_staged` or
`account_key_rotation_pending`.

**It does not widen what a local caller can do.** Anyone who can reach the
Keeper's stdio loop can already call `dek_rewrap_for_member` with these same
fields, and that action runs this same evaluation before it produces anything.
What this removes is the need to hold a wrapped Group DEK in order to ask the
question, not a check.

**Strict mode (0.0.32).** A device-local policy, off by default, that narrows
the wrap path to keys a human has actually compared.

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`peer_key_policy_get`|none|`{ require_verified_peers }`|The device policy. A device that never set one reads the default, which is off.|
|`peer_key_policy_set`|`require_verified_peers`|`{ require_verified_peers }`|Turn strict mode on or off and report what is now stored. (0.0.55) It also governs chat: see "Strict policy in chat". The field is required: a payload that omits it is `validation_error` rather than a silent switch-off, since that is the one direction this action must not move by accident.|

With it on, a wrap to any peer whose pin is not `verified` is refused with
`peer_key_unverified`, produces no wrap output, and leaves the pin exactly as
it was. That covers all three of the allowed outcomes: a first observation with
no pin yet, an existing `tofu` pin nobody got around to checking, and a
`rotated` pin whose chain verified but whose current key no human has read
aloud. The first observation is the one it would be worst to let through, since
that is the wrap that actually hands the Group DEK to a key nobody looked at.
The batch action refuses whole, the same way it does for `changed`.

`changed` is unaffected. It is the state machine's verdict rather than the
policy's, so it keeps `peer_key_changed` and its two fingerprints with the
toggle in either position, and strict mode never renames a detected
substitution into a milder-sounding policy refusal. A call that names no
account id has no pin to judge and is not affected either — the pre-0.0.31
shape behaves as it always did.

**Strict mode does not narrow `peer_key_chain_evaluate`.** Its rule is "do not
wrap to a key nobody compared out of band", and that action wraps nothing, so
it has no output to withhold; it reports the true state instead of
`peer_key_unverified`. Refusing there would make the deadlock the action exists
to break strictly worse — a strict device could never learn that a rotation
chain was valid, and would be left with the two wrong exits above. The
enforcement point does not move: a pin the evaluation carried to `rotated`
still refuses the next wrap with `peer_key_unverified` until a human verifies
it, so reporting the true state hands out no wrap strict mode would have
refused. It only lets the UI ask for that verification against the right key.
One consequence worth stating plainly: on a strict device the evaluation does
persist a pin the wrap would not have, because a policy refusal short-circuits
before the wrap path's write. The record that lands is the same one the state
machine decided either way, and it buys no wrap.

**The policy is per device, not per owner.** One entry, `peer-key-policy`,
under `config.Service` with no owner in the name. Pins answer "is this the key
I accepted for this peer" and are owner-scoped; the policy answers "how much do
I insist on before wrapping at all", and a machine that requires out-of-band
checks requires them for whoever is signed in. It is read once per enforced
call, so a rotation cannot judge half its members under one answer and half
under another. The server has no path to the value in either direction: nothing
on the account backs it and no action reads it on the server's behalf. The
extension options page is the only caller.

### Personal DEK (Phase 12d)

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`dek_rotate_to_device_key`|`password`, `encrypted_dek_b64`|`{ device_wrapped_dek_b64 }`|App only (a Native Messaging frame is refused). Login: re-wrap server password-wrap with deviceKey. deviceKey from Keychain; created there first when absent (a device recovered through the App), only after the password opened the DEK. The deviceKey read and the slot write share one hold of the keychain process lock, so a device key rotation cannot leave the slot sealed under a key that is no longer stored. It writes on a signed-out device too: it is the password sign-in that ends a sign-out.|
|`dek_rotate_to_new_password`|`new_password`, `encrypted_dek_b64?`|`{ encrypted_dek_b64 }`|App only (a Native Messaging frame is refused). Password change: re-wraps the device-wrapped DEK (empty `encrypted_dek_b64` reads the `personal_device_wrapped_dek` slot) under `new_password`. Called only inside the `/v1/auth/password/rewrap` route, after `dek_rotate_to_device_key`.|
|`dek_unwrap_and_encrypt`|`encrypted_dek_b64?`, `plaintext_b64`|error|(0.0.60) Refused with `TOKEN_LEGACY_REFUSED`; use `dek_unwrap_and_encrypt_bound`. (0.0.58) Empty `encrypted_dek_b64` opens the device master Keeper keeps in its `personal_device_wrapped_dek` slot (written by login and signup, removed by `device_signout`); no slot → `not_found`. The same holds for `dek_unwrap_and_encrypt_with_aad`, the two personal bound actions and `dek_rotate_to_new_password`. A caller that sends its own copy is served as before, and none of them stores that copy: `personal_dek_adopt` is the only action that writes a caller-supplied wrap into the slot.|
|`dek_unwrap_and_encrypt_bound`|`encrypted_dek_b64?`, `token_expiry`, `plaintext_b64`|`{ iv_b64, ciphertext_b64 }`|(0.0.60) Seal a personal bound drag token. The AAD names this device's signed-in account binding (`TOKEN_ACCOUNT_UNBOUND` without one). `plaintext_b64` is `secret`.|
|`personal_dek_adopt`|`device_wrapped_dek_b64` (standard Base64 of iv(12) ‖ ciphertext ‖ tag, 60 bytes)|`{ adopted, reason? }`|(0.0.58) Moves the Extension's old copy of the device master (its `vault` storage) into `personal_device_wrapped_dek`. Under one hold of the keychain process lock, the lock `device_signout`, login, signup and `rotate_device_key` write under, it reads the account binding, the slot and the device key and writes the copy only when the binding is not `signed_out`, the slot is empty and the copy opens to a 32-byte DEK with the stored device key. Not adopted is a success with `adopted: false` and `reason`: `signed_out` (nothing else is checked) or `slot_occupied` (the slot keeps its value, whoever wrote it). A copy that does not open is `crypto_failure`, no device key is `not_found`, a malformed request is `validation_error`, an unreadable binding or stored device key is `storage_failure`; none writes. The copy is ciphertext under a key that never crosses IPC; the response carries no key material and logs carry neither the copy nor the key. The decrypted DEK is zeroized. Native Messaging only: no Local RPC route, not on the MCP surface (the App never kept a copy). An older Keeper answers `unsupported`.|

### Personal DEK provenance binding

The paired App route `POST /v1/auth/personal-dek/bind` dispatches the App-only
`personal_dek_bind` action. Native Messaging and MCP cannot invoke it. Its
8 KiB request contains `password`, `encrypted_dek_b64`, and `proof`; success
returns only `{ bound: true }`. Ariadne issues the proof through the signed,
authenticated App route `POST /api/v1/account/personal-dek-binding` with
`{ login_generation }`. The password is sent only to paired Keeper, not Ariadne.

The proof contains `account_id`, `device_id`, `token_id`,
`session_issued_at_nanos` (a decimal JSON string), `login_generation`,
`wrapped_dek_digest`, `issued_at`, `expires_at`, `server_key_version`, and
`signature`. Its signed canonical string is:

```text
dragpass.personal.dek.binding|1|account_id|device_id|token_id|session_issued_at_nanos|login_generation|wrapped_dek_digest|issued_at|expires_at|server_key_version
```

Identifiers are canonical UUIDs; the login generation is canonical unpadded
base64url of 16 bytes. The digest is lowercase SHA-256 hex over the exact
76-byte password wrap (salt, IV and authenticated ciphertext). The proof has a
30-second validity window. Keeper verifies the signature, expiry and digest,
opens the password wrap, then compares the resulting DEK with the current
device-wrapped slot under the keychain process lock. The current account,
device and committed login generation must match. A different server session
cannot replace provenance for the same local login generation.

`personal_dek_provenance_v1` records the server session, local binding and login
generations, and digests of the wrap and device key. It contains no plaintext
DEK. Slot writes invalidate provenance first; reads compare the current slot,
device key and identity. Sign-out or a new login invalidates the record by
these comparisons. Missing, malformed or unavailable evidence is not trusted.
Password login attempts binding after its local login intent is committed.
Other entry paths and unavailable or older peers leave provenance unverified.

This exchange establishes provenance, not permission to display plaintext.
`personal_display_prepare` takes the selected token, IV, ciphertext, frame
P-256 public key, the Extension session token ID and issue nanoseconds,
`token_expiry` and `dek_version` (the header's v<N>, which must be 1; see
"Isolated display token admission" below). It is Native Messaging only, strictly decoded, and refuses an unproven local
slot. The response contains a random ten-second, process-local challenge and
the current server password-wrap, operation and frame-key digests, never key
material or plaintext. The operation digest covers the exact selected token,
IV, ciphertext, frame key and challenge.

The Extension uses its independent bearer and verified device signature to
obtain a server-signed `personal_display_decision` for those digests. The
decision additionally names the authenticated account, device, token ID and
session issue nanoseconds, issue and expiry seconds, and signing-key version.
Its canonical string is:

```text
dragpass.personal.display|1|challenge|account_id|device_id|token_id|session_issued_at_nanos|wrap_digest|operation_digest|frame_key_digest|issued_at|expires_at|server_key_version
```

The API validates the current Extension session and exact stored password
wrap under an account-row lock, records the ten-second account display horizon
and releases the signed decision only after commit. Revocation writers that
end that session wait out the horizon before committing. A decision saved for
later use expires and cannot bypass a completed revocation. The Extension's
online request runs outside Keeper's serialized request lock.

`personal_display_execute` takes the same prepare request and the signed
decision. Keeper recomputes the operation and frame digests, checks the server
signature, current account/device provenance and exact local slot, and
consumes the challenge once. The local slot remains locked against cross-
process replacement while Keeper opens the DEK and seals plaintext to the
prepared frame. The response has the Group envelope shape but uses
`dragpass.personal.display.frame.v1` followed by a zero byte and the raw
operation digest for HKDF info and AES-GCM AAD. Keeper checks the decision
expiry and the admitted token expiry before opening and after sealing; a
refusal returns no envelope or clipboard write.
The frame validates the expected personal kind and decrypts inside its own
document. Neither background nor content script receives plaintext. Already
returned plaintext or an envelope delivered before revocation cannot be
recalled.

The retired Group Item DEK actions are not part of the current protocol. Group
DragLink tokens use the direct Group DEK actions above. Personal entries use
the Personal DEK actions below.

### Isolated display token admission

Every isolated display action admits only a bound drag token (see "Bound
drag tokens"). The request carries `token_expiry` (`never` or canonical Unix
seconds) and Keeper builds the token AAD itself:
`personal_display_prepare` from the verified personal provenance account,
`group_display_prepare` from the handle label after checking the request's
`org_id`, `group_id` and `dek_version` against it, and
`audit_group_display_prepare` from the audit context and table id. A request
without `token_expiry` is a legacy token and is refused with
`TOKEN_LEGACY_REFUSED`; a token whose authenticated expiry has passed is
refused with `TOKEN_EXPIRED`. Both refusals happen before a challenge is
minted, a permit is checked or key material is touched. The operation digest
commits to the Keeper-built AAD bytes, so a changed `token_expiry` or scope
does not match the signed decision, and a stripped or transplanted header
fails the AES-GCM tag. The execute actions recheck the decision and token
expiry immediately before opening and again before releasing the envelope.
Existing tokens are not converted; the author encrypts again from plaintext
they kept.

### Display decision clock allowance

What bounds execution is the one-use display challenge, not Keeper's wall
clock. `*_display_prepare` stores the challenge in
`GroupDisplayChallengeStore` with a 10 second TTL measured on Go's monotonic
clock, and the execute gate consumes it, so a decision executes less than 10
seconds after its challenge was prepared. A decision names that challenge, so
the API issued it after the preparation; its `expires_at` is `issued_at` (API
database clock) plus 10 seconds. Every revocation writer ordered against display decisions waits until
the database clock passes the recorded expiry plus 5 seconds (ariadne
`models.KeeperDisplayClockSkewSeconds`) before it commits. The extra 5 seconds
is margin for whole-second rounding of `issued_at` and request latency; it does
not depend on Keeper's wall-clock offset.

At execute time Keeper also refuses a decision whose `issued_at` is more than
`DisplayDecisionClockSkewSeconds` (5) seconds ahead of its own wall clock, or
whose `expires_at` has passed on that clock. These wall-clock checks narrow
acceptance further; they are not the ordering guarantee. The two 5 second
constants are kept equal.

### Current Group display preparation

`group_display_prepare` accepts `group_handle`, the selected ciphertext
`token`, `org_id`, `group_id`, `dek_version`, `token_expiry` (see
"Isolated display token admission"), `iv_b64` (12 bytes),
`ciphertext_b64` (16..8192 decoded bytes),
`frame_public_key_spki_b64` (P-256), `token_id`, and
`session_issued_at_nanos` (a canonical positive int64 decimal string, never
a JSON number). It is registered on Native Messaging, has no App
Local RPC route, and is absent from the MCP surface. The request is
strictly decoded with a 16 KiB cap. Keeper requires a live, non-audit Group
handle with a wrapped-grant digest, a current account binding and device ID.

The response contains only `challenge`, `group_id`, `dek_version`,
`grant_digest`, `operation_digest`, and `frame_key_digest`. The challenge is
random, process-local, single-use and expires after ten seconds. Keeper
captures the binding generation, handle, Extension session metadata, and
digests binding the exact token, IV, ciphertext and frame key to the handle
and challenge for later comparison with an
API-signed decision. Preparation neither decrypts nor authorizes a protected
operation, and never writes a clipboard or returns plaintext. A later display
execution action is required before this can serve as a viewer.
The decision's `session_issued_at_nanos` field also crosses JSON as a decimal
string. Keeper parses it exactly before comparing the prepared session and
verifying the server signature; a JSON number is refused.

`group_display_execute` accepts `prepare` (the exact preparation request) and
`decision` (the API-signed current Group display decision). It is registered
on Native Messaging, has no App Local RPC route, and is absent from MCP. Its
strict request cap is 20 KiB. Under Keeper's serialized request lock it
recomputes the selected-operation and frame-key digests, verifies the server
signature and live local account, device, grant and one-use challenge, then
decrypts the non-audit Group ciphertext with the admitted token AAD.
A rejected or replayed decision
returns no envelope and writes no clipboard. It never performs a network wait
under that lock; the online API request must precede this action.
Decision expiry is checked again before decryption and after envelope sealing.
If cryptographic work crosses the expiry boundary, no envelope is returned.
This does not retract an envelope already handed to the transport.

The response contains `challenge`, `operation_digest`,
`keeper_public_key_spki_b64`, `iv_b64`, and `ciphertext_b64`. The last field is
an AES-256-GCM envelope for the prepared frame, not the plaintext. Keeper
generates a fresh P-256 ECDH key for each execution and derives the envelope
key with HKDF-SHA-256 from the ECDH shared secret, the raw 32-byte challenge
as salt and `dragpass.group.display.frame.v1` followed by a zero byte and the
raw operation digest as info. The same info is AES-GCM AAD. The frame must
validate the expected challenge and operation digest, import the Keeper SPKI,
derive the same key and open the envelope inside its isolated document. The
Group plaintext is zeroized after sealing; explicit export is a separate
user action. This action does not cover audit-only or personal ciphertext.

`audit_group_display_prepare` and `audit_group_display_execute` use the same
Native Messaging frame envelope and response shape, with a separate signed
`dragpass.group.audit-display|1` decision. The strict request cap is 20 KiB.
The preparation request additionally carries `org_id`, `group_id`,
`dek_version`, `table_id`, `table_b64`, and the signed one-use audit decrypt
`permit`. Keeper accepts only an audit-only handle for that exact context.
Its response additionally names the table ID and SHA-256 table digest. The
operation digest binds the exact table bytes, permit canonical fields and
signature, token, ciphertext, handle, challenge, and frame key. Execute checks
the API signature, exact pending operation, current local account/device
binding and handle grant label before consuming the challenge; it then checks
and consumes the existing audit permit before opening the token. Invalid,
stale, replayed or mismatched evidence returns no frame envelope and writes
no clipboard. The API online wait occurs before Keeper's request lock; Keeper
holds that lock through the decision check and protected operation. This
path accepts only versions for which the API can issue a current audit-table
decision. The preparation request also carries `token_expiry`; the audit
token is opened with the bound audit AAD and key derivation.
Decision expiry is rechecked before opening the audit token and after sealing
the frame envelope. An expired decision returns no envelope, even if its
initial signature and challenge checks passed.

### Decrypt-to-clipboard (Keeper-owned plaintext sink)

Keeper owns the plaintext sink: it decrypts in process memory and writes the plaintext directly to the OS clipboard via `Deps.Clipboard`. Responses carry no plaintext / `plaintext_b64` / preview / length metadata. `clipboard_ttl_ms` must be in `[5000, 60000]`.

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`dek_unwrap_and_decrypt_to_clipboard`|`encrypted_dek_b64?`, `iv_b64` (12B), `ciphertext_b64`, `clipboard_ttl_ms`|error|(0.0.60) Refused with `TOKEN_LEGACY_REFUSED`.|
|`dek_unwrap_and_decrypt_bound_to_clipboard`|`encrypted_dek_b64?`, `token_expiry`, `dek_version` (the header's v<N>; must be 1), `iv_b64` (12B), `ciphertext_b64`, `clipboard_ttl_ms`|`{ copied, clipboard_ttl_ms }`|(0.0.60) Personal bound token → Keeper clipboard. The header version is bound into the AAD and any version other than 1 is refused. No plaintext echoed.|
|`group_decrypt_to_clipboard`|`group_handle`, `iv_b64` (12B), `ciphertext_b64`, `clipboard_ttl_ms`|error|(0.0.60) Refused with `TOKEN_LEGACY_REFUSED`, on every handle.|
|`group_decrypt_bound_to_clipboard`|`group_handle`, `org_id`, `group_id`, `dek_version`, `audit_table_id?`, `token_expiry`, `iv_b64` (12B), `ciphertext_b64`, `clipboard_ttl_ms`|`{ copied, clipboard_ttl_ms }`|(0.0.60) Group bound token → Keeper clipboard. A decrypt-only handle opens it; an audit-only handle refuses it. No plaintext echoed.|

Default `Deps.Clipboard` is the production OS clipboard backend. If backend initialization fails, Keeper uses an explicit unavailable clipboard fallback whose writes fail; copy actions must not report `{ copied: true }` unless the clipboard write succeeded. On Linux the backend is X11 only and opens libX11 at runtime with `dlopen`, `libX11.so.6` first and `libX11.so` second (0.0.53), so the runtime package `libx11-6` is enough. A Wayland session without XWayland, or no display, gets the unavailable fallback. Tests inject `clipboard.MemoryClipboard` for SHA-256-hash-based assertions without storing plaintext in the fake.

### Bound drag tokens (0.0.60)

A drag token made before 0.0.60 carried its `E=` expiry outside the GCM tag,
so a page could change or remove it without breaking the ciphertext. The
Keeper cannot tell such a body from a bound one by its bytes, so it refuses the
four AAD-free drag actions outright (`TOKEN_LEGACY_REFUSED`). Existing tokens
are not converted, and their expiry is never reset or extended.

A bound token (`S=1` header slot, see the control-plane security model "Token
format") is sealed and opened only by the bound actions. The caller sends
structured fields; the Keeper builds the AAD itself:

```text
dragpass.drag.token|1|personal|<account_id>|-|1|-|<expiry>
dragpass.drag.token|1|group|<org_id>|<group_id>|<dek_version>|<audit_table_id or ->|<expiry>
```

- `token_expiry` is `never` (the explicit no-expiry state) or a canonical
  positive Unix-seconds decimal of at most 11 digits. An empty value, `0`, a
  leading zero or a sign is a validation error, never "no expiry".
- Before any key use the Keeper refuses an expired token
  (`TOKEN_EXPIRED`, viewable strictly before the expiry, no grace).
- The personal `<account_id>` is this device's signed-in `account_binding`.
- The personal DEK version field is the token header's `v<N>`, sent as
  `dek_version`; a personal token only has version 1, and any other value is
  refused before the DEK is touched, so a changed header cannot open.
  It is a scope name, not authentication: a wrong account fails the tag.
- A Group handle opened from a labeled grant must name the request's org,
  group and version (`TOKEN_SCOPE_MISMATCH`). An audit-only handle takes only
  the audit actions; a decrypt-only handle opens bound tokens and seals none.
- The audit actions require `token_expiry` and use the same Group canonical
  with the table id, both as AAD and as the HKDF `info` of the token key. A
  request without it is refused before the receipt or permit is spent.
- The domain starts with `dragpass.drag.`, which `ReservedAADDomains` refuses
  for any caller-chosen AAD: `group_encrypt_with_aad`,
  `dek_unwrap_and_encrypt_with_aad` and the credential sinks.
- The golden vector is `internal/keystore/testdata/bound-token-aad-v1.json`
  (the same file is in `dragpass/packages/token-format/lib/testdata/`).

This is a viewing control for clients that run these checks. It does not
recall plaintext or keys a reader has already obtained.

### Entry value-change tracking (lv83)

Keeper tells whether a tracked DragLink entry's value changed without the
value, or anything derived from it in the clear, leaving Keeper. For each
value version it seals a comparison record (`internal/keystore/changetrack`):

```text
record plaintext = 0x01 || K (32 random bytes) || tag (32 bytes)
tag              = HMAC-SHA256(K, "dragpass.drag.change.tag|1|" || L(kind) || L(scope_id) || L(group_id) || L(entry_id) || value)
record AAD       = dragpass.drag.change|1|<group|personal>|<scope_id>|<group_id or ->|<entry_id>|<dek_version>|<seq>
```

`L(x)` is a 4-byte big-endian length. `scope_id` is the org id for a Group
entry and the signed-in `account_binding` for a personal one. The record is
AES-256-GCM sealed under the DEK of `dek_version`. `K` is fresh for every
record: a new value is compared under the **previous** record's `K`, then the
next record draws a new one, so equal values in two entries, or in two
versions of one entry, have unrelated tags: the stored records alone do not
link them. **Comparison needs a server decision (lv83 H1).** A tracked encrypt
compares against a previous record only under a valid
`dragpass.drag.change-compare` decision (below); without one the verdict is
`unknown`. Personal comparison is off: there is no online decision for a
personal entry, so `dek_unwrap_and_encrypt_bound_tracked` never opens a
previous record and answers `baseline` or `unknown` only. The domain starts with
`dragpass.drag.`, which `ReservedAADDomains` refuses for any caller-chosen AAD.

A record travels as `{ iv_b64, ciphertext_b64, dek_version, seq }` (`seq` is
1..2^53-2). Verdicts: `baseline` (no previous record), `same`, `changed`, and
`unknown` (a previous record that does not verify: another scope, entry, DEK
version or sequence, damaged bytes, an unsupported format, or a DEK this call
cannot open). `unknown` is never reported as `changed`, and a comparison
failure never blocks or alters the token.

|Action|Request fields|Response fields|Description|
|---|---|---|---|
|`group_encrypt_bound_tracked`|`group_encrypt_bound` fields without `audit_table_id`, plus `entry_id`, `previous_record?`, `previous_group_handle?`, `seal_credential_payload?`|`{ iv_b64, ciphertext_b64, change_verdict, change_record, credential_payload? }`|Seals the bound token and the next record from the same plaintext under the handle's DEK. A previous record under another DEK version is opened through `previous_group_handle` (a labeled handle must name the same org, group and that version; an audit-only, closed or mismatched handle gives `unknown`). Refused like `group_encrypt_bound` on an expired expiry, a decrypt-only or audit-only handle and a scope mismatch. `plaintext_b64` is `secret`.|
|`dek_unwrap_and_encrypt_bound_tracked`|`dek_unwrap_and_encrypt_bound` fields plus `entry_id`, `previous_record?`, `seal_credential_payload?`|`{ iv_b64, ciphertext_b64, change_verdict, change_record, credential_payload? }`|Personal sibling. The scope is the signed-in account binding; a record of another account is `unknown`.|
|`group_change_compare_prepare`|`group_handle`, `org_id`, `group_id`, `dek_version`, `entry_id`, `previous_record`, `token_id`, `session_issued_at_nanos` (decimal string)|`{ challenge, group_id, dek_version, grant_digest, record_digest, operation_digest }`|Native Messaging only, strict decode, 16 KiB. Requires a live labeled legacy or decrypt-only handle for exactly that scope with a grant digest, the signed-in binding and a device id. Mints a ten-second one-use challenge bound to the handle, the entry and `record_digest` (SHA-256 over `dragpass.drag.change.record\|1`, the length-prefixed IV and ciphertext, the big-endian DEK version and sequence). Opens nothing. The tracked encrypt that carries the signed decision in `compare_decision` must use the same handle, entry and previous record.|
|`group_change_baseline_prepare`|`group_handle`, `token`, `org_id`, `group_id`, `dek_version`, `token_expiry`, `iv_b64`, `ciphertext_b64`, `entry_id`, `token_id`, `session_issued_at_nanos` (decimal string)|`{ challenge, group_id, dek_version, grant_digest, operation_digest, token_fingerprint }`|Native Messaging only, strict decode, 16 KiB. Admits only an unexpired bound token (`TOKEN_LEGACY_REFUSED`, `TOKEN_EXPIRED` before anything else), a live labeled legacy or decrypt-only handle for exactly that scope with a grant digest, a signed-in binding and a device id. Mints a ten-second one-use challenge in its own store and commits to the exact token, Keeper-built token AAD, IV, ciphertext, handle and entry. Opens nothing.|
|`group_change_baseline_execute`|`prepare` (the exact request), `decision`|`{ change_verdict: "baseline", change_record }`|Native Messaging only, strict decode, 20 KiB. Recomputes the operation digest and token fingerprint, requires the decision to name the same entry, scope, token id and session, verifies the server signature over the canonical below, rechecks the live binding generation, device and handle label, consumes the challenge, rechecks decision and token expiry before and after opening, and seals record `seq` 1. A refusal returns no record.|

The comparison decision is issued by the API
(`POST /draglinks/:id/rotation/compare-decision`, Extension session with a
verified device signature) under the current Group display authority and
horizons (`PermDecrypt`, active Group member, current DEK grant), only to a
caller with edit authority on the item, and only for the item's current stored
record. Its canonical string is:

```text
dragpass.drag.change-compare|1|challenge|account_id|device_id|token_id|session_issued_at_nanos|org_id|group_id|dek_version|grant_digest|entry_id|record_digest|operation_digest|issued_at|expires_at|server_key_version
```

The tracked encrypt verifies the signature, the expiry, every binding against
its own handle, entry and previous record and the live binding generation and
device, consumes the challenge, and only then compares. One decision answers
one comparison. A missing, forged, expired, replayed or mismatched decision
gives `unknown` and still seals the token and the next record. A caller who
gets a verdict holds decrypt authority for the item and could decrypt any token
of the item it can see; a member who cannot see the token can only verify
guesses, one per decision, and the API caps issuance (10 per item and 60 per
account an hour, fail-closed) and records each issued decision. The signature
trusts the server's authority decision.

The baseline decision is issued by the API (ariadne `POST /draglinks/:id/rotation/baseline-decision`)
under the same authority transaction and display horizons as the current Group
display decision, plus the entry checks. Its canonical string is:

```text
dragpass.drag.change-baseline|1|challenge|account_id|device_id|token_id|session_issued_at_nanos|org_id|group_id|dek_version|grant_digest|entry_id|token_fingerprint|operation_digest|issued_at|expires_at|server_key_version
```

`token_fingerprint` is the lowercase SHA-256 hex of the token string, which the
API requires to equal the entry's current fingerprint. Keeper does not parse
tokens: like the display actions it trusts the Extension to pass the IV and
ciphertext that belong to `token`. There is no personal baseline action; a
personal entry gets its baseline from its first tracked save.

Nothing here confirms that an external service changed: the server records
the verdict a client reported and a person's confirmation separately.

#### Credential payload reseal (lv84)

With `seal_credential_payload: true` a tracked encrypt also seals the entry's
credential payload from the same plaintext, so the token and the payload MCP
injects cannot hold different values. Keeper builds both the payload and its
AAD; the caller supplies neither:

- payload: `{"type":"api_key","secret":{"authorization_scheme":"Bearer","token":<value>}}`,
  the shape auto-prepare writes;
- AAD: `scope|entry_id|credential|1|dek_version`, where the scope is `org_id`
  and the token's `dek_version` for a group token, and the signed-in account
  binding and version 1 for a personal token.

`credential_payload` is `{ iv_b64, ciphertext_b64, dek_version, aad_hash_b64 }`
(`aad_hash_b64` is the standard Base64 SHA-256 of the AAD string). It is absent
when not asked for, and when the value is not valid UTF-8, since JSON would
change it; then `credential_payload_skipped: "unsupported_value"` says so. A reseal never blocks or alters the token or the record, and the
value is never returned.

## Error codes

The `error_code` field on failure responses carries a coarse category token
that the Extension can branch on without parsing the human-readable `error`
message. Codes are stable enums; messages are not.

|Code|Trigger|Extension reaction|
|---|---|---|
|`validation_error`|Payload format / length / required-field check failed (see `validation.go`), or the request is not valid JSON (0.0.58; an older Keeper sends that failure without an `error_code`).|Bug — surface as developer error, no retry.|
|`not_found`|Requested resource missing (Keychain secret slot, session handle, server key version).|Re-bootstrap / re-login / refresh server keys + retry once.|
|`expired_session`|TTL expired on a Keeper session handle (`recovery_session_*`, `group_session_*`).|Open a fresh session and retry the original action.|
|`crypto_failure`|AES-GCM unwrap, RSA-OAEP, or signature verification failed.|Hard fail — payload was tampered or wrong key. No retry.|
|`storage_failure`|OS Keychain access denied / file permission. On Linux also a keyring call that found the login collection locked inside Keeper's locks (see "Keyring unlock on Linux").|Surface to user as a permission prompt.|
|`keyring_locked`|Linux: the login keyring stayed locked for the request's whole unlock wait, or the unlock was cancelled (also within the 3 s before the request), or the frame was marked `background: true` and found it locked (see "Keyring unlock on Linux" and "Background frames"). The action did not run and nothing was read or written.|For a user's own action, ask the user to unlock the keyring and try again. For a background frame, show nothing and try again later. Not a fault of Keeper or its items.|
|`owner_unavailable`|(0.0.62) Answered only by a proxying host: the owner it proxied to is gone (its address refused the connection) and the owner choice could not be made in time, so the frame was sent to no owner and nothing ran. See "When the owner exits". A Keeper before this code answers the same failure as `Keeper owner request failed` without a code.|Wait and try again: a later frame finds an owner or makes this host one. Do not go on as if Keeper had refused the action.|
|`unsupported`|Unknown `action` name, or protocol version mismatch.|Prompt user to upgrade Keeper.|
|`internal_error`|Unexpected error not covered by the above.|Bug — capture for diagnostics.|
|`archive_split_authority_required`|`archive_split_prepare` / `archive_key_split`: no valid prepared challenge and server-signed split decision for this exact request and current archive key, or the org's archive key is still the device-wide fallback slot. Nothing was read, written or returned.|Prepare again and request a fresh split decision; an org on the device-wide slot rotates its archive key first. Existing quorum recovery is unaffected.|
|`archive_split_cleanup_pending`|`archive_split_finalize`: the receipt matched, but deleting the original archive private key or the split journal did not complete. What was not deleted is kept, and the journal manifest is kept until every part is gone.|Retry `archive_split_finalize` with the same receipt; never report the finalization as complete.|
|`archive_session_expired`|`app_login`, `archive_quorum_combine_and_rewrap`, `archive_session_set_expiry`: the recovery-session key slot's expiry has passed. The slot was deleted; no output.|End the server session and open a new one with `archive_session_begin`.|
|`archive_session_expiry_unknown`|`archive_quorum_combine_and_rewrap`, `archive_session_set_expiry`: Keeper established ownership but cannot trust the expiry or the key pair. The slot is preserved.|Read `archive_session_status`. If the owner confirms discarding this recovery attempt, send its reported fingerprint to `archive_session_discard`.|
|`archive_session_active`|`archive_session_begin`: the caller owns an occupied slot. A live key with a different or absent begin ID and a key whose expiry or public half cannot be trusted both block a new begin.|Resume an identified active session, wait for a trusted expiry, or explain the effect of discarding the attempt and ask its owner to confirm the reported fingerprint.|
|`archive_session_changed`|`app_login`, `archive_session_discard`: the owned slot does not match the confirmed fingerprint, including a request that supplies only a digest. Nothing was deleted.|Do not retry with the new fingerprint without a new confirmation; read `archive_session_status` and ask again.|
|`archive_key_slot_incomplete`|(0.0.60) `archive_key_generate` with `org_id`: the org's archive private key is present without its public key (an interrupted write). Nothing changed.|Inspect the slot; do not retry as if no key existed.|
|`archive_key_rotation_pending`|(0.0.60) `archive_key_generate` with `org_id`: an archive key rotation is staged for the org. Nothing changed.|Finish or abort the rotation first.|
|`archive_key_private_absent`|(0.0.60) `archive_key_generate` with `org_id`: the org's archive key has only its public half on this device (a quorum split finalized). Nothing was generated.|Not a usable key; the org's recovery is through its quorum.|
|`archive_reconfiguration_pending`|(0.0.60) `archive_reconfigure_stage`: the org's reconfiguration journal names another operation or kind, or does not parse. `archive_key_generate` with `org_id`: the org has a reconfiguration journal or staged key. Nothing changed.|Finish or close the open reconfiguration first.|
|`archive_session_legacy_slot_present`|`app_login`, A device-wide recovery slot is present. Begin and confirmed legacy discard refuse and preserve it.|
|`password_invalid`|`auth_login_pending_sign_challenge`: the password does not open the server's password-wrapped DEK. A distinct code there because a `crypto_failure` would not say whether the password or a server signature failed.|Tell the user the password is wrong. Nothing was signed or stored.|
|`signup_pending`|`auth_signup_prepare`: a signup keypair is staged and the input is not the one that staged it.|Sign in with the alias and password of that signup (the pending sign-in promotes it), or `auth_signup_abort` it once the server refused it. Nothing was written.|
|`account_key_staged`|`auth_recovery_reissue_prepare`: the account keys the server may hold are still staged. Any use of the active keys, `auth_recovery_abort` and `auth_recovery_prepare`: the promotion of a staged recovery is unfinished.|Sign in first; the pending sign-in promotes the staged keys. Nothing was written.|
|`account_key_rotation_pending`|`auth_recovery_reissue_prepare`: a rotation left pending keys the server may already hold. Any use of the active keys, `rotate_user_keypair_abort` and `rotate_user_keypair_prepare`: the promotion of pending keys is unfinished.|Resume the rotation (`/accounts/rotate-key/resume-confirm`, then promote) when the server holds the pending key, otherwise abort it; then retry. An unfinished promotion cannot be aborted, only finished. Nothing was written.|
|`peer_key_changed`|A wrap named a peer whose public key no longer matches the pinned fingerprint and no valid rotation chain explains it. Nothing was wrapped; the pin was left as it was. **Carries `data: { observed_fingerprint, pinned_fingerprint }`**, the only failure response that does. Also, without `data`, a wrap or a `peer_key_chain_evaluate` whose encryption key the peer's signing key does not vouch for (`*encryption_key_signature` failing, or missing in a wrap) or is another one than the pin records under the same signing key, and an evaluation of an encryption key under this Keeper's own account with another signing key.|Stop the whole flow (invite / rotation / backfill / DM), never just the one member, and show both fingerprints from the payload for a human to compare. No retry and no bypass: the user either compares the fingerprints and confirms through `peer_key_pin_verify`, or removes that member. (0.0.55, design Q9) Forgetting the peer is not a way out of `changed`: `peer_key_pin_forget` would let the next observation take the new key as a first use, which is the unexplained change this code exists to stop.|
|`peer_key_unverified`|Strict mode is on (`peer_key_policy_set`) and the peer's pin is not `verified` — a first observation, a `tofu` pin, or a `rotated` one. A policy refusal rather than a detected substitution, so it carries no `data`: there are no two fingerprints to weigh up, only one nobody has checked. Nothing was wrapped and the pin was left as it was.|Stop the flow and point the user at the out-of-band check for that member (`peer_key_pin_verify`), or at turning the policy off. In use from 0.0.32; in the enum since 0.0.31 so both sides could be written against one spelling.|
|`peer_key_owner_mismatch`|The request carried an `owner_account_id` that is not the one this device recorded the first time it was given one (0.0.33). The owner half of a pin's keyring name originally comes from the server, so a server that reports a different account id would push every lookup into an empty namespace where every peer reads as a first observation and TOFU waves the wrap through. Nothing was wrapped, no pin was read or written, and no pin list was returned. Carries no `data`: neither id goes back, since the recorded one is what a caller probing for the namespace would want.|Stop the flow. This is either a server reporting the wrong account or a device genuinely changing hands; the only way forward is `peer_key_owner_reset` from the extension options page, which the user has to choose deliberately. Never call it automatically in response to this code.|
|`GROUP_POLICY_AUDIT_ONLY`|(0.0.58) `group_encrypt` or `group_decrypt_to_clipboard` on a handle opened from an audit-only grant.|Use the audit action. A tampered caller gets nothing else.|
|`GROUP_POLICY_NOT_AUDIT_ONLY`|(0.0.58) An audit action on a handle that is not audit-only, or whose org, group or version differ from the request. Nothing was consumed.|Open the version's grant with its `grant_context` and retry.|
|`GROUP_GRANT_POLICY_MISMATCH`|(0.0.58) A grant did not open under the `audit_only_v1` label it was presented with: it was wrapped without the label, for another org/group/version, or to another key.|Report it to the server (the rotation may be unusable); do not retry under another label.|
|`AUDIT_INVALID_INPUT`|(0.0.58) Strict decode or structural validation of an audit action failed.|Bug; no retry.|
|`AUDIT_NOT_AUTHORIZED`|(0.0.58) Receipt / permit binding, window, signature or single-use check failed. One code for all.|Ask the server for a new table (encrypt) or a new permit (decrypt) and retry once.|
|`AUDIT_ACCOUNT_MISMATCH`|(0.0.58) The receipt or permit was issued to another account than the one in this device's `account_binding`. Nothing was consumed.|The Extension or App session belongs to another account than the one the App last signed in to on this device. Sign in again in the App; do not retry.|
|`AUDIT_ACCOUNT_UNBOUND`|(0.0.58) This device has no `account_binding`, or it is `signed_out`. Nothing was consumed.|Sign in with the App on this device, then retry.|
|`AUDIT_BUSY`|(0.0.58) The single-use record is full (4096 live entries).|Retry later.|
|`AUDIT_DECRYPT_FAILED`|(0.0.58) GCM tag failure under the derived token key: the token, table, version or (0.0.60) expiry do not match.|Hard fail.|
|`TOKEN_LEGACY_REFUSED`|(0.0.60) An AAD-free drag action (`group_encrypt`, `group_decrypt_to_clipboard`, `dek_unwrap_and_encrypt`, `dek_unwrap_and_decrypt_to_clipboard`) or an audit action without `token_expiry`. Nothing was spent.|The token's expiry cannot be authenticated; it is not viewable. Tell the user (no retry).|
|`TOKEN_EXPIRED`|(0.0.60) The bound token's `token_expiry` has passed at the Keeper's clock. Checked before any key use or authorization spend.|Tell the user the token expired (no retry).|
|`TOKEN_INVALID_INPUT`|(0.0.60) A bound field that passed validation could not be parsed.|Bug; no retry.|
|`TOKEN_SCOPE_MISMATCH`|(0.0.60) A labeled handle names another org, group or version than the bound request.|Reopen the token version's grant.|
|`TOKEN_ACCOUNT_UNBOUND`|(0.0.60) A personal bound action on a device with no signed-in `account_binding`.|Sign in with the App on this device.|
|`TOKEN_DECRYPT_FAILED`|(0.0.60) GCM tag failure under the bound AAD: the metadata was changed, stripped or moved from another token, or the key is not this token's.|Hard fail.|
|`chat_runtime_busy`|A gated chat action (or a lease claim) met the chat runtime held elsewhere: `data.holder` is `app` (an App lease is live) or `extension` (an Extension `chat_state_purge` or `reset_device_identity` ran in the last 120 s; from 0.0.58 no other Extension chat action runs). Nothing ran.|Stop driving chat here; the other surface owns it. An older Extension treats it as an unknown failure and fails closed.|
|`chat_session_superseded`|A request met a chat login that is committed or committing and that it does not belong to: a chat request sent for an older login, `chat_login_end` during a commit, and (0.0.62) `account_binding_set` beside a chat login (a Keeper before that answered this one `storage_failure`). Nothing was written.|Do not send it again for the same login. The chat login that is committed owns the state; for `account_binding_set`, its commit already wrote the binding.|
|`chat_app_caller_required`|(0.0.58) A Native Messaging frame (the Extension, stdio or proxied, or a standalone host) asked for an App-only action: a chat action (see "Chat runtime lease"), account entry (`auth_signup_*`, `auth_recovery_*`, `auth_login_pending_sign_*`), `org_emergency_seed_derive`, `message_seal`, the Secure Message display (`message_display_prepare`, `group_decrypt_with_aad_for_app_display`), `sign_app_session_refresh`, or (0.0.60) an action only App routes call: the account binding (`account_binding_set`, `account_binding_signout`), `rotate_user_keypair_prepare` and `_promote`, `dek_rotate_to_device_key`, `dek_rotate_to_new_password`, `savesessioncode`, `recovery_session_close`, `dek_rewrap_with_old_key_to_self`, every archive key, break-glass and quorum action except `archive_key_generate`, the ungated chat actions (`org_member_removal_sign` since lv78, `mls_leaf_status`, `mls_leaf_handover_sign`, `mls_room_name_seal`, `mls_conversation_status`, `mls_epoch_comparison`, `mls_rejoin_request_sign`, `mls_leave_request_sign`, `mls_device_revoke_sign`), and `peer_key_pin_list`, `peer_key_pin_verify`, `peer_key_safety_number`, `peer_key_chain_evaluate`, `peer_key_pin_forget` (no client calls it; lv143), and the Group DEK wrap actions `group_dek_generate_and_open`, `dek_rewrap_for_member`, `dek_unwrap_and_rewrap_for_many`. Nothing ran, and no Extension activity was recorded.|Run it in the App. The Extension does not retry; it sends none of these.|
|`chat_runtime_lease_required`|An App route ran a gated chat action (or asked for a chat write signature) without its session holding the chat runtime lease, or without presenting an epoch. Nothing ran.|Claim `/v1/chat/runtime/claim` (sending the epoch the runtime holds), then retry.|
|`chat_runtime_revoked`|(0.0.56) An App call presented a chat runtime epoch that a revocation replaced: `chat_state_purge` that erased the current sign-in's state, fully or in part (Extension logout, or the App's own) or `reset_device_identity` ran since the epoch was granted. `data: { reason: "purged" \| "reset" }`. Nothing ran.|Stop that chat runtime, drop every operation it has in flight without retrying it, clear the App's chat records and tell the user chat was reset on this device. Never reclaim with the old epoch: that is refused the same way. A new runtime claims without an epoch.|
|`credential_nonce_invalid`|`credential_http_request` / `credential_exec_request`: this Keeper's nonce map does not hold the policy's execution nonce: never minted there, already consumed, or expired (including a restart of the serving Keeper). Nothing was opened or sent.|Call `credential_execution_prepare` and resolve again. A once approval is already spent.|
|`credential_confirmation_invalid`|`credential_http_request` / `credential_exec_request` with a personal key source: the server's execution confirmation is missing, expired, too long-lived, not signed by the server, or names another nonce or entry. Nothing was opened or sent; the nonce is unspent.|Ask the server for a new confirmation; a refusal there (revoked token or approval) is final.|
|`credential_outcome_unknown`|`credential_http_request`: the request headers were written and then the transport failed or the response could not be used. Either sink, through a Native Messaging proxy host: the owner took the request and no valid answer came back. The target may have acted on the request, or the command may have run. The nonce is spent.|Report the outcome as unknown. Do not retry automatically.|

The `error` string is sanitized but **may include field names** (e.g.
`wrap_key_b64: must be 32 bytes`). It never includes secret values. Mapping
between Go sentinel errors and codes lives in `internal/keystore/errs/errs.go`
(`CodeForError`):

- `*ValidationError` → `validation_error`
- `ErrSecretNotFound` / `ErrServerKeyVersionNotFound` /
  `ErrRecoverySessionNotFound` / `ErrGroupSessionNotFound` → `not_found`
- `ErrRecoverySessionExpired` / `ErrGroupSessionExpired` → `expired_session`
- All other errors → `internal_error`

`crypto_failure`, `storage_failure`, `keyring_locked`, `unsupported`, and
the three `peer_key_*` codes are not auto-mapped — the handler that detects the failure
assigns them explicitly via `errs.CodeResponse(...)`.

Every code Keeper sends is a typed `errs.ErrorCode` constant: the lowercase
ones in `internal/keystore/errs/errs.go`, the uppercase `CHAT_STATE_*` /
`CHAT_MLS_*` ones in `internal/keystore/errs/chat.go`. `errs/codes_wire_test.go`
pins each wire value.

The `error_code` field is `omitempty` in the response envelope — older Keeper
builds (pre-Wave 7 P2) returned only the human-readable `error` string. The
Extension treats absence as `internal_error` for branching purposes.

## Versioning

|Keeper version|New / changed actions|Notes|
|---|---|---|
|0.0.6|`aes_*` (4) + `dek_*` (5 personal)|Phase 12 Zero-Extractable first cut.|
|0.0.7|`dek_rewrap_with_old_key`|Recovery raw exposure fix-forward.|
|0.0.8|`dek_*` shape change (deviceKey from Keychain, no IPC)|2 fix-forward.|
|0.0.9|`aes_*` shape: `group_dek_b64` → `group_handle`. New `group_session_*` (4).|Phase 12c opaque handle.|
|0.0.10|`recovery_session_open`/`_close`. `recoverysign`/`dek_rewrap_with_old_key` accept `recovery_handle`.|§3 mitigation — PEM held in Keeper memguard.|
|0.0.11|`group_dek_generate_and_open`, `dek_rewrap_for_member`|Admin path raw-free synthetic actions.|
|0.0.12|`refresh_server_keys`|Phase 13b multi-version server keys.|
|0.0.13|`rotate_user_keypair_prepare`/`_promote`|Phase 13e voluntary user key rotation.|
|0.0.14|`rotate_device_key`|Phase 13f voluntary device key rotation.|
|0.0.15|`rotate_user_keypair_status`/`_abort`|Phase 14a stuck recovery.|
|0.0.16|`rotate_user_keypair_promote` request adds `confirmation_payload`|Bind confirmation to pending key + Keeper-side TTL.|
|0.0.17|Remove `unwrapgroupdekwithkey` dispatch/export|Close legacy Recovery raw PEM IPC path; use `recovery_session_open` + `dek_rewrap_with_old_key`.|
|0.0.18|`aes_unwrap_and_decrypt_to_clipboard` / `dek_unwrap_and_decrypt_to_clipboard` activated|Phase 1 decrypt-to-clipboard cutover. RegistryList copy flow now delegates to Keeper-owned OS clipboard. Plaintext leaves Native Messaging response.|
|0.0.19|`aes_unshare_rewrap_meta`, `aes_unwrap_and_decrypt_meta`, `dek_unwrap_and_decrypt_meta`| UNSHARE_REENCRYPT synthetic action + two bulk meta-field decrypt actions (group/personal). value plaintext is only via the separate `*_to_clipboard` actions — meta responses contain plaintext metadata but secret values 0 times.|
|0.0.20|`group_decrypt_to_clipboard`|Writes plaintext from drag/audit tokens (encrypted directly with the raw Group DEK) directly to the Keeper-owned OS clipboard. Used in the context menu / the group branch of `REGISTRY_DECRYPT` — limited to normal mode + current-version DEK tokens (audit / older versions remain on the old `decryptWithGroupDEK` plaintext fallback, cutover in a later phase).|
|0.0.21|Remove `aes_unwrap_and_decrypt` / `dek_unwrap_and_decrypt`|The two plaintext-returning actions are removed from dispatcher / proto / handler entirely. User-visible decryption always uses the clipboard sink, UI meta uses the `*_unwrap_and_decrypt_meta` carve-out action — the surface where plaintext values could be included in the Native Messaging response envelope is fully closed at the dispatcher boundary. The e2e verification pattern has been migrated to `*_to_clipboard` + `KEEPER_GET_CLIPBOARD_HASH_E2E` SHA-256 comparison (see clipboard-copy.test.ts).|
|0.0.1|Version epoch reset|Release numbering restarted at 0.0.1 when the project moved to its public home (github.com/dragpass/keeper). No protocol change — 0.0.1 speaks the same protocol as the last pre-reset version (0.0.21 line above).|
|0.0.2|`reset_device_identity`|Local self-recovery action wiping this device's account-scoped key material after a server-side account/DB reset.|
|0.0.3|`group_transcrypt_for_guest`|Re-encrypts an org Group-DEK token into an external guest share (fresh one-time key K, optional passphrase HKDF) entirely inside Keeper memory. Byte-compatible with the admin SPA guest viewer. Plaintext / Group DEK never enter the JS heap.|
|0.0.4|`archive_key_generate` / `archive_key_status`|Per-org break-glass Archive / Recovery keypair (RSA-2048) in a dedicated Keychain slot. Used only to additionally wrap OLD Group DEKs during rotation (`org_owner_archive` grant). Both actions are best-effort from the Extension's side — an older Keeper returns `unsupported`, in which case archive wrapping is silently skipped.|
|0.0.5|`archive_unwrap_and_rewrap`|Break-glass re-grant composite. Unwraps an OLD Group DEK from the `org_owner_archive` grant with the archive private key and re-wraps it to a target member's public key, entirely inside Keeper memory (raw-free, same pattern as `dek_rewrap_for_member`). Best-effort from the Extension's side — an older Keeper returns `unsupported`, in which case the break-glass re-grant flow surfaces a "upgrade Keeper" notice.|
|0.0.6|`dek_unwrap_and_rewrap_for_many`|Multi-recipient variant of `dek_rewrap_for_member`. Unwraps the OLD Group DEK once and re-wraps it to every member + the org archive key in one round-trip, so `adminRotateDek` (and the auto-rotation scheduler) no longer unwrap the OLD raw into the Extension JS heap. (The pre-existing per-member unwrap→JS→wrap fallback for older Keepers was removed on the Extension side — rotation now fails with `keeper:unsupported` rather than routing the raw OLD DEK through the JS heap.)|
|0.0.7|`archive_key_split`, `archive_share_rewrap`, `archive_session_begin`/`_end`, `archive_quorum_combine_and_rewrap`, `account_archive_key_generate`/`_status`|Archive-key admin quorum (Shamir N-of-M break-glass). Splits the org archive private key across M admin devices (in-repo GF(2^8) Shamir, hybrid RSA-OAEP+AES-GCM share wrap) and deletes the whole key; break-glass reconstructs it only inside the coordinator's Keeper during an N-approval recovery session, wiping all key material before returning only the re-granted wraps. Also introduces the per-account archive receiving keypair in its own slot (published to the server account directory; receives handoff grants and quorum shares; survives the org-slot wipe) and gives `archive_unwrap_and_rewrap` an account-slot decrypt fallback for handoff-received grants.|
|0.0.8|`archive_key_rotate_begin`/`_commit`/`_abort`|Same-device org archive key rotation via a staging slot. `archive_key_generate` is idempotent, so re-running it on the same device is a no-op — real rotation needs the OLD key to stay live while grants are re-wrapped. `begin` stages a NEW keypair (active slot untouched, so `archive_unwrap_and_rewrap` still unwraps with the OLD key until commit), `commit` promotes staging → active (wiping the old active private key at rest), `abort` discards staging. Best-effort from the Extension's side — an older Keeper returns `unsupported`.|
|0.0.9|Remove `aes_generate_and_wrap`|Vault-deprecation leftover: the action returned a raw Item DEK (`item_dek_raw_b64`) over IPC and had no live extension consumer. Raw Item DEK must not cross the IPC boundary. Adds a registry-wide regression guard (`proto.TestNoRawSecretInResponseTypes`) that fails CI if any action's response type carries a raw-secret field without an explicit carve-out; at introduction the only carve-out was `unwrapgroupdek` (`group_dek_b64`, client-side Group DEK cache), removed in 0.0.11.|
|0.0.10|`group_encrypt`, `group_encrypt_meta`, `group_decrypt_meta`|Encrypt-direction mirror of `group_decrypt_to_clipboard`: `group_encrypt` AES-GCM seals plaintext directly under the raw Group DEK behind the opaque handle (no Item DEK indirection), returning `{ iv_b64, ciphertext_b64 }`. First step of moving drag encryption off client-side AES-GCM onto Keeper handles. The metadata path adds `group_encrypt_meta` / `group_decrypt_meta`: the same batch meta-field contract as `aes_unwrap_and_decrypt_meta` with the Item DEK unwrap step replaced by a direct raw Group DEK use — the encrypt output feeds straight into decrypt, in the combined Base64(IV‖ct) form the Extension stores per meta field. Metadata decrypt keeps the plaintext-metadata carve-out (value plaintext never returned). Also removes the stale `aes_rewrap` row from the Item DEK catalog table: that action was dropped together with the `item_dek_grants` schema before the public version epoch (no `HandleAESRewrap`, not registered), and only the catalog row lingered.|
|0.0.11|Remove `unwrapgroupdek` / `group_session_open_with_raw`|Raw Group DEK no longer crosses IPC in either direction; all group crypto is handle-based. `unwrapgroupdek` (RSA-OAEP unwrap returning the raw 32B Group DEK) and `group_session_open_with_raw` (register a raw 32B Group DEK directly) are removed from dispatcher / proto / handler. `group_session_open` (unwrap into a Keeper-held opaque handle) is the only Group DEK open path. Removes the last `TestNoRawSecretInResponseTypes` carve-out (`UnwrapGroupDEKResponseData.group_dek_b64`) — the carve-out list is now empty.|
|0.0.12|Remove `wrapgroupdek` — dead capability; raw Group DEK cannot exist in extension JS, so a raw-input wrap action has no legitimate caller|`wrapgroupdek` RSA-OAEP-wrapped a raw 32B Group DEK supplied in the request. With a raw Group DEK unable to exist in the extension JS heap, this input path had zero live consumers; member grant / rotation wraps are synthesized inside the Keeper (`group_dek_generate_and_open` / `dek_rewrap_for_member` / `dek_unwrap_and_rewrap_for_many`). Removed from dispatcher / proto / handler. Adds the request-direction guard `proto.TestNoRawSecretInRequestTypes` (mirror of `TestNoRawSecretInResponseTypes`): no `*Request` may accept raw key material as input, the only carve-out being encrypt-direction `plaintext_b64`.|
|0.0.13|`group_encrypt_with_aad`, `credential_http_request`|AAD-binding variant of `group_encrypt` for the MCP Credential Control Plane. AES-GCM-seals plaintext under the raw Group DEK behind the opaque handle while binding a required caller-supplied AAD (canonical `org_id\|entry_id\|payload_kind\|schema_version\|dek_version`) into the GCM tag, so a sealed credential payload cannot be swapped to a different context without failing to open. Adds sibling crypto `AESGCMSealSplitWithAAD` / `AESGCMOpenWithAAD` (the AAD=nil `group_encrypt` path is unchanged). `plaintext_b64` carved out in `TestNoRawSecretInRequestTypes` like the other encrypt-direction actions; `aad_b64` is public context material. The same release adds `credential_http_request` (PR-K2), the Keeper's first network surface and its own action / registry fragment: a decrypt-to-tool HTTP sink that opens the AAD-bound sealed credential (`AESGCMOpenWithAAD`), injects it into a `{{secret.<key>}}` header template, and performs one guarded outbound request behind eight safeguards — policy host/method re-validation, connect-time SSRF / private-IP blocking (`Dialer.Control` re-checks the resolved IP), HTTPS-only with TLS verification on, all redirects blocked, response size cap + truncation, request timeout, response redaction (`Authorization` / `Set-Cookie` / `Proxy-Authorization` stripped, secret masked if echoed), and payload zeroize after use. No new dependency — `net/http` is stdlib. The plaintext credential never crosses IPC (request, response, or logs); its request fields (`iv_b64` / `ciphertext_b64` / `aad_b64` / `header_template` placeholders) carry no raw secret, so `TestNoRawSecretInRequestTypes` / `TestNoRawSecretInResponseTypes` pass with no new carve-out. Server-signed policy verification (design §5) landed in 0.0.14, not here.|
|0.0.14|`credential_http_request` verifies the server-signed policy|Activates server-signed policy verification (`verifyCredentialPolicy` in `internal/keystore/handlers/credential_policy.go`, called from `credential_http.go` before the request is built): RSA-PSS over the canonical policy, expiry, and the AAD binding (entry id, payload kind, schema version, dek_version) must all hold, and the signed target host / path / method must match the request, or the action fails without sending anything. The same release enforces the signed request shape and redacts encoded and escaped secret echoes in response bodies in addition to literal echoes.|
|0.0.16|No protocol change|Release packaging enables CGO for the macOS Cocoa user-presence backend.|
|0.0.17|`auth_signup_prepare`, `auth_recovery_begin`, `auth_recovery_prepare`, `auth_recovery_reissue_prepare`|Moves signup and recovery KDF, keypair, wrapping, and recovery-key reissue operations into Keeper. Password and RK24 inputs are request-only, and responses return only encrypted or public material.|
|0.0.25|`dek_unwrap_and_encrypt_with_aad`, `credential_http_request` (personal key source)|Extends the Credential Control Plane to personal scope. `dek_unwrap_and_encrypt_with_aad` is the personal-scope sibling of `group_encrypt_with_aad`: it unwraps the device-wrapped personal DEK and seals under it while binding the same canonical AAD shape (`account_id` replaces `org_id`), so a personal sealed credential payload carries the identical swap guard. `credential_http_request` takes either a `group_handle` or an `encrypted_dek_b64`, exactly one. Only the key source branches (`withCredentialDEK`); all safeguards stay in one implementation.|
|0.0.26|`credential_http_request` local personal key source|Persists the validated device-wrapped personal DEK in the Keeper Keychain during signup, login, rotation, and personal credential sealing. `credential_http_request` adds `use_local_personal_dek=true` as an exclusive key source, allowing MCP to execute personal credentials without receiving DEK material. Device identity reset deletes the new slot.|
|0.0.28|`credential_exec_request`|Adds the second decrypt-to-tool sink: the credential is placed in the environment of one local child process instead of an outbound HTTPS request. Everything the two sinks share runs the same code (`withCredentialDEK`, the AAD binding, `verifyCredentialPolicy`, `resolveSecretPlaceholders`, `maskSecrets`); only the destination is new. What changes structurally is what the signature binds. An HTTP policy pins a network target and `allowed_hosts` exact-match keeps the credential from going elsewhere; exec has no counterpart, because a child that has read the environment can open any socket it likes. So the policy carries the command instead — `exec_executable`, `exec_argv` (argv[0] is the executable), `exec_cwd`, `env_template` — and the canonical policy string appends that block **only when `env_template` is non-empty**, after the equally conditional `query_template` slot. A policy injects into exactly one place, so the two blocks are never both present, and every header / cookie / query policy signs the exact bytes it did in 0.0.27: an older Keeper keeps verifying a newer server's HTTP policies, and there is no lockstep window this time. Every part of that block is length-prefixed as `<byte length>:<value>`: `argv` joins its elements with `,`, and `exec_executable` / `exec_cwd` carry the same prefix on their own — a POSIX path may legally contain a pipe, and without the prefix a crafted path could absorb the following separator and make two distinct commands canonicalize to the same bytes. So the exec block reads `|<len>:<executable>|<argv canonical>|<len>:<cwd>|<env canonical>`. ariadne's `credential/sign.go` carries the byte-identical functions and both repos assert the same literal for a shared fixture. Safeguards, against the HTTP sink's numbering: (1) executable / argv / cwd / env_template must equal the verified policy or no process starts — checked in `Validate` before the payload is opened and again in the handler after the signature verifies; (2) SSRF blocking has **no counterpart** and that is recorded, not mitigated; (3) no shell — the `exec.Cmd` is built with `Path` set to the absolute executable so os/exec performs no PATH lookup, and no request field is ever parsed as a shell string; (4) `Setpgid` plus a process-group SIGKILL on timeout, so a grandchild the child left sleeping dies with it; (5) 1 MiB per stream with `truncated`; (6) a 60s Keeper-owned timeout the caller cannot widen (the policy signature does not cover resource limits); (7) `maskSecrets` over stdout and stderr; (8) the decrypted payload zeroized, the assembled environment strings dropped by reference (Go strings, the same limit as `wipeSecretStrings`); (9) the child's environment is built from a fixed allowlist rather than inherited, so the caller's `DRAGPASS_API_TOKEN` cannot reach it. The secret goes to the environment and never to argv, deliberately: `/proc/<pid>/cmdline` is world-readable and `/proc/<pid>/environ` is not — argv injection is excluded from the design, not deferred. `exit_code` is data: a command that exits non-zero returns a successful response carrying that code, the way an HTTP 401 does; only a timeout is special, reporting `timed_out` with `exit_code` -1. **Stable refusal contract:** every "the request is not the command the server signed" refusal returns `error_code` `validation_error` with a message ending in `does not match signed credential policy` — `executable: …`, `args: …`, `cwd: …`, `env_template: …` from `Validate`, and `request command does not match signed credential policy` / `env_template does not match signed credential policy` from the handler after the signature verifies. That pair (code + suffix) is what a caller keys on to report `exec_denied` rather than a generic request failure, exactly as `credential_http_request`'s `request target does not match signed execution target` is classified today; it is part of the action's contract and is not reworded without updating the callers that match it. None of the new field names match a raw-secret pattern, so the no-raw-secret guards pass with no new carve-out. **Known limitations:** nothing constrains where the child goes once it has read the environment — command-level `always_ask` approval is the entire mitigation, so a credential that must stay bound to one host should not be moved to `env`. Any process of the same uid can read the child's environment (`/proc/<pid>/environ`, `ps -E`), a grandchild that calls `setsid` escapes the process-group kill, the child's core dump is not controlled (a parent `Setrlimit` would bind the Keeper itself), and output redaction is best-effort against accidental echo rather than a defence against a hostile child. Unsupported on Windows: killing a process tree there needs a Job Object assigned before the child starts, and a timeout that kills only the direct child would leave a grandchild holding the credential — the action fails with `unsupported` rather than pretending to have a safeguard it does not.|
|0.0.29|`message_display_prepare`, `group_decrypt_with_aad_for_app_display`|Secure Message Overlay display path, and the first `TestNoRawSecretInResponseTypes` carve-out since 0.0.11. `group_decrypt_with_aad_for_app_display` returns `plaintext_b64` — the protocol's only plaintext-returning response, approved for exactly that one response type; `TestNoRawSecretInRequestTypes` is unchanged and every clipboard action still returns no plaintext. Four things keep the exception from widening into "the app can decrypt anything the org can". **(1) The AAD is Keeper-built.** Neither request carries `aad_b64`, a domain, or a canonical string; Keeper assembles `dragpass.message\|1\|<org_id>\|<group_id>\|<dek_version>\|<token_expires_at>` from fields it validated, so a drag token (no AAD) and a credential payload (credential canonical) fail the GCM tag here even with the right handle and the right named context. **(2) A server signature, not an action name.** The dispatcher does not distinguish app from MCP per action, so a new action name is not an authentication mechanism. `group_decrypt_with_aad_for_app_display` requires an RSA-PSS SHA-256 permit over the 14-item canonical above, verified under the pinned key of the named version; a missing version fails closed, and an MCP service token cannot obtain such a permit. Every field the signature covers must equal the request and the challenge Keeper remembers. **(3) A one-shot challenge this process minted.** `message_display_prepare` mints 32 CSPRNG bytes (unpadded Base64URL, 43 chars) and remembers the context plus `SHA256(IV ‖ ciphertext ‖ tag)` for 30 seconds, capped at 8 live entries per process (`MESSAGE_DISPLAY_BUSY` on a ninth, rather than evicting a reveal the caller does not own), dropped on handle close and with the process. The server signs a permit over a challenge without knowing whether a real Keeper minted it; that binding is checked here, and another Keeper process holds no such entry. Consumption is atomic and sits after verification and before the decrypt, so a bad signature cannot burn a pending reveal, a tag failure cannot be retried against the same authorization, and concurrent replays leave exactly one winner. **(4) Two clocks, one of them with no grace.** The permit window is `issued_at <= now + 5`, `now < expires_at`, `expires_at - issued_at == 30`; the message's own `token_expires_at` gets no skew at all and is re-checked immediately before the response so a late answer cannot display an expired message. Both requests decode strictly — unknown fields, duplicate JSON keys (nested `permit` included), missing fields, and payloads over 16 KiB are `MESSAGE_INVALID_INPUT` before anything is opened. The dispatcher's shared decoder uses `json.Unmarshal`, which keeps the last of a duplicate key; in a signature-bound request that means verifying one `dek_version` and decrypting under another, so these two actions decode through their own `strictDecodeJSON`. Five domain codes (`MESSAGE_INVALID_INPUT`, `MESSAGE_DISPLAY_BUSY`, `MESSAGE_DISPLAY_NOT_AUTHORIZED`, `MESSAGE_DECRYPT_FAILED`, `MESSAGE_EXPIRED`) ride in the existing `error_code` field and are shared verbatim with the server and the Extension. **Known limitations:** a permit proves user-session authorization, not OS process identity and not a human click — a stolen user JWT, app XSS, or a hostile OS is a different threat, and a revocation lands up to 30 seconds late. GCM tag verification is domain separation, not sender authentication: anyone holding the Group DEK can mint a valid message. And the plaintext reaching the browser is the accepted cost of the carve-out, not something Keeper can take back.|
|0.0.30|`conversation_decrypt_batch_for_app_display`|DragPass 1:1 chat reveal, and the second `TestNoRawSecretInResponseTypes` carve-out (after 0.0.29). `conversation_decrypt_batch_for_app_display` returns `plaintext_b64` as a `string[]` parallel to the request batch — approved for exactly that one response type (element type included); `TestNoRawSecretInRequestTypes` is unchanged and every clipboard action still returns no plaintext. It widens the 0.0.29 browser-display carve-out from one message to a conversation's worth, and the same four things keep the exception from widening into "the app can decrypt anything the org can". **(1) The AAD is Keeper-built.** The request carries no `aad_b64`, domain, or canonical string; Keeper assembles `dragpass.chat\|1\|<org_id>\|<conversation_id>\|<dek_version>` from the permit's fields, so a drag token (no AAD), a Secure Message (`dragpass.message\|...`), and a credential payload (credential canonical) fail the GCM tag here even with the right handle and the right named conversation. **(2) A server signature, not an action name.** The action requires an RSA-PSS SHA-256 conversation-read-permit over the 9-item canonical `dragpass.chat.read\|1\|account_id\|org_id\|conversation_id\|dek_version\|issued_at\|expires_at\|server_key_version`, verified under the pinned key of the named version; a missing version fails closed, and an MCP service token cannot obtain such a permit. The request's `org_id` / `conversation_id` / `dek_version` must equal the permit's. **(3) Possession, not a challenge.** Unlike the Secure Message reveal there is no per-message challenge and no prepare step: opening the group handle from a wrapped grant is itself the key-possession proof, so one permit opens every message of one conversation at one `dek_version` inside its TTL. **(4) A fixed window and an all-or-nothing batch.** The permit window is `issued_at <= now + 5`, `now < expires_at`, `expires_at - issued_at == 300`; if any message in the batch fails the tag / UTF-8 / AAD the whole batch is refused with no partial plaintext, since one conversation at one version is one key/AAD family. The request decodes strictly — unknown fields, duplicate JSON keys (nested `permit` included), missing fields, a request over 2 MiB, and a batch over 200 messages are `CHAT_INVALID_INPUT` before anything is opened, through the same `strictDecodeJSON` the message actions use. Three domain codes (`CHAT_INVALID_INPUT`, `CHAT_PERMIT_NOT_AUTHORIZED`, `CHAT_DECRYPT_FAILED`) ride in the existing `error_code` field. Plaintexts are zeroized after encoding and never logged. **Known limitations:** a permit proves user-session authorization, not OS process identity and not a human click, and it opens the whole conversation at that version for its TTL rather than one message at a time — the accepted-gap the read-permit takes on in exchange for scroll volume (it binds no message payload digest). GCM tag verification is domain separation, not sender authentication.|
|0.0.55 (untagged, first released in 0.0.57)|**wave 5a:** room roles in the GroupContext (`0xF0D1`); `mls_group_create` `roles`; `mls_commit_build` `set_roles`, `revoke_devices`, `org_removal_statements`, `leave_statements`, `device_revocations`; `mls_conversation_status` `authority`, `roles`, `roles_migratable`, `device_revoke_latch`; `mls_leave_request_sign`, `org_member_removal_sign`, `mls_device_revoke_sign`; permit canonical v5 (`pending_device_revocations`); new error codes `CHAT_MLS_STATEMENT_UNVERIFIED`, `CHAT_MLS_ROLES_UNSUPPORTED`. **wave 5b:** `mls_leaf_handover_sign`, `mls_commit_build` `replace.handover` and `user_initiated` on `replace`, `peer_key_safety_number`, `peer_key_pin_verify` `safety_number_b64`, `mls_conversation_status` `require_verified_peers` / `unverified_account_ids`, new error codes `CHAT_MLS_HANDOVER_INVALID`, `CHAT_MLS_PEER_UNVERIFIED`. `mls_conversation_status` `rekey_cause`; the permit watermark is judged only for this device's own chain; Commit authority rules; `commit_attestation`; `mls_commit_build` `rejoin`; `mls_rejoin_request_sign`; `mls_commit_abandon`; the fork ring; new error codes `CHAT_MLS_COMMIT_UNAUTHORIZED`, `CHAT_MLS_REJOIN_UNVERIFIED`|**Wave 5a (design Q3 phase 2, Q5 (b), Q13, Q27).** The Commit authority rules read the room roles from the group context and accept a Remove on the committer's own account, a paired Add, its role, or a signed statement carried in the Commit's authenticated data; the unsigned R3 is gone, and R3b, a leaf-only received Add and `user_initiated` as authority survive only for groups created without roles (`legacy_temporary`). New FFI entry points `dpmls_session_set_next_roles`, `dpmls_session_set_next_commit_aad`, `dpmls_group_authority`; `dpmls_session_set_next_commit_aad` is the only way a Commit build gets authenticated data (the replace build takes no data argument of its own) and refuses more than 1 MiB; new status `DPMLS_ERR_ROLES_UNSUPPORTED` −7; the collect pass's shape section gains the epoch, the roles before and after, and the authenticated data. Three new actions (wave 5a) and two (wave 5b): the registered count goes from 104 to 109, all off the MCP surface. The record gains `device_revoke_latch`, optional JSON, under the permit v5 argument. **Commit authority (design Q3 phase 1, Q4, Q6, Q16, Q20, Q23).** mls-rs runs with custom `MlsRules` whose `filter_proposals` admits only Adds and the Removes Go approved for the operation; the collect pass reports the committer and the removed and added leaves (the `dpmls_group_process_collect` framing gains a shape section; new FFI entry point `dpmls_session_approve_removals`, new status `DPMLS_ERR_UNAUTHORIZED` −6). Received Removes and local builds are held to R1–R3, R3b and R4i (see "Commit authority"); a refused received Commit is blocked (`unauthorized_commit`, a sync block) with `rekey_epoch` and `rekey_committer_*`, a refused build is `CHAT_MLS_COMMIT_UNAUTHORIZED`. `mls_commit_build` takes `user_initiated`, which an `add` needs. R3 and R3b are server-attested, R4i is the app's word, and a received Add stands on its leaf alone: **임시, 정책 미충족 (Q5, Q3)**. **Commit attestation** on handshake rows, taken by `mls_process` and `mls_commit_confirm`, evidence for R3b only. **Signed rejoin**: `mls_rejoin_request_sign` and `mls_commit_build` `rejoin`, one Commit, only for an account with a leaf in the tree; no unsigned rejoin, no pure-Add fallback. Those left the permit canonical at v4; wave 5a moves it to v5. **Lost race** answers what the winner did (`winner_added_account_ids`, `winner_removed_account_ids`). **Fork ring** of the last 64 confirmed epochs' Commit hashes; another Commit for a confirmed epoch latches `fork`. **`mls_commit_abandon`** drops a pending Commit that carries no app context, on confirmation. Two new actions: the registered count goes from 102 to 104, both permit-gated and off the MCP surface. The record gains `confirmed_commits`, the anchor `rekey_epoch` / `rekey_committer_*`, both optional JSON; a 0.0.54 Keeper that rewrites them drops them, which empties the fork ring and loses the latch detail (not the latch). **A device that joined after epoch 0 is no longer latched by another device's chain.** The record keeps this device's leaf and the epoch it entered it at; a watermark naming another leaf, or this leaf index before this device held it, is ignored instead of latching (`mls_join`) or being refused with `CHAT_STATE_NOT_AUTHORIZED` (every other action). A join judges the watermark only after entering the join epoch. See "Only this device's own chain is judged". `mls_conversation_status` gains `rekey_cause`. No latch that is already set is cleared. **Pins before state.** The verifier's pins and newest-declaration records are written once the MLS operation succeeds and before the group state (see "All or nothing" under MLS chat), closing the crash window in which a group state could be on disk ahead of the pin for a leaf in it. **A crashed join leaves no KeyPackage private key.** `mls_join` claims the pool entry for the conversation before the state write, the joined record names the KeyPackage, and every pool open deletes a claimed entry its record names. The pool entry gains an optional `claim` field, which a 0.0.54 Keeper reads as a malformed pool, as a 0.0.49 one read `leaf`. An entry a 0.0.54 crash left behind carries no claim and goes at its `not_after`. **A page re-read past the history ring no longer fails whole.** `mls_decrypt_batch_for_app_display` answers a seq already opened here whose copy was evicted as `items[].state: "history_unavailable"` instead of handing it to MLS and refusing the page with `CHAT_MLS_FAILED`. **MLS responses carry the Keeper's trust judgement.** `mls_group_create`, `mls_commit_build` (`add`, `replace`), `mls_commit_confirm` (`superseded`), `mls_process` and `mls_join` gain `leaf_trust`, and `mls_conversation_status` gains `member_trust` (see "Trust state in MLS responses"); an app no longer has to fill a missing pin in as `tofu`, and `changed` can reach it. **A message from before this device joined no longer fails the page.** One whose header claims an epoch before the join epoch is answered as `items[].state: "before_join"` instead of refusing the page with `CHAT_MLS_FAILED`, so an app that lost its own record of where it joined still reads the rest. **An outbox entry names its whole position.** `chat_state_read_outbox` gains `leaf_index` and `content_type`, so an app whose process died between `mls_encrypt` and the POST reposts the stored bytes without holding the plaintext; ariadne answers a repost of a stored position with the stored message. **A pending Commit keeps what the app needs to post it again.** `mls_group_create` and `mls_commit_build` take an optional `app_context_b64` (≤65536B), stored with the pending Commit and returned by `mls_conversation_status` as `pending_app_context_b64` until the verdict; the name the first build sealed is stored too and reported there as `pending_name_*`. An app that lost its own record of the Commit no longer leaves the conversation pending for good. A 0.0.54 Keeper refuses `app_context_b64` as an unknown field, so the app sends it only to 0.0.55 or later; a record written here keeps the two fields as optional JSON, which a 0.0.54 Keeper ignores and drops on its next write. **Kill harness.** `internal/keystore/killharness` builds this binary with `-tags "mls keeper_killseam"`, drives it over Native Messaging with permits signed by a test server key, parks it at a named point inside a chat-state transaction (`chatstate/crashpoint.go`: after the seal, after write 2, between the state file and the anchor, mid display batch, mid `mls_process`, mid `mls_commit_confirm`) and kills it with SIGKILL, then checks the restart for position reuse, duplicate apply and the latch a restored state directory requires; a second test runs two Keeper processes on one conversation lock. The seam exists only under the `keeper_killseam` tag, which no release build carries; no wire change. **Devices and trust (design Q1, Q2, Q8, Q9, Q10).** A takeover moves a seat only with the old device's `mls_leaf_handover_sign` approval, signed by its leaf key and carried in the replace Commit's authenticated data; every receiver checks it against the leaf its own tree holds ("Device succession"). An RK24-recovered identity is seated only by a person's `user_initiated` replace and only when its account key changed ("Account recovery seats a new identity"). The strict policy now governs chat: local Adds, Joins and sends are refused while an unverified account is involved, receiving is not ("Strict policy in chat"). `changed` has no forget exit. The pairwise safety number and its check in `peer_key_pin_verify`. **One evidence document.** The signed statements (wave 5a) and the leaf handovers (wave 5b) share one versioned authenticated-data layout, `{"v":1,"org_removals","leaves","device_revocations","handovers"}`, read by one strict decoder on both sides ("Commit evidence"). **App recovery and group DEK wraps (App-first stage 2).** `auth_recovery_prepare` and `generatekeypairwithrecoverywrap` stage the new keypair in new recovery pending slots instead of writing the active one; `savesessioncode` promotes only the keypair its session code opens with, under the keychain process lock, so a stale signup or recovery pending keypair is never promoted by an unrelated save (previously any signup pending keypair was). New actions `auth_recovery_abort` and `dek_rewrap_with_old_key_to_self`: the registered count goes from 111 to 113. Local RPC gains the recovery and group DEK routes listed under "Local App RPC", with a 512 KiB cap on the two wrap routes. `reset_device_identity` also clears the recovery pending slots.|
|0.0.56 (untagged, first released in 0.0.57)|chat runtime lease `epoch` (claim request and answer, `X-DragPass-Chat-Runtime-Epoch` header), `chat_runtime_revoked`; `reset_device_identity` gated; chat write signing fenced; `archive_unwrap_and_rewrap` `owner_account_id` / `recipient_account_id` / `rotation_statements`; `archive_quorum_combine_and_rewrap` `owner_account_id` / `recipients[]`|**Logout and reset win over the App (design Q1, Q2).** The chat runtime lease carries an epoch the App presents on every gated call and on every chat write it asks Keeper to sign; an Extension `chat_state_purge` or `reset_device_identity` is never refused `chat_runtime_busy`, moves the epoch and drops the lease, and the old runtime is refused `chat_runtime_revoked` from then on (see "Chat runtime lease"). The epoch is persisted in the Keychain slot `chat-runtime-epoch`. **Pinned archive recipients on the App routes (design Q3).** A break-glass re-grant and a quorum combine name the member accounts and are judged by the peer key pins; the handoff, split and share rewrap targets are not pin-judged; their current authority checks are in the action table rows. The App requires 0.0.56 and `app_runtime.v1`. **Sign-in with a staged key (App-first stage 3, item f).** New actions `auth_login_pending_sign_alias` and `auth_login_pending_sign_challenge` and their Local RPC routes, for a device whose accepted signup or recovery lost its page before `savesessioncode`: the registered count goes from 113 to 115, off the MCP surface. New error code `password_invalid`. Neither writes; `savesessioncode` is still the only promotion. `auth_signup_prepare` refuses another input while a signup is staged (`signup_pending`) and answers the same input again without writing; new action `auth_signup_abort` and route `/v1/auth/signup/abort` (the registered count goes from 115 to 116, off the MCP surface); `auth_recovery_reissue_prepare` refuses a staged key with `account_key_staged`; `savesessioncode` reports `promoted`. `reset_device_identity` also clears the signup input record.|
|0.0.57|Remove `chat_state_reserve_send`, `chat_state_commit_outbox`, `chat_state_mark_received`, `dek_generate_and_wrap_dual`, `generatekeypairwithrecoverywrap`, `group_session_status`, `getsessioncode`; new `device_key_status`, `device_key_ensure`; deprecate `getdevicekey`, `savedevicekey`|**Seven actions removed; none had a production caller** in the Extension, the App, the App local RPC routes or `@dragpass/mcp`. The three chain-position actions were the pre-MLS send / receive path that `mls_encrypt` and the receive transaction replaced; `dek_generate_and_wrap_dual` and `generatekeypairwithrecoverywrap` were superseded by `auth_signup_prepare` and `auth_recovery_prepare`, which run the same steps in-process; `group_session_status` was a diagnostic; `getsessioncode` returned the plaintext session code and nothing read it. An old client that sends one gets `error_code: "unsupported"` with `unknown action: <name>` and the request id echoed, and nothing runs; a removed chat state action is no longer gated by the chat runtime lease, so it gets that answer rather than `chat_runtime_busy`. The registered action count goes from 117 to 110. **The deviceKey stays in Keeper.** New `device_key_status` (`{ present }`) and `device_key_ensure` (`{ created }`, generated inside Keeper under the keychain process lock) replace reading and writing the raw key from the extension; `auth_signup_prepare` creates its deviceKey through the same path. `getdevicekey` / `savedevicekey` are deprecated and kept for extensions that predate the two (see "Device key actions: removal plan"). Neither new action is on the MCP surface or the Local App RPC. The registered action count goes from 110 to 112.|
|0.0.58|Remove `mls_key_package_pool_sweep`, `mls_commit_abandon`; drop the `pool_sweep.v1` chat capability; drop readers for chat formats that only unreleased development builds wrote; remove `getdevicekey`, `savedevicekey`; remove `recipient_public_keys[]` from `dek_unwrap_and_rewrap_for_many` and `archive_quorum_combine_and_rewrap`; `mls_group_create` requires `roles`; groups without roles take no Commit (`legacy_temporary` removed, `authority: "roleless"`, `roles_migratable` removed, new error code `CHAT_MLS_ROOM_RECREATE_REQUIRED`); `device_id_ensure`, `account_binding_set`, `device_account_status`, `device_signout`; `reset_device_identity` clears `device_id` and `account_binding`; `personal_dek_adopt`; personal `dek_*` no longer store a supplied device-wrapped DEK; remove `group_decrypt_meta`, `group_encrypt_meta`, `dek_unwrap_and_decrypt_meta`, `dek_rewrap_with_old_key`; `sign_app_session_refresh` (`dp-app-refresh-v1`); `sign_request` signs only `dp-req-v1`; App-only chat actions refused to Native Messaging (new error code `chat_app_caller_required`); `mls_decrypt_batch_for_app_display` `items[].state` `sender_unavailable` and `unsupported`; prior-epoch messages from a departed sender open from the epoch archive (`DPMLSGS3`); remove `group_transcrypt_for_guest`|**Two actions removed.** `mls_key_package_pool_sweep` replaced KeyPackages built before the room roles extension and `mls_commit_abandon` dropped a pending Commit built before `app_context_b64` existed; both formats came and went between 0.0.35 and 0.0.56, which were never released (0.0.34 has no MLS, 0.0.57 is the first release with it). An old client that sends either gets `error_code: "unsupported"` with `unknown action: <name>`, and nothing runs; neither is gated by the chat runtime lease any more, and their `/v1/chat/*` routes are gone. `ping` no longer lists `pool_sweep.v1`. The registered action count goes from 112 to 110. **Only the current local formats read.** A sealed MLS state blob `DPMLSGS1` (refused, not misparsed), an MLS leaf key record of version `1` or `2`, a newest-declaration record of version `1`, an unversioned chat state anchor (read as unreadable, which latches `anchor_unreadable`), a pool entry without `leaf` (the pool reads as malformed) and the inferred opened-seq floor and own-leaf fallback for records without `opened_seqs` / `own_leaf` are gone. Data a 0.0.57 Keeper writes is unaffected. **A development machine that ran an unreleased 0.0.35–0.0.56 build** may hold such data and must reset its local chat state: `chat_state_purge` for the account (logout does it) and, for an unreadable leaf key, `reset_device_identity`. A stale version `1` newest-declaration record lives in the keychain under `mls-leaf-newest:<owner>:<account>` and is not removed by either; delete those entries by hand if a peer's verification keeps failing. **Pre-0.0.57 compatibility dropped.** The extension's minimum Keeper version is now 0.0.57, so the paths kept only for older extensions go. `getdevicekey` and `savedevicekey`, deprecated in 0.0.57, are removed: the raw deviceKey no longer crosses IPC in either direction, and `device_key_status` / `device_key_ensure` are the only device key reads and writes (`deletedevicekey` stays; the extension's account reset uses it). `dek_unwrap_and_rewrap_for_many` and `archive_quorum_combine_and_rewrap` accept only `recipients[]`; the flat, never-enforced `recipient_public_keys[]` is gone, and a request carrying only it decodes to no recipients and is `validation_error`. `archive_key_split` keeps `recipient_public_keys[]`, its only shape. A recipient without `account_id` stays pin-exempt (the org archive key, the self-rewrap), and `dek_rewrap_for_member` without account ids is unchanged. The URL-safe Base64 fallback in request validation is kept. The registered action count goes from 110 to 108. **Release order:** an extension older than the 0.0.57 floor still calls the removed actions and shape, so this Keeper ships only after that extension is in the stores. **Every group has roles.** `mls_group_create` without `roles` is `CHAT_STATE_INVALID_INPUT`, and `mls.Session.CreateGroup` takes the roles payload as a required argument. The `legacy_temporary` rules are gone from Go and Rust alike: a group whose context carries no roles takes no Commit from anyone (no creator-on-leaf-0 authority, no migration, no creator-only recovery seat). A build on one is refused with the new code `CHAT_MLS_ROOM_RECREATE_REQUIRED`, a received one is a sync block (`unauthorized_commit`), and `mls_conversation_status` reports `authority: "roleless"` instead of `legacy_temporary`. `roles_migratable` is removed from the status, and `dpmls_group_authority` no longer frames the trailing roles-supported byte. Only unreleased builds and an admin's create on an earlier client made such groups; their rooms must be recreated. Ship the extension that understands `roleless` and always sends roles before this Keeper. **One device id per machine and the account binding (App and Extension independence design §2.1, §2.2, §4.3).** New actions `device_id_ensure`, `account_binding_set`, `device_account_status`, `device_signout` and their Local RPC routes `/v1/device/id`, `/v1/account/binding`, `/v1/device/status`, `/v1/device/signout`, off the MCP surface; the registered count goes from 108 to 112. New non-secret keychain slots `device_id` (written once, under the keychain process lock, adopting an existing MLS leaf record's device id first) and `account_binding` (`{ v, account_id, alias, generation, signed_out }`). `device_signout` deletes only the device master and marks the binding signed out; the account key stays. `account_binding_set` with `renew: true` moves `generation` even for an identical record, so the Extension retries a sign-in the server refused once the App has signed in or recovered again; a request without it is idempotent, as before. `reset_device_identity` also clears both slots. Nothing changes for a client that does not call them: `X-Device-ID` stays the caller's, and the request-signing canonical is unchanged. **Server order:** no client may send the Keeper's device id from both the App and the Extension before ariadne keys refresh tokens by client kind (A1), or the two clients rotate each other's refresh token away. **Personal `dek_*` read the device master from the slot.** `dek_unwrap_and_encrypt`, `dek_unwrap_and_encrypt_with_aad`, `dek_unwrap_and_decrypt_meta`, `dek_unwrap_and_decrypt_to_clipboard` and `dek_rotate_to_new_password` take `encrypted_dek_b64` as optional: empty opens the device master in `personal_device_wrapped_dek` (`not_found` when there is none, as after `device_signout`), so the Extension need not keep its own copy. A request that sends one is unchanged. **Request signatures bind the Keeper device id.** Once `device_id` is stored, `sign_request` and `/v1/request-signature` sign only a `dp-req-v1` canonical whose device field equals it (`validation_error` otherwise; a malformed stored id is `storage_failure`). A client must send the id `device_id_ensure` answered as `X-Device-ID` from the moment any client on the machine has called it; a client still sending its own id gets every signature refused. **Archive keys are per org.** `archive_key_status`, `archive_key_rotate_begin`, `archive_key_rotate_commit`, `archive_key_rotate_abort`, `archive_unwrap_and_rewrap` and `archive_key_split` take an optional `org_id`, and the App routes pass it. Before, every org owned on one device shared one archive keypair and one rotation stage: beginning org B's rotation overwrote org A's stage while A's outcome was unknown (A's re-wrapped grants then had no private key), and committing either org replaced the key the other org's grants were wrapped to. With `org_id`, an org stages in `org_archive_*_staging:<org_id>` and commits to `org_archive_*:<org_id>`; the device-wide slots are read as the fallback (an org that never rotated on 0.0.58, a stage an older Keeper began) but are never overwritten or aborted by an org-scoped call. A device-wide stage is committed by the org that resumes it, guarded by the new `expected_fingerprint`. Responses carry `scope` (`"org"` / `"device"`) and status carries `staging_fingerprint`, so a client can tell a Keeper that ignored `org_id`. Requests without `org_id` behave as before. Accepted: the device-wide private key is kept after every org has rotated off it, since Keeper cannot tell which orgs still use it; `archive_key_generate` stays device-wide, so a new org still starts on the shared key until its first rotation. **`group_session_open` takes an optional `org_id`.** It stays on the handle; with `grant_context` it must equal the context's org. Native Messaging requests without it behave as before. **`rotate_device_key` reads the slot too.** An empty `device_wrapped_dek_b64` rotates the device master in `personal_device_wrapped_dek`, the same way the personal `dek_*` actions read it: no slot (none written yet, or removed by `device_signout`) is `not_found` and nothing changes; a slot value that is not Base64, is too short or does not open with the stored device key is `storage_failure` (Keeper's own state, not the request), and nothing changes. The rotated wrap goes back into the slot together with the new device key behind the existing recovery journal, as it already did for a supplied wrap, and the response still carries it. A caller that sends the current wrap is unaffected and keeps getting `validation_error` / `crypto_failure` for a bad one. An older Keeper answers the empty field with `validation_error`. **Adopting the Extension's device master copy is its own action.** Before this change the Extension moved its old `vault` copy into `personal_device_wrapped_dek` by sending it through `dek_unwrap_and_encrypt_with_aad`, which stored any supplied wrap, after checking `device_account_status` for an empty slot and no sign-out. The check and the write were separate calls, so a `device_signout` or an App login in between was undone or overwritten with the stale copy. `personal_dek_adopt` makes the check and the write one hold of the keychain process lock and writes only into an empty slot on a device that is not signed out, after the copy opens with the stored device key. `dek_unwrap_and_encrypt_with_aad` no longer writes a supplied wrap; no personal `dek_*` action does. Login (`dek_rotate_to_device_key`, `auth_login_*`) and signup (`savesessioncode` promoting the pending DEK) write the wrap they made themselves, as before, and `rotate_device_key` commits only over the wrap the slot already holds. A 0.0.58 development build before this change has no `personal_dek_adopt` (`unsupported`); an Extension then keeps its copy rather than reach for the removed side effect. The registered action count goes from 112 to 113. **Four caller-less actions removed.** `group_decrypt_meta` and `dek_unwrap_and_decrypt_meta` returned decrypted fields as JSON. They opened without AAD, the same seal drag tokens use, so any same-user process speaking Native Messaging could get the plaintext of any drag token it could reach a Group DEK or personal DEK for. That broke the rule that plaintext goes only to a Keeper-owned sink (clipboard, tool, process environment) or the server-permitted App display actions. `group_encrypt_meta` was their write half. `dek_rewrap_with_old_key` unwrapped a Group DEK with the recovered old key and wrapped it to a caller-supplied `new_public_key` with no pin check or binding to the active key; `dek_rewrap_with_old_key_to_self` replaced it and is what the App route `/v1/auth/recovery/rewrap-group-dek` calls. No DragPass client called any of the four. A caller gets `error_code: "unsupported"` with `unknown action: <name>`, and nothing runs. The registered action count goes from 113 to 109. **"Log out of all devices" marks only the binding.** New action `account_binding_signout` and its Local RPC route `/v1/account/binding/signout`, off the MCP surface: the binding becomes `signed_out` with the next `generation`, and the device master stays (unlike `device_signout`), so the Extension on the device that logged out of all devices stops signing itself in until the App signs in again there. Other devices learn of it from the server, which refuses their Extension's account-key sign-in until the App signs in on that device. A 0.0.58 development build before this change answers `unsupported` (Native Messaging) or 404 (Local RPC). The registered action count goes from 109 to 110. **A restore no longer clears a sign-out.** `account_binding_set` without `renew` leaves a `signed_out` binding as it is; before, it replaced it with `signed_out: false`, so an App restore that had read the account just before "log out of all devices" (or "sign out on this device") undid the mark and the Extension signed itself in again. Only `renew: true` (a sign-in, signup or recovery) clears it now. No DragPass client writes the binding after a sign-in without `renew`. **The App session refresh is signed (`dp-app-refresh-v1`).** New action `sign_app_session_refresh` and its Local RPC route `/v1/app-session-refresh-signature`, off the MCP surface; the registered action count goes from 110 to 111. Keeper builds the canonical from structured fields and the route takes the origin from the paired session. `sign_request` now signs only a ten-field `dp-req-v1` canonical even before a device id is stored, so it cannot be used to obtain a signature in another domain; every DragPass client already sends only that. **Chat actions are App-only.** Chat runs only in the App (independence P4), so every gated chat action except the two revocations, and `mls_room_name_open`, is refused to a Native Messaging frame (stdio, proxied, or a standalone host) with `chat_app_caller_required` before its handler runs, whether or not an App lease is live: `mls_group_create`, `mls_group_discard_unaccepted`, `mls_conversation_forget_removed`, `mls_commit_build`, `mls_commit_confirm`, `mls_process`, `mls_join`, `mls_encrypt`, `mls_mark_sent`, `mls_decrypt_batch_for_app_display`, `mls_room_name_open`, `chat_state_read_outbox`, `mls_leaf_declare`, `mls_leaf_promote`, `mls_leaf_abort`, `mls_key_package_generate`. Keeper knows the caller from the transport (the App reaches it only through an authenticated local RPC session), never from the request. `chat_state_purge` and `reset_device_identity` stay open to the Extension (logout and reset win), as do the ungated chat actions (`mls_conversation_status`, `mls_epoch_comparison`, `mls_room_name_seal`, the statement signers, `mls_leaf_status`, `mls_leaf_handover_sign`). A refused frame leaves no Extension activity, so it never keeps the App from claiming the lease. An Extension that still ran chat (before independence P4) gets the new code and fails closed. This restricts the call path only: it does not invalidate a permit issued before a logout, and it does not fence a response that arrives late; those stay with the logout-split design. **A removed sender no longer stalls a page.** `mls_decrypt_batch_for_app_display` answers a prior-epoch message whose sending leaf has since left the group as `sender_unavailable` instead of failing the batch. **And its message still opens.** Every applied Commit archives the state of the epoch it ends, and such a message is opened against the archive of its own epoch, its sender named from that epoch's tree; `sender_unavailable` remains for an epoch with no archive and a message numbered after the Commit that ended its epoch. A `shown` item's `epoch` is now the message's own epoch. **A message that is not text no longer stalls a page.** It is answered as `unsupported` under its sender instead of refusing the batch. **Release order:** an App that does not accept `unsupported` refuses a page that holds one, so the App ships with or before this Keeper. **RK24 re-issue key proof.** `auth_recovery_reissue_prepare` answers `key_proof_signature` and refuses with the new error code `account_key_rotation_pending` while a rotation's pending key is stored; an ariadne that requires the proof refuses an RK24 that wraps a key other than the account's current one. **Audit-only Group DEK versions.** `grant_context` on every grant unwrap (`group_session_open`, `group_dek_generate_and_open`, the five rewrap actions); an `audit_only_v1` context wraps and opens under the RSA-OAEP label `dragpass.group-dek|1|policy=audit_only_v1|org=…|group=…|v=…` and rewraps keep it. A handle opened that way refuses `group_encrypt` and `group_decrypt_to_clipboard` (`GROUP_POLICY_AUDIT_ONLY`) and serves the new `group_encrypt_audit` and `group_decrypt_audit_to_clipboard`, which build the AAD and the per-token key (HKDF over the shuffle table) themselves and consume a server-signed table receipt or decrypt permit once per process; its `account_id` must match the device's `account_binding` (`AUDIT_ACCOUNT_MISMATCH`, `AUDIT_ACCOUNT_UNBOUND`). `group_encrypt_with_aad` and the credential sinks refuse AADs in the `dragpass.drag.` and `dragpass.message` domains; the App's `/v1/message/seal` route moves to the new App-only `message_seal`. `ping` adds `group_capabilities: ["audit_only_v1", "decrypt_only_v1"]`. **Decrypt-only versions:** a `decrypt_only_v1` context wraps and opens under `dragpass.group-dek|1|policy=decrypt_only_v1|org=…|group=…|v=…`; a handle opened from it refuses `group_encrypt`, `group_encrypt_with_aad` and `message_seal` with the new code `GROUP_POLICY_DECRYPT_ONLY` and keeps decrypting; `dek_unwrap_and_rewrap_for_many` (and `/v1/group-dek/rewrap-for-many`) takes `narrow_to_decrypt_only` to rewrap a legacy grant as decrypt-only, which the audit switch uses to retire legacy versions; no new action. An older Keeper cannot open an audit-only or decrypt-only grant (fail closed). Rotation does not reach back: earlier versions and their grants keep working. The registered action count goes from 111 to 114. **Organization emergency recovery code:** new App-only action `org_emergency_seed_derive` and route `/v1/auth/org-emergency/seed`, which derive the seed of the code an org owner registers for an IP allowlist emergency release and store nothing (the registered count goes from 114 to 115, off the MCP surface). **Release order:** ariadne (which declares the policy and signs receipts and permits) first, then this Keeper, then the Extension and App that send `grant_context`; an org should not turn audit mode on until its members run this Keeper. **The external share is removed.** `group_transcrypt_for_guest` (since 0.0.3) is removed with the product's non-member external share; a caller gets `error_code: "unsupported"` with `unknown action: group_transcrypt_for_guest`, and nothing runs. The App and the Extension no longer call it, so an Extension that still offers the external share must be out of the stores before this Keeper ships. The registered action count goes from 115 to 114.|
|0.0.60|Remove `account_archive_key_status`; `peer_key_pin_get` / `peer_key_pin_list` add `key_transparency_verified`; with a Key Transparency trust file, the wrap actions and `peer_key_chain_evaluate` require a log proof for a pinned key that has none; the actions only App routes call are App-only (`chat_app_caller_required` on Native Messaging); New `group_encrypt_bound`, `group_decrypt_bound_to_clipboard`, `dek_unwrap_and_encrypt_bound`, `dek_unwrap_and_decrypt_bound_to_clipboard`; `group_encrypt`, `group_decrypt_to_clipboard`, `dek_unwrap_and_encrypt`, `dek_unwrap_and_decrypt_to_clipboard` refused with `TOKEN_LEGACY_REFUSED`; the audit actions take `token_expiry` and use the bound AAD; new `TOKEN_*` error codes (registered action count 118, "Bound drag tokens"). New `credential_execution_prepare`; `credential_http_request` and `credential_exec_request` require signed policy version 3; new error codes `credential_nonce_invalid`, `credential_outcome_unknown`; chat runtime claim answers `lease_id` and release takes it (a release without it releases nothing); `archive_key_generate` takes an optional `org_id` (org-scoped first key, lv96); `archive_session_begin` / `archive_session_end` require `org_id` (lv90); new `archive_session_legacy_discard`, `archive_reconfigure_stage`, error codes `archive_session_legacy_slot_present`, `archive_reconfiguration_pending` (lv90); new `archive_session_set_expiry` (`org_id`, `fingerprint`, `expires_at`), `archive_session_begin` answers `expires_at`, `archive_session_end` takes an optional `fingerprint`, new error codes `archive_session_expired`, `archive_session_expiry_unknown` (lv100 F1); `archive_session_begin` takes an optional `begin_id` and answers `begun_at` and `replayed`, `archive_session_end` requires `fingerprint`, new `archive_session_discard`, `archive_session_status`, error codes `archive_session_active`, `archive_session_changed` (lv90 K0 slot contract)|A pin from a Welcome tree, an org removal statement, a human comparison or an older Keeper no longer stands in for a log proof on the DEK wrap path (see "Pinned is not proven"). No client calls `account_archive_key_status`. The Extension wrapper went with the App and Extension split (dragpass #298) and the App never had one: it calls `account_archive_key_generate`, which already returns the existing key's metadata idempotently. The `/v1/archive/account_archive_key_status` route goes with it. **App-only actions.** 32 actions that only App Local RPC routes call are refused to a Native Messaging frame (stdio, proxied or standalone) before their handler: `account_binding_set`, `account_binding_signout`, `rotate_user_keypair_prepare`, `rotate_user_keypair_promote`, `dek_rotate_to_device_key`, `dek_rotate_to_new_password`, `savesessioncode`, `recovery_session_close`, `dek_rewrap_with_old_key_to_self`, `account_archive_key_generate`, `archive_key_status`, `archive_key_rotate_begin`, `archive_key_rotate_commit`, `archive_key_rotate_abort`, `archive_unwrap_and_rewrap`, `archive_key_split`, `archive_share_rewrap`, `archive_session_begin`, `archive_session_end`, `archive_quorum_combine_and_rewrap`, `mls_leaf_status`, `mls_leaf_handover_sign`, `mls_room_name_seal`, `mls_conversation_status`, `mls_epoch_comparison`, `mls_rejoin_request_sign`, `mls_leave_request_sign`, `mls_device_revoke_sign`, `peer_key_pin_list`, `peer_key_pin_verify`, `peer_key_safety_number`, `peer_key_chain_evaluate`. No Extension, MCP or `dragpass-run` code sends them, so a stdio or proxied caller can no longer use the wider request shapes the routes remove (an archive rewrap to any key, a member rewrap without account ids through the archive actions). Native Messaging keeps the actions the Extension, MCP and the Extension's E2E fixtures send, including `archive_key_generate`, `org_member_removal_sign`, `rotate_user_keypair_status` and `_abort`, and `peer_key_owner_reset` for the options page. `peer_key_pin_forget` is refused to Native Messaging in every build too, although no App route calls it: no client sends it, and forgetting a pin would let a changed key be taken as a first use (lv143). **Group DEK wraps are App-only.** `group_dek_generate_and_open`, `dek_rewrap_for_member` and `dek_unwrap_and_rewrap_for_many` are refused to a Native Messaging frame with `chat_app_caller_required`; a `keeper_e2e` build still serves them to the Extension's E2E organization fixtures. A wrap that names no account must target this Keeper's own active or staged key, and `group_dek_generate_and_open` wraps only to its own key (see "Group DEK rewrap targets"). An Extension that still rotates over Native Messaging gets the refusal; the App rotates instead. In the archive quorum combine and the archive member re-grant, the owner's own account with this Keeper's active key is judged as self and needs no pin or log proof. One signed credential policy runs at most once, through the nonce map that minted its execution nonce, and the HTTP sink enforces the signed query bytes and body digest. Target hosts compare as hostname plus effective port (443 when omitted); before, the port was dropped and a policy for `host` accepted `host:8443`. A version 1 policy is refused outright; an ariadne that signs version 1 and a Keeper that verifies version 3 do not interoperate, which is the intended fail-closed direction. The MCP callable set grows to six actions; the registered action count is 113. **Org-scoped first archive key (lv96).** `archive_key_generate` takes an optional `org_id` and then generates or returns the org's own key in `org_archive_*:<org_id>` with `scope: "org"`, leaving every other slot alone; a failed write leaves no half-written key. A request without `org_id` is unchanged. The App sends `org_id` when it creates or enables an org archive key, so a new org's key is one `archive_key_split` accepts; an org that started on the device-wide key still needs an org-scoped rotation first. **Per-organization recovery session (lv90 K0).** `archive_session_begin`, `archive_session_set_expiry` and `archive_session_end` require `org_id` and use `org_archive_session_private_key:<org_id>`; a call without it is `validation_error`, so an App that does not send `org_id` cannot open a session. The device-wide session slot is never read as a session key, moved or deleted automatically: begin refuses with `archive_session_legacy_slot_present` while it exists, and the new App-only action `archive_session_legacy_discard` (route `/v1/archive/archive_session_legacy_discard`) refuses to delete a present slot because its original owner cannot be verified. **Reconfiguration stage (lv90 K1).** New App-only action `archive_reconfigure_stage` and route `/v1/archive/archive_reconfigure_stage` (with `archive_session_legacy_discard`, the registered count goes from 140 to 142, and to 143 with `archive_session_set_expiry`, off the MCP surface) and error code `archive_reconfiguration_pending`; `archive_key_generate` with `org_id` refuses while the org has a reconfiguration journal or staged key. **Recovery-session key expiry (lv100 F1) on the per-organization slot.** Each organization's session slot carries an expiry (begin + 30 minutes, only moved earlier by the server's `expires_at` through the new App-only `archive_session_set_expiry` with `org_id`); `archive_session_begin` answers `expires_at`; `archive_session_end` takes an optional `fingerprint`; an expired slot is refused and deleted at use and at process start, the startup sweep reaching every slot through the session index `org_archive_session_index`; a slot without a trusted expiry is refused and kept (see "Recovery-session key expiry"); new error codes `archive_session_expired`, `archive_session_expiry_unknown`. A Keeper before this version answers HTTP 400 to `archive_session_end` with `fingerprint` or `org_id` and 404 to `/v1/archive/archive_session_set_expiry`. **Session slot contract (lv90 K0).** The slot record uses `dragpass-archive-session-v3` with owner identity, `begun_at`, the public key fingerprint and `begin_id`; a per-organization record of a development build before it (`dragpass-archive-session-v1`, no header) is `unowned` and is never converted or deleted automatically. `archive_session_begin` never replaces a live session or an untrusted slot (`archive_session_active`); a resend with the live session's `begin_id` is answered with that session (`replayed: true`, nothing written), matched on the owner, binding generation, account key, organization and `begin_id`. Begin decides under the lock before it generates a key and again before it writes. `archive_session_set_expiry` compares the fingerprint before the expiry rule, so another key's fingerprint changes nothing. `archive_session_end` requires `fingerprint`; the request without one, which ended whatever the slot held, is `validation_error`. New App-only `archive_session_discard` (route `/v1/archive/archive_session_discard`) deletes the named key after the user confirmed, refusing with `archive_session_changed` when the slot holds another key; new App-only `archive_session_status` (route `/v1/archive/archive_session_status`) reports the slot and writes nothing. The startup sweep also runs every minute while the process runs; sweeps delete only trusted expired slots. The registered action count goes from 143 to 145, both off the MCP surface. A slot is deleted all or reported (`storage_failure` when the private or public half cannot be deleted; nothing else touched when the private half fails); an action that cannot take the keychain process lock answers `storage_failure`; a v2 record with inconsistent times or non-canonical numbers is not trusted; session fingerprints must be lowercase hex; a slot with unverifiable ownership is preserved, including on confirmed discard. A Keeper before this version answers HTTP 400 to `archive_session_begin` with `begin_id` and 404 to the two new routes.|
|0.0.61|`refresh_server_keys` takes `root_public_key_fingerprint` (required with a built-in root) and `key_set` (format `dragpass-server-key-set-v2`) instead of `keys`, and answers `sequence`; `getserverpubkey` returns the key version 0 resolves to; new App route `/v1/server-keys/refresh` runs `refresh_server_keys` (no new action; the registered action count is unchanged)|**Root-signed server key set (lv177).** `refresh_server_keys` installs only a whole server key set signed by the root key, checked in the order under "Server key distribution": shape, root fingerprint, root signature, then under the keychain process lock the sequence against the installed set and version-to-key immutability. Every server signature check and `getserverpubkey` resolve the key through the installed set: a version the set does not name is `server public key version not found`, and a named key is usable only inside its validity window (5 min skew). Before any set is installed, `0`, omitted and `1` use the v1 slot seeded from the built-in key. The legacy `server_public_key_active_version` account is neither read nor written. **Requests whose caller left (lv173).** An App request or a proxied Native Messaging frame whose client closed the connection, or whose write deadline passed, before it was admitted is not run and changes no state; the refusal is the generic `internal_error`, which the caller does not receive. No wire, header, status or error code change; see "Requests whose caller left" for the known gaps. **App server key refresh route (lv172).** The App can install the root-signed server key set without the Extension (see "Server key refresh route"). **Proxied frame wait (lv180).** A proxy host times each frame's wait from when it read the frame (see "Local App RPC and the shared owner").|
|0.0.62|Optional top-level envelope fields `deadline_unix_ms` and `background` and the `ping` field `binary_replaced` (no new action; the registered action count is unchanged)|**Caller deadline (lv193).** A Native Messaging frame admitted at or after its sender's `deadline_unix_ms` is refused with the caller-gone answer on the owner stdio loop and the proxied route, and a proxy host does not forward it (see "Caller deadline"). Frames without the field, or with an unusable value, are unchanged. Keepers up to 0.0.61 ignore the field at the top level. **Keyring unlock on Linux (lv175).** The unlock prompt is waited for only before the request lock, for at most the request's remaining deadline minus 1 s (30 s for stdio without a deadline); a request whose keyring stayed locked answers the new code `keyring_locked` without running (lv197), `ping` and `group_session_close` skip the wait, and a frame marked with the new optional envelope field `background: true` is answered at once without a prompt; keyring calls under Keeper's locks never prompt; Keeper never dismisses the prompt; background sweeps never prompt (see "Keyring unlock on Linux"). **Request key reads (lv202).** `sign_request`, `sign_app_session_refresh`, `request_key_generate`, `request_key_status` and `rotate_request_key_prepare` answer `storage_failure` for a request key item they read and could not, where they answered `not_found`, signed or staged a rotation with an empty key id, answered `has_active: false` or created a new key over it; `not_found` and `has_active: false` now mean only an absent key. A client older than this reads `storage_failure` from `sign_request` as it read `not_found`. (lv205) `rotate_request_key_promote` answers `storage_failure` for a pending private key it could not read, where it answered `validation_error`; `rotate_request_key_abort` discards a pending key it cannot read, where it left it and answered by what it could read; `request_key_binding` answers `not_found` when no request key is stored, where it answered `storage_failure`. **A replaced binary is reported (lv220).** `ping` answers `binary_replaced: true` when the file the process was started from is no longer the one at its path; a host on its own file does not send the field. An Extension that reads it drops its port so that the new binary starts; one that does not is unaffected. **Rest after a cancelled unlock prompt (lv224).** On Linux, for 3 s after the user cancelled the keyring's unlock prompt, a request that finds the login collection locked is answered `keyring_locked` without a new prompt (see "Keyring unlock on Linux"). No wire change.|
|after 0.0.62 (unreleased)|Remove `generatekeypair`, `signalias`. `auth_signup_prepare`, `rotate_user_keypair_prepare` and `auth_recovery_prepare` answer the encryption key, its signature and its label. `dek_rewrap_for_member`, `dek_unwrap_and_rewrap_for_many`, `archive_unwrap_and_rewrap` and `archive_quorum_combine_and_rewrap` require a peer's encryption key and statement signature. `peer_key_chain_evaluate` takes them optionally and answers `encryption_key_fingerprint`. The session code and Group DEK grants open with the encryption key. The plaintext of `recovery_wrapped_keeper` is the v2 bundle|**An account has a signing key and an encryption key (lv289).** See "An account's two keys". No key of an account made before is read: such an account is created again.|
|after 0.0.62 (unreleased)|The wraps, `archive_unwrap_and_rewrap`, `archive_quorum_combine_and_rewrap` and `peer_key_chain_evaluate` take `encryption_key_evidence`; `peer_key_pin_get` and `peer_key_pin_list` add `encryption_key_transparency_verified`; `key_transparency_monitor` takes `account_encryption_key` events|**The log records an account's encryption key (lv290).** A second encryption key under a pinned signing key is refused. See "An account's two keys" and "The encryption key's log proof".|
|0.0.54|Remove `conversation_decrypt_batch_for_app_display`|**Chat v1 removed.** The v1 chat reveal (1:1 and named group rooms, `dragpass.chat.read` / `dragpass.room.read` permits, `dragpass.chat\|1\|...` / `dragpass.room\|1\|...` AADs, `payload_kind`) and its error codes `CHAT_INVALID_INPUT`, `CHAT_PERMIT_NOT_AUTHORIZED` and `CHAT_DECRYPT_FAILED` are gone from the dispatcher, proto and handlers. Chat v2 (`mls_*`, `chat_state_*`) is unchanged on the wire: `mls_decrypt_batch_for_app_display` and `mls_room_name_open` answer with the same JSON, now declared as `MLSDisplayResponseData` instead of the v1 type they shared, and the second `TestNoRawSecretInResponseTypes` carve-out is keyed by that name. Registered count 103 → 102.|
|0.0.53|New `mls_conversation_forget_removed`|**Forgetting a removed group.** `mls_conversation_forget_removed` drops the group state, the pending Commit and both latches of a conversation whose last applied Commit removed this device, keeping the sealed history and the confirmed epoch, so an old device the user switches back to after a takeover (Bob → Bob2 → Bob) can join the new Welcome and send. Without it the stored leaf-replacement latch waits for Bob2's key forever (see "Switching back after a takeover"). The record gains `removed_from_group`, set by `mls_process` and `mls_commit_confirm` when a Commit removes this device and cleared by a join or a create; `SchemaVersion` is not raised, because a Keeper that drops the field only refuses the forget. `mls_conversation_status` reports it as `removed_from_group`, read-only, so the app can keep "forget before join" across a restart. Every other state is `CHAT_STATE_CONFLICT`. Registered count 102 → 103. **An own message `mls_mark_sent` never reached is bound by the display batch.** When `mls_decrypt_batch_for_app_display` meets a message of this device whose ciphertext is byte for byte an outbox entry with an unbound sent copy, it binds the copy to that seq inside the batch's single write and shows it from history, instead of `own_without_local_copy` forever; a later `mls_mark_sent` of the same pair answers `bound: false` (see "A device reads its own messages"). **Linux release packaging (from #83).** The Linux release binaries are now cgo-linked: they carry the MLS library, and the real `golang.design/x/clipboard` X11 backend replaces its nocgo stub. They are built on ubuntu:20.04 and need **glibc 2.31 or newer** (Ubuntu 20.04, Debian 11, or later) plus `libgcc_s` for the Rust unwinder; the `.deb` declares `libc6 (>= 2.31), libgcc-s1`. libX11 is not a load-time dependency (no `NEEDED` entry, checked by `scripts/check-glibc-baseline.sh`), so a machine without X11 still installs and runs Keeper. **Linux clipboard opens the runtime soname.** The vendored clipboard called `dlopen("libX11.so")`, a name only `libx11-dev` provides on Debian and Ubuntu; the runtime package `libx11-6` ships only `libX11.so.6`, so decrypt-to-clipboard failed on an ordinary desktop. The vendored v0.7.1 is patched locally to try `libX11.so.6` first and `libX11.so` second (a guard test fails if re-vendoring drops the patch). Upstream v0.8.0 and later remove the libX11 dependency by rewriting the Linux backend in pure Go with a Wayland backend beside it; that is not taken here because it changes all three platform backends and makes a Wayland session succeed where this release still fails it explicitly. A Wayland session without XWayland, and no display at all, still get the unavailable clipboard fallback.|
|0.0.52|New `mls_mark_sent`, `mls_group_discard_unaccepted`, `mls_room_name_seal`, `mls_room_name_open`; `mls_encrypt` seals a local copy; `mls_decrypt_batch_for_app_display` `items[].state`; `mls_group_create` / `mls_commit_build` `room_name_plaintext_b64` → `name_*`|**A device reads its own sent messages.** `mls_encrypt` seals the plaintext into the local history in the same write as the outbox entry, keyed by `client_message_id`; the new `mls_mark_sent` binds it to the server's seq, idempotently, refusing a seq bound to another entry. A display batch answers the device's own bound messages from history with itself as the sender, and reports one without a copy as `state: "own_without_local_copy"` instead of failing the batch: the only exception to all or nothing. New FFI status `DPMLS_ERR_FROM_SELF` (-5) for mls-rs `CantProcessMessageFromSelf`. **A lost DM create can be dropped**: new `mls_group_discard_unaccepted` removes this device's own create that was never accepted (pending create at epoch 0 → 1, never confirmed, named by `client_commit_id`), idempotently, and is refused in every other state; the device then joins the winner's group from its Welcome. **v2 room names**: new `mls_room_name_seal` / `mls_room_name_open` seal and open a room name under the confirmed epoch's MLS exporter (`"dragpass room name"`, context `conversation_id`, 32 bytes; AES-256-GCM; AAD `dragpass.room.name\|1\|<conversation_id>\|<epoch>`), and `mls_group_create` / `mls_commit_build` take an optional `room_name_plaintext_b64` that is resealed for the new epoch from the pending Commit before the CAS and returned as `name_epoch` / `name_iv_b64` / `name_ciphertext_b64`. Only the confirmed epoch's name opens. `mls_room_name_open` rides the existing display carve-out. New FFI entry points `dpmls_group_export_secret` and `dpmls_group_export_pending_secret`. Accepted gap: the server cannot tell a reseal from a rename. Registered count 98 → 102.|
|0.0.51|`chat_state_*` / `mls_*` permit canonical: fourteen items at schema `4`; `mls_leaf_declare` `rotate` without a local leaf; `mls_commit_build` `replace`; `mls_conversation_status` `leaf_replacement_latch`; new error code `CHAT_MLS_LEAF_REPLACEMENT_PENDING`|The Keeper half of device takeover (design M4.4). **No new action** — the registered count stays 98. **Takeover rotate**: a device with no local leaf may declare `rotate`, which mints into pending and is promoted exactly as a normal rotate; the authority is the account-key signature, as for every declaration. **Permit v4**: `pending_leaf_replacements` `[{ account_id, new_signature_key_fp }]` enters the signature after the removal list, strictly validated and never repaired; v3 permits are refused. **Leaf-replacement latch**: S-1's rules with a key-aware exit, judged in send, receive, Commit build and Commit settlement, stored next to the removal latch; sends are refused with `CHAT_MLS_LEAF_REPLACEMENT_PENDING` until the confirmed roster holds only the named key for the account, or none of it. **`replace` Commit**: removes the account's other leaves and adds the new device's KeyPackage in one Commit, refusing any KeyPackage whose leaf key is not the one the permit names (`CHAT_MLS_LEAF_UNTRUSTED`). New FFI entry point `dpmls_group_commit_replace_members`; the collect pass of a Commit that removes this device now also reports the leaves it adds, so the old device can process the replace and see `removed`. A server that omits the list is not detected, as with S-1.|
|0.0.50|`mls_leaf_promote`, `mls_key_package_generate`, `mls_join`, `mls_decrypt_batch_for_app_display`; new error code `CHAT_MLS_WELCOME_UNUSABLE`|**No new action** — the registered count stays 98. **A promote drops the previous leaf's KeyPackage pool**: pool entries now record the fingerprint of the leaf they were minted under, and `mls_leaf_promote` deletes every entry not of the promoted leaf (an entry written before 0.0.50 records none and goes on the first promote) before it writes the active slot, under the same leaf lock that serializes it with `mls_key_package_generate`. The server stops serving the superseded leaf's KeyPackages, so both sides agree; a Welcome already addressed to one of them is `CHAT_MLS_WELCOME_UNUSABLE` (it was `CHAT_MLS_FAILED`), which the extension shows as "ask to be invited again". `mls_join` also refuses a pool entry that records another leaf than the active one, with the same code, keeping the entry; an unlabelled entry is still joinable. **A latched conversation stays readable**: under `NeedsRekey`, a display batch made only of local-history hits is answered from the sealed history; anything that touches MLS is still `CHAT_STATE_REKEY_REQUIRED`, and a mixed batch is refused whole. `mls_establish_epoch` is dropped from the plan: the recovery from a rewind latch is a new conversation.|
|0.0.49|`mls_group_create`, `mls_commit_build`, `mls_commit_confirm`, `mls_process`, `mls_join`, `mls_encrypt`, `mls_decrypt_batch_for_app_display`, `mls_conversation_status`; `conversation_decrypt_batch_for_app_display`'s response type gains `items`|The MLS chat v2 operations become Native Messaging actions: eight new actions, the registered count goes from 90 to 98, and every one is gated on the chat-state permit v3 and kept off the MCP surface. Each is one chatstate transaction and a refusal persists nothing. **One carve-out, not three (M6.3)**: the v2 reveal returns the v1 reveal's response type with metadata `items`; the only new raw-secret entry is the encrypt-direction `MLSEncryptRequest.plaintext_b64`. **P3 propagation**: `update_self` moves a group onto the device's active leaf key with mls-rs 0.56's `set_new_signing_identity` + `set_leaf_node_extensions`, and the Rust gate now accepts a changed signature key for the same identity only when that successor is approved for the operation; receivers verify it as an entering leaf. New FFI entry point `dpmls_group_id`, so a join refuses a Welcome for another conversation's group. The chat history record now carries the sender's credential, bound into its AAD. `mls_establish_epoch` is **not** added: the merged code has no safe primitive for it (see the MLS chat section).|
|0.0.48|No new action; newest-declaration record version `2`|P3, the Keeper half. A leaf already in a Welcome's tree whose declaration is older than the newest this owner has accepted for its account (older `not_before`, or the same `not_before` and a different key) was accepted with the binding checks alone, so a server could hand a device a Welcome whose tree holds a superseded declaration. It is now refused with `CHAT_MLS_LEAF_UNTRUSTED` once `G` = 604800 s (7 days, `MLSLeafTreeGraceSeconds`, a starting value) has passed since this owner first accepted the newer declaration; within `G` it is accepted, so the rotating device has time to replace its leaf in its existing groups with an Update Commit (extension wiring, later). All or nothing like every §5.3 refusal. Tree leaves still never advance the record, and expiry still does not apply to them. The record `mls-leaf-newest:<owner>:<account>` gains `first_seen_at` (Keeper clock, set when the record moves to a new declaration, unchanged when the same one is seen again) at version `2`; a version `1` record is read as first seen now, which starts the clock instead of locking anything out, and the value is written back on success. Entering-leaf rules unchanged. **No new action** — the registered action count stays 90. No Rust change, no new dependency. Remaining gap: the grace window itself, and a device that never saw the newer declaration.|
|0.0.47|`mls_key_package_generate` returns `leaf_signature_key_fingerprint`|Fixes an externally reported race. `mls_key_package_generate` read the active leaf slot, then read it again to build the MLS session, with no lock across either read or the pool write, so a `mls_leaf_promote` in another process could land in between and the KeyPackages were built for a leaf that was no longer active; the server, which cannot parse a KeyPackage, filed them under the new declaration. Now the slot is read once, by `mls.NewDeviceSession`, which returns the leaf it built the session from, and the read, the generation and the pool write all run under the personal key bundle lock. The response gains `leaf_signature_key_fingerprint`, the fingerprint of that leaf, for the upload to carry; ariadne refuses an upload whose fingerprint is not the live declaration's. A record whose declaration does not name its own key is now `storage_failure` here. **No new action** — the registered action count stays 90. Additive response field; no Rust change, no new dependency.|
|0.0.46|`chat_state_*` permit canonical: thirteen items at schema `3`; `CHAT_MLS_ROTATION_PENDING`|L3, the Keeper half of S-1 (design §6.4.1). **No new action** — the registered action count stays 90. The permit gains `pending_removal_account_ids` inside the signature, between the watermark and `issued_at`; v2 permits are refused. **Breaking wire change**, pinned by the same two golden literals here and in ariadne (#135). The conversation record gains a `removal_latch` set, absent in older records, which read as nothing latched; the record schema stays `2` because a Keeper old enough to drop the field on rewrite cannot verify a v3 permit and so cannot open the store at all. Latching, the send refusal, and unlatching only on the confirmed roster as described under the permit canonical above. The in-process Commit plan gains `RemoveAccountIDs`, which removes every leaf of each account and refuses an account with no leaf. Two new C entry points, `dpmls_group_roster` (the confirmed tree in the existing leaf framing) and `dpmls_group_commit_remove_members` (pending, like the Add), each new `unsafe` block with a `// SAFETY:` comment. No new dependency. **What S-1 still cannot guarantee**: a server that omits the list is not detected, because the client learns about the removal only from the server.|
|0.0.45|`mls_leaf_promote`, `mls_leaf_abort`, `mls_leaf_status`; `mls_leaf_declare` is two-phase; canonical v2|L1.1, the Keeper lifecycle fixes that have to land before any leaf action is wired to the extension. **Three new actions** — the registered action count goes from 87 to 90. Two defects an external review reproduced against 0.0.43/0.0.44 are fixed: two Keeper processes enrolling at once each minted a key and only the last was stored, and a rotate whose response was lost overwrote the active slot before the server accepted anything, so the retry minted yet another key and the Keeper ended on a key the server never held. Now the whole read → mint → sign → save section runs under the personal key bundle lock, and `mls_leaf_declare` writes a **pending** slot (`mls_leaf_signature_key_pending`) that `mls_leaf_promote` moves to active only when ariadne's signed `dragpass.mls.leaf.accepted\|1\|…` acceptance names exactly that entry; while it exists every declare returns it byte for byte. The declaration canonical is **v2** (`not_after` added, 30-day maximum window); v1 is refused and 0.0.43/0.0.44 records are never used again. Leaf verification refuses an entering leaf whose declaration has expired and leaves a Welcome's existing tree alone, so old groups stay joinable. Keyring record version `3`. `reset_device_identity` removes both slots. **L2.1** closes the two gaps that kept any KeyPackage from being joinable. `mls_key_package_generate` keeps each KeyPackage's private keys in a sealed per-owner pool in the chat state directory and a later process joins from it (group state written first, pool entry deleted second); `chat_state_purge` and `reset_device_identity` remove the pool. It is gated by the purpose-bound `dragpass.mls.keypackage.challenge\|1\|…` instead of a conversation-state permit, so a device with no conversation can make KeyPackages; it moves from the chat state registry to the identity one, the count stays 90. No KeyPackage outlives its declaration. The Rust session takes a lifetime cap and hands the private entry out instead of keeping it, through three changed or new C entry points (`dpmls_key_package`, `dpmls_session_install_key_package`, `dpmls_welcome_key_package_refs`), each new `unsafe` block with a `// SAFETY:` comment. No new dependency.|
|0.0.44|`mls_key_package_generate`; `mls_leaf_declare` stores the declaration|Leaf verification on every new MLS member, Keeper side (design §5.3–§5.5, §11 V3 A1–A5, §13 `CHAT_MLS_LEAF_UNTRUSTED`). **One new action** — the registered action count goes from 86 to 87. `mls_key_package_generate` produces single-use KeyPackages (no last-resort one) carrying the active leaf declaration in LeafNode extension `0xF0D0` (RFC 9420 private-use), at most 8192 bytes each for ariadne's `VARBINARY(8192)`, with an 89-day lifetime and its real `not_after` returned; permit-gated like the conversation-state actions and pinned off the MCP surface by a regression guard. `mls_leaf_declare` now stores the signed declaration next to the key (record version `2`, strictly decoded) in one write, so rotate replaces both. Groups this Keeper creates require the extension in `required_capabilities`. **Verification**: building an Add, applying a Commit and joining from a Welcome run §5.3 over every new leaf (the whole tree on a join) — pin state machine unchanged, `changed` stops everything, PSS signature, account/device/fingerprint match — plus a per-account newest-declaration record that refuses superseded declarations (older `not_before`, or equal with a different key) on entering leaves only — Adds and update-path replacements, never the leaves a Welcome's tree already holds, which get the binding checks alone so a group holding a rotated member's old leaf stays joinable. All or nothing, and pins / records are written only after the whole operation succeeded. Go verifies and a Rust `IdentityProvider` enforces exactly what Go verified, through a collect pass and an enforce pass; the enforce pass decides. The Add build now takes several KeyPackages in one Commit. No new `unsafe` kind; every new block carries a `// SAFETY:` comment. `TestNoRawSecretInResponseTypes` passes with no new carve-out — the response is public KeyPackages. **Not yet here, and needed before the pool is filled in production**: the KeyPackages' HPKE private keys (init key and leaf encryption key) live only in the session that produced them and are discarded when the call returns, so a Welcome to an uploaded KeyPackage cannot be joined by a later process. Custody of those keys is its own decision (open item). **Limit of the newest-declaration check**: a device that never saw the newer declaration accepts the stale one at Add time; the declaration expiry L1.1 adds bounds that window.|
|0.0.43|`mls_leaf_declare`|MLS leaf declaration, Keeper side (design §5.2 form A, §12.2, §14 S1). **One new action** — the registered action count goes from 85 to 86. It mints this device's MLS leaf signature key (Ed25519, per device, never the account RSA key) and returns a declaration binding `(account_id, device_id, signature_key_fingerprint)` under the account identity key, signed by the same RSA-PSS helper the rotation statement uses. Unlike the rotation gate, which accepts any server-signed token, this one requires the dedicated `dragpass.mls.leaf.challenge\|1\|<account_id>\|<device_id>\|<nonce>\|<expires_at>` challenge for the same account and device, unexpired by the Keeper clock. The canonical `dragpass.mls.leaf\|1\|…` and the fingerprint of 32 zero bytes (`66687aad…5f2925`) are golden in both this repo and ariadne. `VerifyLeafDeclaration` recomputes the fingerprint from the declared key, rebuilds the canonical, verifies the signature and checks `reason`, with no lenient branch; nothing calls it yet outside tests, and the MLS identity check that will is L2. **The MLS layer can no longer be handed a signer**: the exported session constructor and key generator are gone and `NewDeviceSession` loads the declared key and builds the credential identity `dragpass.mls.credential\|1\|<account_id>\|<device_id>`. No production code created a session before this release, so nothing had been signing with a per-group key. **Erasure**: `reset_device_identity` removes `mls_leaf_signature_key` and names it in `cleared`, because its declaration is signed by the account key that reset destroys. `chat_state_purge` leaves it, as a logout leaves the account keypair: it is device identity rather than conversation state. `TestNoRawSecretInResponseTypes` passes with no new carve-out — the response carries a public key, a hash of it and a signature.|
|0.0.42|No protocol change|**No new action** — the registered action count stays 85, and no request or response type changes. A re-read of a delivered message (`Store.Receive` on a sequence already in the local history, and `Store.ReadHistory`) now returns the sender position the first delivery verified against the sender's declaration, instead of a zero one. The position is stored inside the sealed history entry in the same replacement that confirms the delivery, and is bound into the history AAD. An entry with no stored position is refused with `ErrHistoryUnavailable` rather than answered as leaf 0 at epoch 0. Record `SchemaVersion` stays `2`: `Store.Receive`, the only writer of history, is not reachable from any registered action, so no record with history exists outside tests.|
|0.0.41|`chat_state_*` permit canonical: twelve items at schema `2`|**No new action** — the registered action count stays 85. What changes is the permit every conversation-state action already carries: the one watermark counter (`watermark_next_index`) becomes four slots (`watermark_epoch`, `watermark_leaf_index`, `watermark_next_handshake`, `watermark_next_application`) and the signing string goes from ten items at schema `1` to twelve at schema `2`. **This is a breaking wire change and both sides pin the same literal** — `TestChatStatePermitCanonical_GoldenVector` here and its twin in ariadne — because a permit signed under the old canonical verifies against nothing and every state action answers `CHAT_STATE_NOT_AUTHORIZED`. Four slots because naming a position in an MLS group takes four (RFC 9420 §9.1, §6.3.1), the same widening `chat_state_mark_received` took in 0.0.37. **Only the application axis is compared.** With `encrypt_control_messages` pinned false a Commit leaves as a `PublicMessage` and consumes no ratchet position, so this device never advances its handshake generation; comparing a non-zero handshake watermark against a record that structurally cannot match it would latch the conversation on a number it could never reach. The slot is carried because flipping that setting brings the axis back, and a server inflating it is an availability attack that learns no plaintext. **The leaf slot is judged only once the server has accepted something**: with both counters at zero it names no chain and is ignored, and once either is non-zero the permit's leaf must equal this device's own or the call is refused with `CHAT_STATE_NOT_AUTHORIZED` — a permit describing another leaf's chain must never be used to judge this one's. The refusal is an authorization failure and not a rewind, so it latches nothing. **The keyring anchor gains a `version`**: an anchor written by 0.0.35–0.0.40 has no version field, and its `watermark_next_index` folds into the application axis rather than reading as zero under the renamed field, which is honest because that is the only axis a sender has ever used. **What this buys**: rollback detection that uses an honest, up-to-date server as a second witness — it catches a state file and a keyring anchor restored together from the past while the server's record is current. **What it does not**: a server that also returns a past value, and sends that never reached the server. **What it costs**: `sender_account_id` and `leaf_index` become server plaintext, and RFC 9420 encrypts the leaf inside `SenderData` by design (§6.3.2). Design §7.4 (W2) carries the full table.|
|0.0.40|No protocol change|**No new action** — the registered action count stays 85, and no request or response type changes. The pending / confirmed separation from design §7.3.1–§7.3.3 (M3.8) lands in `internal/keystore/chatstate` as `Store.BeginCommit` and `Store.ConfirmCommit`, behind the `mls` build tag for their MLS half, and nothing exposes them over Native Messaging. **RFC 9420 §14 is the requirement**: "The generation of Commit messages MUST NOT modify a client's state". The previous build broke it in one line — `add_member` called `build()` and `apply_pending_commit()` together — so a device that lost the server's compare-and-set had already moved past the epoch it needed to apply the winner's Commit from. Building now leaves `Record.Epoch`, the send chain and the rollback anchor untouched and puts the Commit in `Record.Pending`; one call moves them, and only on a verdict. **Three outcomes, none of them guessed.** Accepted promotes the pending and releases the Welcome for the first time. Superseded drops the fork with the next-epoch secrets in it and applies the winner's Commit to the epoch that never moved. An unresolved outcome is the absence of the call: the pending stays, a new Commit, a new send and a new MLS open are refused with `ErrCommitPending`, and the caller settles it by asking the server about the unique `client_commit_id` — a retransmission and a local-history re-read are not refused, since neither touches the ratchet or the epoch. **The persistence form is the library's, chosen over holding `CommitSecrets` ourselves**: `Snapshot.pending_commit_snapshot` rides `write_to_storage` / `load_group`, so the fork survives a restart with no second format, a second build is refused by `MlsError::ExistingPendingCommit` and not only by the record, and applying another member's Commit drops ours in the same operation. The price is that the confirmed state and the fork share `Record.GroupState`, so the anchor is kept on the confirmed axis by code: `Record.Epoch` never takes a pending epoch, because written there a lost race would read as a rewind on the next load and latch the conversation. Measured cost of an outstanding fork on a two-member group: **1505 bytes confirmed, 3770 with a pending Commit, 1890 once settled**. **§7.3.4 becomes true on an empty set**: with `encrypt_control_messages` pinned false a Commit is a `PublicMessage`, so it consumes no handshake generation and touches no application generation either — there is no position a losing Commit could have spent. The rule is kept rather than deleted, because flipping the setting brings the axis back. The record layout gains one optional field (`pending`) at **schema version 2 unchanged**: it is absent in a record written by 0.0.39 and absent means "no unsettled Commit", which is what a 0.0.39 record actually says. Six new FFI entry points carry it: `dpmls_group_commit_add_member` (replacing `dpmls_group_add_member`, and additionally reporting the confirmed epoch the Commit was built against — the value the server's CAS compares), `dpmls_group_commit_update`, `dpmls_group_commit_apply`, `dpmls_group_commit_clear`, `dpmls_group_has_pending_commit` and `dpmls_group_epoch`, the last of which reads `Group::current_epoch()` and therefore never reports an epoch only a pending Commit would reach. `panic` stays at `unwind` with `catch_unwind` at every entry point. The Linux release recipe is untouched and still `CGO_ENABLED=0` and static. **What is not here**: the ariadne CAS endpoint, the Native Messaging actions that would carry a verdict across IPC, and the M3.4 watermark.|
|0.0.39|No protocol change|**No new action** — the registered action count stays 85, and no request or response type changes. The send and receive transactions from design §7.2.1 (T-c) and §7.2.2 / §8.4 land in `internal/keystore/chatstate`, behind the `mls` build tag for their MLS half, and nothing exposes them over Native Messaging. **The send order is the point**: the record naming the position is fsynced before the AEAD runs, the encryption is inside the per-conversation lock, and a crash between the two writes abandons that position instead of reissuing it (`next_encryption_key` burns it). Reserving under the lock and encrypting after it — the shape the five existing actions have — does not survive MLS, because the position is decided by the loaded group state and not by the integer the caller carries, so two processes with different reservations can encrypt at the same step. **The receive order is not the mirror**: a decrypt consumes its key and RFC 9420 §9.2 deletes it at once, so the advanced state, the delivery mark and a sealed local copy of the plaintext are confirmed in one file replacement and a re-read comes from that copy. The copy is sealed under a third subkey of the owner's seal key and never written as plaintext; its retention period, its erasers and its home are M4.6.1 / M4.6.2 / M4.6.3 and are still open, so `HistoryPolicy.MaxAge` ships as zero, meaning undecided rather than "kept forever". A sender declares its position in the MLS `authenticated_data` (`dragpass.chat.mls|1|a|<leaf>|<generation>`, covered by both the signature and the AEAD) and a receiver refuses the delivery when the library cannot report the generation it decrypted with, when there is no declaration, or when the two disagree — `None` is never read as zero and the verification is never skipped. The record layout gains two optional fields (`pending_send`, `history`) at **schema version 2 unchanged**: both are absent in a record written by 0.0.38 and absent means "no unfinished send, no local copy", which is what a 0.0.38 record actually says. Four new FFI entry points carry it: `dpmls_group_send_position` (epoch, leaf and generation in one read, replacing the separate peek and epoch calls so the three describe one moment), `dpmls_group_burn_generation` (derives and drops one application key; the key never crosses the ABI), and `authenticated_data` in and out of `dpmls_group_encrypt` / `dpmls_group_process`, the last of which reports the generation as a value plus a known flag rather than one integer. `panic` stays at `unwind` with `catch_unwind` at every entry point; binary size is not bought with `abort`. The Linux release recipe is untouched and still `CGO_ENABLED=0` and static.|
|0.0.38|No protocol change|**No new action** — the registered action count stays 85, and no request or response type changes. The MLS library (mls-rs 0.56.0 with the pure-Rust provider) is linked into the build and its serialized group state now reaches disk through the chat state record's existing whole-file replacement, but nothing exposes any of it over Native Messaging yet: there is no MLS action, and `Record.GroupState` still crosses no IPC in either direction. Two library features are switched on that the defaults leave off, `secret_tree_access` and `export_key_generation`, because the send ordering that comes next has to be able to read the next application generation without consuming it and to burn one whose fate a crash left unknown. `encrypt_control_messages` is pinned to false explicitly rather than inherited from the derived default, so a Commit goes out as a `PublicMessage`: its framing is metadata the server can read, and in exchange the handshake ratchet is never consumed. The whole of it sits behind the `mls` build tag, so the shipped binaries are built exactly as before — the Linux release is still `CGO_ENABLED=0` and still static.|
|0.0.37|`chat_state_mark_received` names the position with four slots|**No new action** — the registered action count stays 85. A received position was `(epoch, chain_index)`, and that pair is not unique in an MLS group: every sender has its own sender ratchet (RFC 9420 §9.1) and each sender has two of them, handshake and application (§6.3.1). Two members' first message of one epoch therefore carried the same pair, and whichever arrived second was judged a redelivery and dropped — an ordinary message lost, not a repeated one suppressed. `reuse_guard` does not cover this: it is a nonce-reuse mitigation for lost or damaged state, not a delivery identifier, and two messages at one generation carry different guards, so the secret tree fails to open rather than deduplicate. The request now carries `epoch`, `sender_leaf_index`, `content_type` (`"handshake"` \| `"application"`) and `generation`; the identifier's fifth slot is the conversation, which is the record itself. `content_type` is a string rather than a small integer so that its zero value is not also one of the two valid answers. The old two-slot shape is **refused, not defaulted**: the strict decoder sees an unknown `chain_index` and three missing keys, so a request naming neither a leaf nor a ratchet cannot reach the store. The record layout moves to **schema version 2**, because a version-1 mark named only `(epoch, chain_index)` and would decode under this layout as leaf 0 generation 0 — the version byte's existing fail-closed path refuses the whole file instead, which is the right outcome for a deduplication set that would otherwise drop live messages. No released build ever wrote one: 0.0.35 and 0.0.36 carry no release tag. **The sending axis is untouched** — `chat_state_reserve_send`, `chat_state_commit_outbox` and `chat_state_read_outbox` keep `chain_index` on the wire, `next_index` and the anchor's reservation ceiling keep their meaning, and rollback detection is unchanged because it compares the record's own `epoch` and `next_index` and never a position.|
|0.0.36|`reset_device_identity` also erases chat state|**No new action** — the registered action count stays 85. `chat_state_purge` shipped in 0.0.35 with no caller anywhere, so the ADR's requirement that a logout and a device reset erase the ratchet state was written down and not wired: a device kept its sealed conversation files, its anchors, and its seal keys through both. This release closes the device-reset half. `reset_device_identity` cannot go through `chat_state_purge`, because that action names an account and a reset is what a user reaches for once the server-side account is gone; it sweeps the state root instead. For the sweep to name each owner's seal key slot, the owner directory and that slot now share one **keyless** tag (`sha256("dragpass.chat.state.owner|1|" || account_id)`) rather than an HMAC under the seal key the sweep is trying to find. `SecretStore` is Get / Set / Delete with no listing, so a slot named by an account id is unreachable from a sweep nobody told which accounts exist; the hygiene is unchanged, since neither form can be walked back to an account id and both are visible only to the user who can already read the keyring. **The ordering is kept**: per owner the anchors and the files go first and the seal key last, because deleting the seal key is what makes a restored backup unopenable, and therefore what stops a purge being used to clear a latched `needs_rekey` and then bring the rewound file back. A failing step no longer stops the ones after it — each stands alone and all of them are idempotent, and aborting would skip exactly the step that makes whatever survived worthless. Inside the reset the purge is best-effort: a failure is logged, not returned, because refusing the reset would block the re-enrollment the action exists for. Erased conversations are not named in `cleared`, which is the Keychain slot list. The logout half is the Extension's, through `chat_state_purge`.|
|0.0.35|`chat_state_reserve_send`, `chat_state_commit_outbox`, `chat_state_read_outbox`, `chat_state_mark_received`, `chat_state_purge`|The storage layer DragPass chat v2's ratchet will sit on. **MLS is not integrated and none of these five encrypts anything** — what they do is decide, durably and under a per-conversation advisory lock, which chain position a sender may use next and which ciphertext a retransmission must reuse. The contract is fixed before the library is chosen because a lost counter reuses a `(key, nonce)` pair no matter which library sits on top, and that is the one failure in this design that cannot be taken back once the ciphertext is out. **The state moved out of the keyring.** `SecretStore` is `Get`/`Set`/`Delete`, so no primitive changes the state body and its rollback anchor together; a Windows Credential Manager entry caps around 2.5 KB, which an MLS group state passes; and it cannot enumerate, which logout-time erasure needs. Papering over the three with chunking, journals, and index entries would put the key-reuse defect in the paper, so the keyring now keeps only a 32-byte seal key per owner and a per-conversation anchor, and the bulk lives in `os.UserConfigDir()/dragpass-keeper/chat-state/` as owner-only sealed files named by an HMAC under a subkey of the seal key. **Owner-only is not one mechanism**: `0600`/`0700` on macOS and Linux, and on Windows — which ignores those bits and would otherwise leave the file at `0666` with inherited ACEs — a protected DACL carrying exactly one access-allowed entry for the token user. `dragpass-keeper.exe` is a released artifact, so this is built rather than skipped, and the tests assert the property through each platform's own mechanism. What it buys on both is the same and is narrow: other users of the machine are kept out, same-user processes are not, and on Windows the owner keeps implicit `WRITE_DAC` anyway. **Be exact about the cost:** at-rest protection for the bulk steps down from the OS keyring to file permissions plus that seal key, and the files enter backups; the seal key remaining in the keyring is what keeps the files alone worthless, and that is a requirement rather than a convenience. Writes are whole-file replacements (temp → fsync → rename → directory fsync) and a temp file is never a load candidate, so a half-written one is harmless; the Windows rename equivalent is **not assumed** and is on the ADR's measure-first list. **Rollback is refused on two axes, and the refusal latches**: the keyring anchor's monotonic `generation` catches a state file restored on its own (a backup of the config directory does not restore the login keychain with it), and a server watermark carried *inside* the signed permit catches a file and an anchor restored together. The rule is "the higher of the two, never the lower", so ariadne stays UNTRUSTED: a lower claim changes nothing and a higher one forces a re-establishment without yielding plaintext. There is no continue-anyway path, deliberately; the only ways out are a new epoch and `chat_state_purge`. **Accepted gap:** a file and anchor restored from the same moment plus a cooperating server defeats both axes, which local state alone cannot close. **Ordering that is not tunable:** `chat_state_reserve_send` fsyncs the consumption before it answers and `chat_state_mark_received` persists before it answers, so a crash loses a message rather than reusing a position, and a redelivery advances the state once rather than twice. Gaps in the chain are ordinary; `fsync` cost is traded away with block reservation (`count` up to 64), never by reordering. `chat_state_commit_outbox` is idempotent on `client_message_id` so a retransmission is the same bytes — re-encrypting a plaintext at a second position is refused by construction. **Four of the five require a server-signed permit** on its own `dragpass.chat.state` domain (10-item canonical, the same fixed 300-second window, strict JSON decode, owner taken from the permit and never from the request), and the directory is opened only after every check passes, so an unauthorized call leaves no state directory at all rather than merely an error. That is what makes the MCP boundary enforcement rather than convention: the dispatcher has one registry and the Keeper cannot tell which of the four surfaces spawned it, but permits are issued on user-JWT routes that the `/api/v1/mcp/*` service token cannot reach, so an MCP process framing these requests by hand cannot produce one. A regression guard pins the MCP-callable set at exactly five actions with no `chat_state_*` among them. It does **not** stop a local attacker already holding a live user session, the same carve-out account key trust states about pins. `chat_state_purge` is the one action with no permit: it only deletes, any local process can already delete the files, and a server round trip would make erasure fail exactly when the user is logging out of a server they cannot reach; the seal key is deleted last so a purge cannot launder a latched rekey requirement and restore the rewound file. **No new carve-out** — nothing here returns plaintext and the opaque group state never crosses IPC in either direction, so `TestNoRawSecretInResponseTypes` and `TestNoRawSecretInRequestTypes` pass unchanged. Seven `CHAT_STATE_*` codes join the domain error set. Serialization and crash behavior are verified with two real subprocesses and a real kill on all three CI platforms, not mocks — `SIGKILL` on unix and `TerminateProcess` on Windows, which is equivalent for what these tests assert since neither runs cleanup or flushes user-space buffers.|
|0.0.34|`conversation_decrypt_batch_for_app_display` gains `payload_kind`|Named group rooms v1, the Keeper half (GR1). **No new action** — the registered action count stays 80 — and **no new carve-out entry**: a room's encrypted name rides the existing chat reveal through one added request field. `payload_kind` is an enum of two values (`message`, `room_name`), optional on the wire and defaulting to `message`, so a caller written against 0.0.33 is byte-for-byte unchanged and a 0.0.33 Keeper (whose strict decoder refuses unknown keys) closes a room request with `validation_error` rather than guessing. **The value selects a pair of canonicals, never one of them.** `message` takes the permit canonical `dragpass.chat.read\|1\|…` with the AAD `dragpass.chat\|1\|…`; `room_name` takes `dragpass.room.read\|1\|…` with `dragpass.room\|1\|…`. Verifying a signature in one domain and then opening a tag in the other is the one mistake this action must be unable to make, so the two strings are built by a single call that has no way to return a mixed pair. **Why a second domain at all.** A room's name and its messages are sealed under one conversation DEK at one epoch, so without a domain the server could move a `conversation_messages` row into `conversations.name_ciphertext` and have that message render as the room's title, with no author and no timestamp. Confidentiality is not what breaks — the reader is a member either way — but the room name is the most compressed metadata an org has, and the cost of refusing it is one string. **Why a second permit domain.** A room-list page issues up to 50 name permits at once; if those also opened messages, drawing the sidebar would place server authorization for 50 rooms' entire contents in the browser for 300 seconds. `dragpass.room.read` binds that bundle to "50 titles". Neither permit has a domain *field* — the domain exists only inside the string the signature covers, which is why no separate binding check is needed and why a message permit presented for a room request just fails. **`room_name` carries exactly one entry**, since a room has one name; 0 or 2+ is `CHAT_INVALID_INPUT`, which also stops the second domain from turning into a general batch decrypt. Everything else is unchanged and applies to both kinds: the strict decode and its caps, the request/permit binding, the fixed `issued_at <= now + 5` / `now < expires_at` / `expires_at - issued_at == 300` window, unknown-key-version fail-closed, group-handle possession, all-or-nothing batch refusal with no partial plaintext, and zeroize-after-encode with nothing logged. **The carve-out list stays at two entries**; the existing `ConversationDecryptBatchForAppDisplayResponseData.plaintext_b64` rationale was rewritten to cover N-member rooms and room names, and a test now requires it to name `room_name` and both room domains — widening the behavior while leaving the rationale alone is a contract violation, not a documentation lapse. `TestNoRawSecretInRequestTypes` is unchanged: `payload_kind` is an enum, not secret material. **Known limitation:** the domain separates *payload kinds*, not *rooms* — within one room at one epoch, possession of the handle plus a valid permit opens everything of that kind, exactly as 0.0.30 accepted for messages.|
|0.0.33|`peer_key_chain_evaluate`, `peer_key_owner_reset`; the two wrap actions and the four `peer_key_pin_*` actions gained the owner check|Two defects in account key trust v1, found by an audit of the Extension half and fixed in the Keeper. **The pin namespace was chosen by the adversary.** A pin lives at `peer-pin:<owner>:<peer>`, and the owner half arrives as a request field whose original source is the server (`GET /account/me`). Nothing cross-checked it, so a malicious ariadne that swapped a member's public key *and* reported a different account id sent every lookup into an empty namespace: every peer read as a first observation, TOFU allowed the wrap, `changed` never fired, and the fingerprints a human had verified sat untouched in the old namespace where nothing consulted them. The same lie emptied `peer_key_pin_list` and silently removed the SPA's blocked banner. The Keeper now records the **first** owner id it is ever given, in a single `peer-key-owner` entry beside `peer-key-policy`, and refuses any request carrying a different one with the new `peer_key_owner_mismatch` code — before reading a pin, before writing one, and before producing wrap output. **Be exact about the gain:** this stops a server that *switches* the id later, which is the attack, because the pins worth bypassing were written under the first id. It does not stop a server that lies consistently from first use; that server picks the namespace, and the Keeper has no independent source for an account id to check a first claim against. That case is harmless, because the namespace is only a label and the pins inside it are real pins over real peer fingerprints. `peer_key_owner_reset` is the only path that changes the record and exists for a device two accounts genuinely share; **it must be wired to the extension options page and nothing else**, which the Keeper cannot enforce because it does not know which of the four surfaces spawned it, so the restriction is stated as a client obligation. Pins survive a reset. **A signed rotation deadlocked the UI.** The pin only advanced to `rotated` inside a wrap, while the SPA blocked all four wrap entry points whenever the pinned fingerprint differed from the served key, so a legitimate signed rotation locked the org with no call that could show the Keeper the chain. The two escapes the banner offered were both wrong: out-of-band verify lands on `verified` instead of `rotated` and erases the "this key changed" signal (and launders a real substitution just as readily), and forget drops the protection. `peer_key_chain_evaluate` gives the chain somewhere to be judged. It runs **the same** `evaluatePeerKeyTrust` the wrap path runs, with no parallel logic, and persists the pin exactly as the wrap path would; a refusal returns `changed` with both fingerprints and changes nothing. The verdict rides the success envelope because the action succeeded at what it was asked to do, and nothing is lost by that — the wrap remains the enforcement point. It does not widen local attacker power: a caller who can reach the Keeper can already call the wrap actions, which take these same inputs and run this same state machine. **Strict mode does not apply to it**, deliberately: strict mode is a rule about wrapping and this action wraps nothing, refusing there would make the deadlock worse, and a pin the evaluation moved to `rotated` still refuses the next wrap with `peer_key_unverified` until a human verifies it — so reporting the true state hands out no wrap strict mode would have refused. **No new carve-out**: a fingerprint is a hash of public material and `state` / `advanced` / `reset` are metadata, so `TestNoRawSecretInResponseTypes` and `TestNoRawSecretInRequestTypes` both pass unchanged. The audit is dragpass PR #186.|
|0.0.32|`peer_key_policy_get`, `peer_key_policy_set`|Strict mode for account key trust v1: a device-local policy, **off by default**, that narrows the wrap path from "is this the key I accepted" to "did a human actually compare it". 0.0.31 made an unexplained key change refuse; this release lets a device also refuse a key that changed in no suspicious way and that nobody has checked. `require_verified_peers` on means a wrap to any peer whose pin is not `verified` closes with `peer_key_unverified`, produces no wrap output, and leaves the pin untouched — a first observation with no pin yet, a `tofu` pin, and a `rotated` pin whose chain verified all land there. The first of those is the one it would be worst to let through, since it is the wrap that hands the Group DEK to a key nobody looked at. The batch action refuses whole, exactly as it does for `changed`, so a rotation does not wrap ten members before stopping at the eleventh. `changed` keeps its own code and its two fingerprints with the toggle in either position: the state machine decides what the key is and the policy only decides how much the device insists on before wrapping to it, which is also why the check runs after the state machine rather than inside it. A call that names no account id has no pin to judge and is unaffected. **The policy is per device, not per owner** — one `peer-key-policy` entry under `config.Service`, read once per enforced call so a rotation cannot judge some members under one answer and some under another. Two accounts sharing a machine share the setting and keep separate pins. **The server can neither read nor write it**: nothing on the account backs it, no action reads it on the server's behalf, and the extension options page is the only caller, so a compromised server cannot quietly turn off the check that exists to catch it. `require_verified_peers` is required on `peer_key_policy_set` rather than defaulted, so a malformed payload is `validation_error` instead of a silent switch-off. `peer_key_unverified` was already in the `error_code` enum, reserved by 0.0.31; this is the release that starts returning it. **No new carve-out**: the policy response carries one boolean, so `TestNoRawSecretInResponseTypes` and `TestNoRawSecretInRequestTypes` both pass unchanged. **Known limitation:** strict mode is device-local like the pins it reads, so a new device starts with the policy off and every peer back at TOFU.|
|0.0.31|`peer_key_pin_list`, `peer_key_pin_get`, `peer_key_pin_verify`, `peer_key_pin_forget`; `dek_rewrap_for_member` and `dek_unwrap_and_rewrap_for_many` widened; `rotate_user_keypair_prepare`, `generatekeypairwithrecoverywrap`, and `auth_recovery_prepare` widened|Account key trust v1. Every Group DEK the Extension wraps to a member is wrapped to a public key the **server** chose, and nothing checked that the server kept choosing the same one. The threat model classifies ariadne as UNTRUSTED, so anyone who can write `accounts.public_key` — an operator, a DB compromise, a server-side bug — could have a Group DEK wrapped to their own key, and one Group DEK opens every drag token, Secure Message, and credential payload in that group. This release closes that with a pin: one keyring entry per (owner, peer) holding the fingerprint already accepted, checked at the only place a substituted key is actually used. **Enforcement is in the Keeper**, not the server API and not the Extension, because the adversary is a malicious server; an Extension already compromised has easier routes than omitting an account id. **Four new actions** manage pins and return no key material — fingerprints, state words, three timestamps. `peer_key_pin_verify` takes a PEM precisely so it can refuse to take the caller's word for what that PEM hashes to: confirm fingerprint A while the server serves B and it fails `crypto_failure` with the pin untouched. **Two wrap actions gained enforcement.** `dek_rewrap_for_member` takes `owner_account_id` / `other_account_id` / `rotation_statements`; `dek_unwrap_and_rewrap_for_many` gains a `recipients[]` shape carrying the same per-recipient fields, mutually exclusive with the pre-0.0.31 `recipient_public_keys[]`, which still works and is never enforced. Both responses gain `pin_enforced` plus `pin_state` / `pin_states`. The account ids are optional only as a compatibility device: this Extension sends them from all four wrap call sites, and `pin_enforced:false` is a regression signal rather than a supported mode. **Every recipient is judged before the first wrap**, so one refusal produces no partial output — a rotation that wrapped ten members and refused the eleventh would leave the org holding two DEKs. Caps: 64 recipients, 32 statements each, 512 KiB per request, checked by the dispatcher before decode. **The state machine** is a pure function: no pin → `tofu` and allow; pin matches → keep the state and allow; pin differs with a chain that starts at the pin, ends at the observed key, links end to end, names the right account, carries fingerprints its own public keys hash to, and verifies both RSA-PSS signatures over `dragpass.keyrotation\|1\|<account_id>\|<old_fp>\|<new_fp>\|<rotated_at>\|<reason>` → `rotated`, allow, and `verified` does not survive; anything else → `peer_key_changed` with no output and no pin mutation. `compromise` anywhere forces `changed`, since the holder is saying the old key is in someone else's hands and the earlier links may be the attacker's; `recovery` behaves exactly like `voluntary`. **Rotation and recovery now produce statements.** The three fields on `rotate_user_keypair_prepare` are required, not optional: a key change with no statement drops every observer's pin to `changed` and locks the account out of invites, rotations, and DMs across the org. Recovery produces one too, because RK24 recovery changes `accounts.public_key` — without it a normal operational flow would cause exactly that org-wide lockout. Its `reason` is fixed to `recovery` by the Keeper with no field for a caller to set, and its OLD half is signed through the `recovery_handle` that already holds the OLD private key, with the OLD public key derived from that same private key rather than read from the Keychain. The existing challenge signatures are untouched: they prove key ownership to the server, while the statement proves it to peers who never see the challenge. **Fingerprint formula:** `hex(sha256(pem bytes))`, over the PEM exactly as received, with no normalization on any side — the Extension, the server, and the Keeper hash the same bytes and a single added newline would split them silently. Deliberately not the `account_device_keys` formula (`sha256` of the Base64 *string*), which stays an internal identifier; `internal/keystore/testdata/account-key-trust-v1.json` pins both so the wrong one is caught. **No new carve-out.** `TestNoRawSecretInResponseTypes` and `TestNoRawSecretInRequestTypes` both pass unchanged: a fingerprint is a hash of public material, and `state` / `pin_enforced` / the timestamps are metadata. `peer_key_changed` and `peer_key_unverified` join the `error_code` enum; the second is reserved for the strict-mode toggle, which ships separately. **Known limitations:** an attacker holding the OLD private key can forge a `voluntary` statement and the pin advances to `rotated` quietly — the pin stops a server-only compromise, not a stolen user key, and the designed answer to the latter is the holder rotating with `reason=compromise` to drop every peer to `changed`. A stolen RK24 can likewise mint a legitimate `recovery` statement; that is account takeover, the same class as OLD key theft. Pins are device-local, so a new device starts at TOFU again. The org archive key recipient is exempt (`exempt` in `pin_states`) because it is an org resource with no account to pin against, so a swapped archive public key can still receive an OLD Group DEK. `owner_account_id` is scoping, not authorization.|
|0.0.27|`credential_http_request` query injection (`query_template`)|Opens the `query_key` credential preset for APIs that take the key as a query parameter instead of a header. `query_template` is added to both the request and the signed policy, carrying the same `{{secret.<key>}}` placeholders as `header_template`; the rendered values are appended to `target_url`'s query and `target_url` itself is never template-substituted. The canonical policy string appends `query_template` **only when it is non-empty**, so every header / cookie policy signs the exact bytes it did in 0.0.26 and signatures made by an older server still verify — this release and the ariadne `sign.go` change are one window. `queryTemplatesEqual` (sibling of `headerTemplatesEqual`) refuses a request whose template differs from the signed one, and `Validate` now requires at least one non-empty template instead of a non-empty `header_template`. Fail-closed rules: an unparseable target or existing query, an empty or non-printable parameter name, a name `target_url`'s query already carries (which of a repeated pair the server reads is not the Keeper's to decide), and a rendered value carrying CR / LF or any other non-printable byte. More than one parameter is allowed — every name and value comes from the signature-bound policy, so a count cap would add nothing the signature does not already give. Injected query values join the `injected` set, so `redactionVariants` / `maskSecrets` cover a query secret echoed back percent-encoded. The post-injection URL carries the credential in the clear, so transport errors are reduced to their cause (`unwrapURLError`) before leaving the handler — `*url.Error` embeds the request URL verbatim — and the handler masks what remains. `query_template` matches no raw-secret pattern, so the no-raw-secret guards pass with no new carve-out. **Known limitation:** the signature canonical covers `target_path` only, not the query string (`executionTargetMatches` compares `EscapedPath()`), so the parameters `query_template` injects are inside the signature but any query the agent adds is not — `allow_query` is the only switch on that door. And a query credential lands in the target's access log and in every proxy in between, which Keeper redaction cannot reach; prefer a header when the target API supports one.|
|0.0.24|`auth_signup_prepare`, `auth_recovery_prepare`, `auth_recovery_reissue_prepare`|Removes native RK24 display and platform UI capability actions. New RK24 values are request-only inputs, and responses no longer contain display handles.|
|0.0.20|`credential_approval_prompt`|Adds server-challenge-bound native approval and device-signed decisions for MCP credential use. Generic request-key signing paths reject this decision namespace.|
|0.0.21|No protocol change|Keeps release SBOM material outside the checkout so GoReleaser can publish the Homebrew archive and tap update from a clean git tree.|
|0.0.22|Remove unused native prompts|Credential approval is owned by the DragPass browser app. Removes `credential_approval_prompt` and the unused secret-input and confirmation capabilities. Keeper retains native recovery-key display, cryptographic policy enforcement, and credential injection.|
|0.0.23|Remove legacy compatibility paths|Removes the unused password-only DEK action, duplicate session error wrappers, and the unversioned server public key slot. Server key reads now resolve through the active version pointer only.|

The Extension and MCP client enforce their own `MIN_KEEPER_VERSION`.
Keeper-down or below-min sets a red
`'!'` badge and blocks crypto actions until the user upgrades.

The `error_code` response field (Wave 7 P2 Error Taxonomy) was added without
a Keeper version bump — it is `omitempty`, so older Extensions that don't
read the field continue to work against newer Keeper builds, and older Keeper
builds that don't emit it continue to work against newer Extensions.

## Adding a new action

1. Add the action name constant to `internal/keystore/proto/actions.go` with a
   doc-comment that explains intent + security model.
2. Define `<Name>Request` / `<Name>ResponseData` in `internal/keystore/proto/`.
3. Implement `Validate()` on the request using helpers from `validation.go`
   (`requireString`, `requireBase64`, `requireHandle`, etc.).
4. Implement the handler as an `*App` method in the appropriate domain file
   (`internal/keystore/handlers/identity.go`, `dek.go`, `group_session.go`, etc.). Wrap
   secrets in `memguard.NewBufferFromBytes` and `defer Destroy`. Add a free
   function wrapper `func HandleX(req XRequest) BaseResponse { return DefaultApp().HandleX(req) }`
   for dispatcher / backward-compat callers.
5. Register the handler in the `dispatch` package registry map using
   `wrap((*App).HandleX)` (Go method value form — propagates injected `*App`).
   Mark it `.appOnlyAction()` unless an Extension, MCP or `dragpass-run` path
   sends it over Native Messaging, and add it to the pinned App-only list
   (`TestChatRuntimeAppOnlyActionListIsPinned`).
6. Add a row to the matching table in this file (action catalog) and
   bump the Extension's `MIN_KEEPER_VERSION` gate
   if the Extension cannot run on older Keeper.
7. Add a positive + negative unit test in
   `internal/keystore/<file>_test.go`. For sensitive fields, add a regression
   guard that verifies the value is not echoed in `error` strings or logger
   messages (see `MemoryLogger.Contains` patterns in `*_app_test.go`).

## References

- `internal/keystore/proto/actions.go` — action name constants.
- `internal/keystore/proto/` — request / response types and `Validate()`.
- `internal/keystore/dispatch/dispatch.go` — action → handler routing.
- `internal/keystore/proto/validation.go` — request validation helpers.
- `internal/keystore/errs/errs.go` — `ErrorCode` enum + `CodeForError` mapping.
- `internal/keystore/handlers/refresh_server_keys.go` — `RefreshServerKeysRequest` (`key_set`) shape.

## Local App RPC and the shared owner

Keeper can serve the DragPass app without the Chrome extension. One Keeper
process per machine owns `127.0.0.1:47623` (`tcp4`, loopback only): either the
per-user service (`--app-service`) or the first Chrome-launched host. Every
request must carry an allowed `Origin`, `Host` equal to the listener address,
`X-DragPass-Local-RPC: 1`, and `Sec-Fetch-Site` of `same-site` or
`cross-site`. Browsers enforce those; a local process can forge them, so they
are not the authentication.

**When the owner exits.** A Chrome-launched owner lives as long as the one
Native Messaging connection it serves, and its address is free once it
exits. A host that started while that owner held the address is a proxy. A
proxy finds its owner gone in two ways: a forward is refused by the address
(connection refused: nothing listens there, and the frame was not sent), or,
while it has no frame to forward, the connection it opens to the address
every 2 s is refused (it carries nothing and is closed at once). Either way
it runs the owner choice again:

- the address is free: the host takes it and from then on serves the App
  and its own Native Messaging connection in place, with the process state
  it did not create at start;
- another host holds it and proves the local secret: the proxy is addressed
  to that owner and stays a proxy;
- the holder answers without proving the local secret: the host serves its
  own connection alone and sends that holder nothing, for the rest of its
  life;
- the holder does not answer within 5 s: nothing changes. A frame that
  found the owner gone is answered `owner_unavailable` under its request
  id (the error text stays `Keeper owner request failed`); a look has no
  frame and answers nothing. The host stays a proxy and looks again at
  its next frame or its next look. Unlike a starting host it
  does not run alone here: the holder may be the proven owner, busy or
  still starting, and a second process with state of its own beside it
  would not go away.

A connection that fails another way (a reset, a timeout) is not taken for
an owner that is gone. In the first three cases the frame that found the
owner gone is then served or forwarded; a frame served in place keeps the
proxy's bound (one that spent its proxy wait queued, or whose caller
deadline passed, is not run). The host keeps reading the same input through
the change. If preparing the process state fails, the host exits as a
starting owner would, and the frames it had read get no answer. Group
session handles, recovery sessions and every other process-local state of
the owner that exited are gone with it, as after any owner restart. The
looks run between frames, on the goroutine that forwards them, so the owner
choice never runs beside a forward, and a frame that was read is handled
before a look that fell due. While some proxy host runs, the address is
bound again within one interval of the owner's exit (a look itself takes
about 2 s on Windows, where a refusal is reported only after the system's
retries); the new owner accepts connections from then on and answers them
once it has prepared its process state. With no host left the address
stays free until the browser starts one. A per-user service that is
waiting for the address competes with the proxies for it and can lose.

**Ending a host.** A Chrome-launched host ends when its Native Messaging
connection closes: at the end of its input, or when an answer cannot be
written because the browser closed its side of the output. The browser
closes both when the extension drops its port, so a host that is answering
a frame at that moment meets the second. Off Windows the host handles
SIGPIPE so that such a write returns an error and does not kill the
process. In both cases the host logs "Chrome extension closed the
connection" and reads no further frame. It also ends on SIGTERM: the frame
it is handling finishes and its answer is written (for a host that serves
its own frames: an owner, a standalone host, a proxy that took over). In
all three cases a host with process state then waits for the request that
is running for the App and for those already waiting for their turn, runs
none that arrives later, purges the protected memory and exits with status
0. A proxy host has no process state of its own. On SIGTERM it exits at
once; a frame it was forwarding gets no answer from it, and the owner may
still run that frame. A proxy whose connection closed learns of it at its
next read or write, so after a forward in flight has returned. An
interrupt purges and exits without waiting. The per-user service
(`--app-service`) ends through its signal context. Four things follow from
the order of these steps:

- An owner stops listening as soon as the signal arrives or its connection
  closes, before the handler it is running has finished. A proxy whose next
  frame or look is refused, or a host started then, takes the address, so
  for that moment two hosts hold process state.
  Before this, an owner that got SIGTERM went on with no listener for as
  long as its connection lasted.
- An App request whose handler was running at that moment completes its
  work, but the host may exit before the answer is sent. A proxied
  credential request in that state is answered `credential_outcome_unknown`
  by its proxy.
- A host whose answer cannot be written because nothing reads its output
  does not end on SIGTERM; nothing bounds that wait.
- Nothing bounds the wait for a running request either. On Linux a request
  waits for the keyring unlock before its turn, not while it runs (see
  "Keyring unlock on Linux"): such a request is not waited for and never
  runs. On macOS a keyring call inside a running request keeps the host
  until it returns.

**Requests whose caller left.** The owner runs requests one at a time, so a
request can wait behind another (for example one whose keyring read waits on
an unanswered unlock prompt). An App request or a proxied Native Messaging
frame whose client closed the connection (the App aborted its fetch, the
proxy host's wait ran out) or whose write deadline passed (8 s, 60 s on the
long routes, the proxy wait for a proxied frame) before it was admitted is
not run and changes no state. Admission is checked when the request gets its
turn and again after any chat sign-in read it waits on, before the chat
runtime is revoked or a claim record, online decision challenge or lease is
used. An online decision execution whose caller leaves during the protected
action's own sign-in read is refused there, after its one-use challenge was
consumed. A composed route is checked once, before its first step, and then
runs to its end. A request already running is not stopped when its caller leaves.
On Linux a running request never waits on a keyring prompt (see "Keyring
unlock on Linux"); on macOS a keyring call inside a running request is still
not bounded. The refusal is
the generic `internal_error`; the caller does not receive it, having already
seen its own failure (the App's timeout or abort; `Keeper owner request
failed` or `credential_outcome_unknown` from a proxy host). A Native
Messaging frame that carries `deadline_unix_ms` (see "Caller deadline") is
also refused when it is admitted at or after that deadline, on the owner's
own stdio loop and on the proxied route (where the earlier of the proxy wait
and the frame's deadline applies), with the same answer. When the
dispatch gate or a composed route refuses such a request, the owner logs it
with `code=internal_error reason=caller_gone`; the chat sign-in, online
decision, lease claim and key transparency monitor entries refuse it without
a log line. Every other
dispatch gate refusal logs its wire code as `code=<error_code>`. No refusal
line carries the request ID, payload, message or data. Known gaps, for frames
without the field: the owner's own Native Messaging stdio loop has no signal
per frame, so a frame its client stopped waiting for (the Extension's 5 s
default) still runs when its turn comes; and a frame proxied by another host
is still admitted after the Extension's 5 s timeout until the proxy wait ends
(10 s; 35 s and 65 s for the two credential sinks, which only the MCP server
sends, and it waits longer than the proxy for them). A proxy host forwards one frame at a time
and reads the frames behind it while one is in flight; each frame's proxy
wait counts from when the proxy read it. A frame that spent its whole proxy
wait queued is not forwarded and is answered with the plain `Keeper owner
request failed`; a frame with wait left is forwarded with the full wait for
its answer. A frame waiting in the pipe beyond the five the proxy reads ahead
is timed from when it is read. A frame whose own caller deadline passed
while it queued is not forwarded either, with the same answer. The proxy's
10 s also ends an Extension call
that itself waits longer (the MLS chat calls wait 30 s): through a proxy
such a call fails at 10 s while the owner may still run it.

**Keyring unlock on Linux.** On Linux Keeper reads and writes its items in
the Secret Service login collection with its own client (the same
collection, attributes `username` and `service`, label and content type as
go-keyring v0.2.6, so items written by earlier Keepers stay readable and the
reverse). Only one step can raise the unlock prompt: before a request takes
the request lock, Keeper checks whether the login collection is locked and,
if it is, waits for the unlock. This applies to every Native Messaging
action (stdio and proxied) and every App route, composed routes, the chat
sign-in, lease claim and online decision entries, and the key transparency
monitor, except an action that touches no keyring item: `ping`, on Native
Messaging and on the App's capability route, runs without the unlock wait
whatever the collection's state, so a health or version check raises no
prompt (it still takes its turn behind the request lock and behind earlier
frames on its connection). `group_session_close`, on Native Messaging and
on its own App route, is the other one: it drops a handle held in memory, so a client can close its
handles when the screen locks or its session ends while the collection is
locked, marked `background` or not, and raises no prompt by it. A chat write, chat work and a composed App route
wait whatever the action is. A Native Messaging frame marked
`background: true` (see "Background frames") does not wait either: with the
collection locked it is answered `keyring_locked` at once, and no prompt is
raised for it. The wait lasts the request's remaining deadline minus 1 s (the
earlier of the App route's or proxied frame's write deadline and the frame's
`deadline_unix_ms`), or 30 s for a stdio frame without a deadline. A request
whose wait ends with the collection still locked, or whose unlock was
cancelled, answers `keyring_locked` without taking the request lock and
without running its action (logged as `action refused before dispatch:
<action> code=keyring_locked`, or `<entry> refused before the request lock:
code=keyring_locked` for an entry without an action frame); a caller that
left during the wait, or whose frame deadline passed during it, gets the
caller-gone refusal instead. A request that has no time left to wait raises
no prompt. Only a collection confirmed locked waits: when the Secret Service
cannot be asked (absent, or a failing call), the request runs as before and
only its keyring calls fail. Only one unlock prompt is raised at a time per
Keeper process; every request that finds the collection locked waits on it.
That wait also ends when the collection is found unlocked by other means or
the Secret Service's bus owner changed (the daemon was restarted and its
prompt is gone); the next request then raises a new prompt. After the user
cancelled the prompt (its `Completed` signal says so; a screen lock that
cancels it counts too), Keeper raises no new prompt for 3 s (0.0.62): a
request that finds the collection locked in that time is answered
`keyring_locked` at once, as one that has no time left to wait. One action
of a client sends several requests one after another, some already written
to the pipe when the cancel lands, and each of them would ask again. A
prompt nobody answered starts no such rest: it is still shown, and the next
request waits on it. The rest is per Keeper process. Keeper never dismisses that prompt (on GNOME
Keyring 46.1 dismissing a shown unlock prompt aborts gnome-keyring-daemon):
it stays up until the user answers or cancels it or gnome-shell cancels it
(a screen lock), also after the request that raised it gave up and after
Keeper exits, and a retry once the user answered finds the collection
unlocked. Inside the request lock, the keychain process lock and the chat
state locks, a keyring call never prompts: a collection that is locked (again)
by then fails the call at once, and the action fails with its usual answer
to a keyring failure (`storage_failure` through the shared error mapping,
`CHAT_STATE_STORAGE_FAILURE` on the chat state paths), never `not_found`. Every Secret Service method call has a 5 s deadline; a write or delete
abandoned at that deadline is reported as a failure whose outcome is unknown
(the daemon may still apply it). A locked keyring is never read as an absent
item. The periodic and startup archive session sweeps never wait for an
unlock: with the collection locked they are skipped ("startup sweep
skipped, session index unreadable") and retried on the next tick. A second
in-process caller of the keychain process lock waits for it at most 5 s, as
another process does, then fails with `storage_failure`. macOS and Windows
keyring calls are unchanged.

**Local secret.** `<UserConfigDir>/dragpass-keeper/local-rpc/local-rpc.key`
(directory `0700`, file `0600`, owner-checked on POSIX;
`DRAGPASS_KEEPER_LOCAL_DIR` overrides the directory). Three keys are derived with
HMAC-SHA256: the app pairing key, the native proxy key and the operator command
key. The loopback port is
shared by every OS user, so only a caller holding one of these keys can drive
the owner.

**Pairing.** The pairing link is
`https://app.dragpass.io/#keeper-pair=<pairing key>`; the key rides in the
fragment, which the browser does not send to a server.

|Command|What it does|
|---|---|
|`dragpass-keeper service install`|Installs the per-user service, then opens the pairing link in the default browser.|
|`dragpass-keeper app pair [--no-open] [--origin URL]`|Opens the pairing link again (re-pairing, another browser). `--no-open` prints it instead.|
|`dragpass-keeper app rotate-secret [--no-open] [--origin URL]`|Replaces the local secret and opens the new pairing link. Every browser paired before is unpaired. A running owner reloads the secret on its next request, drops every App session and pending challenge, and answers only the new keys; a native proxy host the owner refuses reads the key again and re-proves.|
|`dragpass-keeper operator recovery-key`|Proves a recovery key for an operator ceremony; see "Operator recovery proof". For DragPass operators only.|

The link is never passed to `open` / `xdg-open` / `rundll32` as an argument,
since other OS users can read process arguments. Keeper writes an owner-only
`pair.html` next to the secret that redirects to the link and opens that file.
When the browser cannot be opened, nothing secret is printed (an installer may
log the output); run `app pair --no-open` in your own terminal.

**App sessions.** The app stores the pairing key and opens a session in two
steps:

|Route|Request|Response|
|---|---|---|
|`POST /v1/session/challenge`|`{}`|`{ challenge, expires_at }` (one-time, 30 s, at most 64 pending)|
|`POST /v1/session`|`{ challenge, client_nonce, proof }`, `proof = HMAC(pairing key, "dragpass-keeper-app-open-v1\n" + origin + "\n" + challenge + "\n" + client_nonce)`|`{ session, csrf, expires_at, owner_proof }`, `owner_proof = HMAC(pairing key, "dragpass-keeper-app-owner-v1\n" + origin + "\n" + challenge + "\n" + client_nonce + "\n" + session + "\n" + csrf + "\n" + expires_at)`|

The challenge is consumed whether or not the proof verifies. The app must check
`owner_proof` before it sends a password or recovery key. The session routes
are typed (`POST /v1/status`, `/v1/request-signature`,
`/v1/app-session-refresh-signature`, `/v1/auth/login/*`,
`/v1/auth/signup/*`, `/v1/auth/recovery-key/reissue-prepare`, and the recovery
and group DEK, chat, key-trust, archive, account, device, group handle and server key
routes below); there is no generic
action route. Every request body, `/v1/session` and `/v1/request-signature`
included, must be exactly one JSON object with only that route's fields: an
unknown field or trailing data is refused (400, or 401 on `/v1/session`), and
the action receives the bytes the App sent, not a re-encoding.
`/v1/app-session-refresh-signature` takes `{ timestamp, nonce, body_sha256,
app_binding, device_id }` and is the exception: Keeper adds the session's
origin and runs `sign_app_session_refresh` on that. It shares
`/v1/request-signature`'s per-session nonce set (409 on a repeat) and 60 s
timestamp window.
`auth_signup_prepare` checks every precondition (a
registered device, password, recovery key) before it writes anything, and
keeps the new device-wrapped DEK in a pending slot that `save_session_code`
promotes together with the signup's pending keypair; a refused or abandoned
signup leaves the personal DEK untouched.

**Recovery and group DEK routes.** Each runs one fixed action with a strict,
route-specific request shape; unknown fields are 400. Every route that takes a
wrap takes its `wrapping_alg` under the action's field name and passes it on.
An absent or unknown one is the action's `validation_error` in a sealed
answer (HTTP 200), also where the route would read a key from the store to
complete the request: the label is checked before that read.

|Route|Action|Route rule|
|---|---|---|
|`/v1/auth/recovery/begin`|`auth_recovery_begin`||
|`/v1/auth/recovery/prepare`|`auth_recovery_prepare`|Stages; see the action.|
|`/v1/auth/org-emergency/seed`|`org_emergency_seed_derive`|Answers only `seed`; nothing is stored.|
|`/v1/operator/recovery-proof/open`|`operator_recovery_proof_open`|No field for a recovery key.|
|`/v1/operator/recovery-proof/result`|`operator_recovery_proof_result`||
|`/v1/auth/signup/abort`|`auth_signup_abort`||
|`/v1/auth/recovery/abort`|`auth_recovery_abort`||
|`/v1/auth/recovery/close`|`recovery_session_close`||
|`/v1/auth/request-key/binding`|`request_key_binding`|Accepts the initiating App login. Keeper derives the account, device and active Ed25519 key locally, checks possession and signs the binding with the account key. No request key is `not_found`; one that cannot be read, or a private key stored without its public key, is `storage_failure`.|
|`/v1/auth/login/pending/sign-alias`|`auth_login_pending_sign_alias`||
|`/v1/auth/login/pending/sign-challenge`|`auth_login_pending_sign_challenge`|No stage or key field: the key is the staged one the server-signed binding names.|
|`/v1/auth/recovery/rewrap-group-dek`|`dek_rewrap_with_old_key_to_self`|No `new_public_key`: the target is always this Keeper's active encryption key.|
|`/v1/auth/password/rewrap`|`dek_rotate_to_device_key`, then `dek_rotate_to_new_password`|`{ password, encrypted_dek_b64, new_password }` → `{ encrypted_dek_b64 }`. The current password must open the server's password wrap (a wrong one is the first action's `crypto_failure`); the answer is the same DEK under the new password. The device-wrapped DEK between the steps is never answered. Both steps run as one unit: no other Native Messaging or App request runs between them.|
|`/v1/account-key/public`|`getpublickey`||
|`/v1/key-transparency/status`|`key_transparency_status`||
|`/v1/key-transparency/monitor`|App-only Keeper handler|Strict body; 8 MiB cap; verifies up to 100 event proofs; 60 s write deadline.|
|`/v1/peer-key/pin`|`peer_key_pin_get`||
|`/v1/group-dek/generate`|`group_dek_generate_and_open`|Takes `{}`; the wrap is to this Keeper's active encryption key, never a caller key.|
|`/v1/group-dek/close`|`group_session_close`||
|`/v1/group-dek/rewrap-for-member`|`dek_rewrap_for_member`|`owner_account_id` and `other_account_id` are required, so the pin is always enforced. `other_encryption_public_key` and `other_encryption_key_signature` pass through. `enrollment_evidence` passes through for a first pin under Key Transparency, and `encryption_key_evidence` for the encryption key. 512 KiB cap.|
|`/v1/account-key/rotate/rewrap-group-dek`|`dek_rewrap_to_pending_key`|Only after rotation prepared a pending key; the route binds the target to that Keeper-held key.|
|`/v1/group-dek/rewrap-for-many`|`dek_unwrap_and_rewrap_for_many`|Only `recipients[]`; the unenforced `recipient_public_keys[]` does not exist here. `encryption_public_key` and `encryption_key_signature` pass through. A recipient without `account_id` must name this Keeper's active signing key or carry `org_archive: true` (at most one); either takes no chain, `enrollment_evidence` or `encryption_key_evidence`. It is the same pin exemption as Native Messaging. An account recipient's `enrollment_evidence` and `encryption_key_evidence` pass through. `grant_context` and `narrow_to_decrypt_only` (0.0.58) pass through. The external action refuses requests without a prepared, signed batch decision before pin or unwrap; App connects current-version rotation and audit relabel batches; each requires its distinct operation-bound decision. 512 KiB cap.|

**Server key refresh route (0.0.61).** The App offers Keeper the
server key set it fetched from `GET /api/v1/system/server-keys`, as the
Extension does over Native Messaging.

|Route|Action|Route rule|
|---|---|---|
|`/v1/server-keys/refresh`|`refresh_server_keys`|The request is the API response's `data` (`{ root_public_key_fingerprint, key_set }`), decoded strictly (an unknown field at any depth is 400) and passed to the action as the App sent it. Every rule of the action applies unchanged (see "Server key distribution"), and the answer is its envelope. 32 KiB cap: eight RSA-4096 entries with an RSA-4096 root signature are already close to 8 KiB.|

A Keeper without this route answers 404; the App then skips the refresh and
keeps whatever set Keeper holds (with no set, the built-in v1).

Every other session route keeps the 8 KiB request cap.

**Device identity routes (0.0.58).** Each runs one action with that action's
own request; unknown fields are 400. None answers key material.

|Route|Action|Route rule|
|---|---|---|
|`/v1/device/id`|`device_id_ensure`|`{ candidate_device_id? }`: the App sends its own old id once. Answers the stored id from then on.|
|`/v1/account/binding`|`account_binding_set`|`{ account_id, alias, renew? }`, after the App checked `/account/me` against `/v1/account-key/public`.|
|`/v1/device/status`|`device_account_status`|`{}`.|
|`/v1/device/signout`|`device_signout`|`{}`. The App's "sign out on this device", after its own chat cleanup and the server's device revocation.|
|`/v1/account/binding/signout`|`account_binding_signout`|`{}`. The App's "log out of all devices", after the server's `POST /account/sessions/revoke-all` succeeded.|

What these give the App origin: an App-origin script (threat model §4.12) can
read the device id, the binding and the account key fingerprint, none of
which is secret, and can rewrite the binding, mark it signed out, or sign the device out. A
rewritten binding makes the Extension try to sign in to the wrong alias,
which fails at the server because the login challenge is signed by this
Keeper's account key and the Extension compares `/account/me` with it; a
sign-out costs a password sign-in on the App. Neither reaches a key.

The server writes an answer within 8 s. `/v1/chat/*`,
`/v1/peer-key/chain-evaluate`, `/v1/key-transparency/monitor`, `/v1/archive/archive_key_split`,
`/v1/archive/archive_quorum_combine_and_rewrap` and
`/v1/archive/archive_quorum_combine_to_staged` get 60 s instead (a room
create verifying 32 KeyPackages, a 200-message display batch, a call queued
behind an Extension request); the read deadline is unchanged.

**App login session fence.** Builds advertising `app_session_fence.v1`
provide paired, sealed POST routes `/v1/account/chat-session/status`,
`/prepare` and `/commit`. Status returns the durable generation and
`preparation_sequence`. Prepare accepts an opaque `intent_id`, the captured
`predecessor_generation` and `after_sequence`; the comparison is serialized
with binding writes. A later prepare supersedes an earlier pending intent.
Commit accepts that intent, `account_id` and `alias`. Repeating the same
intent returns the same random generation. An interrupted commit blocks chat
admission and conditional purge until the original intent completes.
Legacy binding writes cannot replace a confirmed fenced session and return
`chat_session_binding_required` instead. The fenced commit also publishes the
account hint for the Extension; it does not authenticate the Extension.

A normal App logout ends its chat login generation through the paired route
`/v1/account/chat-session/end` (`chat_login_end`, lv75) with the account and
generation it captured. Keeper marks that generation ended only while it is
still current for that account; status then answers `ended: true` with the
same `generation`. An ended generation is refused at chat admission and at
lease claim exactly like a stale one (`chat_session_binding_required`), so a
fresh tab of the profile can no longer re-claim the lease and run
`mls_leaf_abort` or a permit-only action with a permit captured before the
logout. The next sign-in prepares on the ended generation as its predecessor
and its commit clears the mark. The App sends the end after its logout purge
and keeps it pending while Keeper is unreachable; it retries only the captured
account and generation, which is a no-op once a later sign-in committed. The
end does not write the account binding or touch the Extension.
`reset_device_identity` over Native Messaging remains outside this fence (it
is a revocation that needs no App lease; accepted limit).

The App captures the intent before authentication and binds it to the
resulting login session. Cookie refresh may restore only that descriptor
using exact session metadata and rotation equality; it does not prepare a
new login. Binding failure preserves account login but blocks chat reads,
decryption, sends and lease acquisition. A bounded retry reuses the intent.
The App requires this capability and asks for an update on an older Keeper;
it cannot establish this fence through a legacy binding route.

Fenced chat requests carry `X-DragPass-Chat-Login-Generation`, included in
both sealed request and response additional authenticated data as
`<route>|chat-generation:<generation>`. Missing or stale generation is
refused once a fenced session exists. This includes chat read signing,
room-name operations and gated actions. Claims additionally carry a positive
safe-integer `sequence`, allocated per generation and holder before dispatch
under the owning Web Lock. Keeper persists a high-water value in a separate
hashed generation/holder slot under the binding lock: equal or lower claims
are refused, including after release, TTL expiry or process restart. No
arbitrary lifetime limit on tab holders is imposed. Before a holder's first
slot is written, Keeper records the holder in a per-generation index under
the same lock; a claim whose index cannot be read or is malformed is
refused. After a commit to a new generation is durable, Keeper deletes the
earlier generation's indexed slots and then its index. A deletion failure
never fails the commit: the generation stays queued in the chat login state
and is retried at the next commit, with at most 8 generations queued (the
oldest is dropped beyond that). A slot left behind this way is unreachable,
because a claim for any generation other than the current one is refused
before a slot is read. Slots written by a Keeper without the index are not
listed anywhere and stay behind, equally unreachable.

A confirmed commit revokes the previous local runtime. It does **not**
invalidate permits already issued, cancel API requests already sent, or
retract plaintext already obtained. Its receipt explicitly reports
`previous_permits_invalidated:false` and `api_inflight_invalidated:false`.
Consequently a purge marker with no known session generation remains
blocking after fresh login; a successful binding alone cannot retire it.
A marker with a known generation never borrows the profile's newer value.
Old requests cannot purge or claim the new login's runtime. A late local
cleanup clears only its captured IndexedDB namespace, and cancelled storage
opens/transactions cannot recreate that namespace after cleanup.

**Chat runtime lease.** The App and the Extension share one owner, but each
runs its own chat orchestration (outbox, pending Commit retry,
reconciliation), so only one may drive chat at a time. The lease is
process-local and lives in `keystore.App`; it is gone when the owner exits.

|Route|Request|Answer|
|---|---|---|
|`/v1/chat/runtime/claim`|`{ holder_id, epoch?, sequence? }` (`holder_id` base64url, 22..64 chars, one per App browser profile and shared by its tabs, which the Web Lock admits one at a time; per tab where the browser has no Web Locks; `epoch` the one this runtime already holds, omitted by a new runtime)|`{ expires_at, ttl_seconds, epoch, lease_id }` (`lease_id` 0.0.60); or `success: false`, `error_code: chat_runtime_busy`, `data: { holder: "app" \| "extension" }`; or `chat_runtime_revoked` when the sent `epoch` is stale|
|`/v1/chat/runtime/release`|`{ holder_id, lease_id? }` (`lease_id` 0.0.60: the id of the grant being released, base64url, 22 chars)|`{ released }`|

- TTL 60 s, never past the session it was claimed on. A claim with the same
  holder renews; the same holder from another session moves the lease to that
  session (the App reopened its session). Another holder is refused while the
  lease is live.
- **Release names its grant (0.0.60).** Every granted claim, a renewal and a
  move to another session included, answers a new random `lease_id`. A
  release ends the lease only when the holder, the calling session and the
  `lease_id` all match the current grant, checked and cleared in one step;
  otherwise it answers `released: false` and changes nothing. A release
  without `lease_id` (an App before 0.0.60) releases nothing, and the lease
  lapses at its TTL. Why: the App's holder id is shared by the tabs of one
  browser profile, and a release Keeper processes late (its answer lost or
  slow) arrived after another tab, or a later claim of the same session, had
  the lease; a holder-only release ended that newer lease. A client tells
  this Keeper apart by the `lease_id` in the claim answer: without one it
  must not send a release at all.
- The lease ends with its session: `DELETE /v1/session`, session expiry, and
  `app rotate-secret` (which drops every session).
- Gated actions (every action that writes chat state, MLS group state, leaf
  slots or the KeyPackage pool, and the display decrypt): `mls_group_create`,
  `mls_group_discard_unaccepted`, `mls_commit_discard_refused`,
  `mls_conversation_forget_removed`,
  `mls_commit_build`, `mls_commit_confirm`, `mls_process`, `mls_join`,
  `mls_encrypt`, `mls_mark_sent`, `mls_decrypt_batch_for_app_display`,
  both `chat_state_*`, `mls_leaf_declare`, `mls_leaf_promote`,
  `mls_leaf_abort`, `mls_key_package_generate`, and (0.0.56)
  `reset_device_identity`, which has no App route.
- **Epoch (0.0.56).** A claim answers the lease `epoch`, an opaque token of at
  most 64 characters (`<id>.<generation>`). It moves only on a revocation
  (`chat_state_purge`, `reset_device_identity`, from either caller); renewals,
  re-claims, a lapsed lease and a Keeper restart keep it. It is persisted in
  the Keychain slot `chat-runtime-epoch` (not cleared by the reset), and its
  random `id` is made when that slot is first written, so a restart never
  hands an old epoch back (see the write failure case below for the one
  exception). The slot is created only when it is absent or its
  value does not parse. A slot that cannot be read (a locked keyring, a
  refused or failing keychain call) is not an absent one: a claim and a gated
  call answer `storage_failure`, nothing is created or written, the stored
  epoch stands, and the caller keeps what it holds and tries again. It is
  not answered `chat_runtime_revoked`. Limit: Keeper tells absence from a
  failure by what the OS keyring reports, and on macOS go-keyring reports
  some keychain failures ("a default keychain could not be found", "the
  specified keychain could not be found") as an absent item; those still
  create a new epoch.
- An App gated call carries the epoch in the `X-DragPass-Chat-Runtime-Epoch`
  header of the sealed request (the body stays the action's own request; a
  malformed value is 400). Keeper checks, under the request lock every handler
  runs under: no epoch, `chat_runtime_lease_required`; a stale epoch,
  `chat_runtime_revoked`; no live lease for this session,
  `chat_runtime_lease_required`. The check and the handler's write are one
  step with respect to a revocation.
- (0.0.58) **App-only.** A Native Messaging frame (stdio, proxied by another
  host, or a standalone host) running a gated action, or `mls_room_name_open`,
  is refused with `chat_app_caller_required` before its handler runs, with or
  without a live App lease. (0.0.60) So are the ungated chat actions
  (`org_member_removal_sign` since lv78, in every build):
  `mls_leaf_status`, `mls_leaf_handover_sign`,
  `mls_room_name_seal`, `mls_conversation_status`, `mls_epoch_comparison`,
  `mls_rejoin_request_sign`, `mls_leave_request_sign` and
  `mls_device_revoke_sign`. Keeper knows the caller from the transport, never
  from the request. A refused frame records no Extension activity. The
  exceptions are `chat_state_purge` and `reset_device_identity`: logout and
  reset win. A Native Messaging `chat_state_purge` is part of device-wide
  sign-out ("sign out on this device", which also ends the App session):
  the Extension sends it only from that sign-out and its cleanup retry, never
  from its own Extension-only sign-out. They are never refused for a live lease; at admission they move the epoch, drop
  the lease and stamp Extension activity, which keeps the App from claiming
  for 120 s, then run. The moved epoch is written before the action runs:
  when the slot cannot be read or the new epoch cannot be written, the action
  is refused `storage_failure`, the epoch does not move and nothing is
  erased. A `chat_state_purge` moves the epoch only after it erased the state
  it named, so at admission it writes the current epoch back unchanged and is
  refused the same way when that write fails. A revocation applied after its
  change (that purge, a committed chat sign-in) whose write then fails keeps
  the new epoch in memory and writes it at the next use of the epoch (a
  claim, an App gated call, another revocation); until a write succeeds, a
  Keeper restart reads the epoch of before. A committed chat sign-in that
  cannot read the slot replaces it with a new epoch, which revokes every
  earlier one. A refused revocation leaves the epoch exactly as it was,
  including an epoch that still has to be written. An App handler already admitted finishes first; none of
  the old runtime's calls is admitted after. Before 0.0.58 a gated frame was
  refused `chat_runtime_busy` only while an App lease was live, and ran
  otherwise.
- **Chat writes to the server.** The App gets every chat write signed by
  `/v1/request-signature` with the epoch header, right before its fetch. A
  chat write is a non-`GET` whose path is `/api/v1/conversations`, starts with
  `/api/v1/conversations/` or `/api/v1/chat/`, except
  `POST /api/v1/conversations/<id>/state-permit`. Keeper signs one only after
  the same three checks, answering the refusal as a sealed envelope; every
  other path is signed as before. Accepted limit: a chat write signed before a
  revocation and sent after it still lands. Keeper signs timestamps within
  60 s of its clock and ariadne accepts 5 minutes of skew, so the window ends
  at most about 6 minutes after signing, and it only binds where ariadne
  requires the signature (`DEVICE_SIGNATURE_MODE`).
- The fence is per owner process. A Native Messaging host running standalone
  (the owner could not be proven) keeps its own lease, and the App cannot
  reach that Keeper either. Each process loads the epoch once; the
  admission check of a `chat_state_purge` reads the slot again and adopts
  an epoch another process moved, so it never writes an older copy over it.
- `ping` (and `/v1/chat/capability`) lists `app_runtime.v1` in
  `chat_capabilities` when the build has this lease and the `/v1/chat/*`
  routes, so the App can require it; the Extension ignores capabilities it
  does not know.
- Admission and that stamp happen under one mutex, so a claim and an
  Extension revocation at the same instant are ordered. The check runs
  inside the request lock, next to the handler it admits.

**Chat routes.** `/v1/chat/<action>` takes the action's own request (strict
decode: unknown fields and a second JSON value are 400) and passes the exact
bytes to the action, whose own strict decoder still refuses duplicate and
missing keys. The cap is the one the handler enforces: 1 MiB for
`mls_group_create`, `mls_commit_build`, `mls_commit_confirm`, `mls_process`,
`mls_join`; 3 MiB for `mls_decrypt_batch_for_app_display`; 32 KiB for the
rest. The action list is exactly: `mls_group_create`,
`mls_group_discard_unaccepted`, `mls_commit_discard_refused`,
`mls_conversation_forget_removed`,
`mls_commit_build`, `mls_commit_confirm`, `mls_process`, `mls_join`,
`mls_encrypt`, `mls_mark_sent`, `mls_decrypt_batch_for_app_display`,
`mls_room_name_seal`, `mls_room_name_open`, `mls_conversation_status`,
`mls_rejoin_request_sign`, `mls_leave_request_sign`,
`chat_state_read_outbox`, `chat_state_purge`, `mls_leaf_status`,
`mls_leaf_declare`, `mls_leaf_promote`, `mls_leaf_abort`,
`mls_leaf_handover_sign`, `mls_key_package_generate`,
`org_member_removal_sign`,
`mls_device_revoke_sign`, `mls_epoch_comparison`. Any other `/v1/chat/*` path is 404. The only
plaintext answers are the existing chat display carve-out
(`mls_decrypt_batch_for_app_display`, `mls_room_name_open`).

`mls_epoch_comparison` is routed through the typed App Local RPC API and is
App-only (0.0.60): a Native Messaging frame is refused with
`chat_app_caller_required`. The result is a comparison digest, not the MLS
epoch authenticator or key material. It is not exposed to MCP. The registered action count is 110.

|Route|Request|Answer|
|---|---|---|
|`/v1/chat/capability`|`{}`|`ping`'s `{ version, hash, chat_contract, chat_capabilities }` without `path`. Not gated.|
|`/v1/chat/room_row_name_seal`|`{ org_id, conversation_id, plaintext_b64 }` (lowercase non-nil UUIDs, 1..256 UTF-8 bytes)|`{ iv_b64, ciphertext_b64 }`. Keeper generates a Group DEK to its own key, seals with AAD `dragpass.room\|1\|<org_id>\|<conversation_id>\|1`, and closes the handle, as one unit (no other request runs in between, so a `device_signout` cannot close the handle mid-seal); no handle or AAD input exists, so this is not a general encrypt. Not gated.|

**Key-trust routes.** Each passes the action's own request:
`/v1/peer-key/pin-list` (`peer_key_pin_list`), `/v1/peer-key/pin-verify`
(`peer_key_pin_verify`), `/v1/peer-key/safety-number`
(`peer_key_safety_number`),
`/v1/peer-key/chain-evaluate` (`peer_key_chain_evaluate`, 512 KiB),
`/v1/peer-key/policy-get`, `/v1/peer-key/policy-set`. (0.0.60) The actions
behind pin-list, pin-verify, safety-number and chain-evaluate are App-only;
`peer_key_policy_get`, `peer_key_policy_set` and `peer_key_pin_get` also
answer Native Messaging, for the Extension's options page and wrap callers.
There is no forget route: `peer_key_pin_forget` re-TOFUs a changed key, so no
route exposes it, and Native Messaging refuses it as App-only (lv143).
`peer_key_owner_reset` still answers Native Messaging for the Extension options
page.

**Archive routes.** `/v1/archive/<action>` for `archive_key_generate`
(`{ org_id? }`, 0.0.60), `account_archive_key_generate` (`{}`),
`archive_session_begin` (`{ org_id, begin_id? }`), `archive_session_end`
(`{ org_id, fingerprint }`), `archive_session_set_expiry`
(`{ org_id, fingerprint, expires_at }`) (lv90, lv100 F1),
`archive_session_discard` (`{ org_id, fingerprint or stored_digest, confirm_discard }`),
`archive_session_status` (`{ org_id, fingerprint? }`) (lv90),
`archive_session_legacy_discard` (`{ confirm_discard }`, lv90),
`archive_reconfigure_stage` (`{ org_id, operation_id }`, lv90), `archive_key_status`,
`archive_key_rotate_begin`, `archive_key_rotate_abort` (`{ org_id? }`,
0.0.58), `archive_key_rotate_commit` (`{ org_id?, expected_fingerprint? }`),
`archive_key_split`, `archive_split_prepare`, `archive_share_proof_prepare`,
`archive_share_open_proof`, `archive_share_prepare`,
`archive_quorum_rotation_prepare`, `archive_quorum_combine_to_staged`
(512 KiB each), `archive_split_status`, `archive_split_finalize`,
`archive_split_abandon`, `archive_share_rewrap`,
`archive_reconfiguration_session_key_proof`,
`archive_reconfiguration_source_key_proof`,
`archive_recovery_session_key_proof`,
`archive_reconfiguration_supplement_prepare`,
`archive_reconfiguration_supplement_damage_status`,
`archive_reconfiguration_supplement_discard` and
`archive_reconfiguration_supplement_promote`, each with the action's request, decoded strictly and forwarded unchanged,
including its signed decision or receipt. (0.0.60) Every action behind these routes except
`archive_key_generate`, which the Extension's E2E organization fixture still
calls, is App-only: a Native Messaging frame is refused with
`chat_app_caller_required`, so only these route shapes reach them. Two routes
have their own shape (0.0.56), so a member account key is always pin-checked:

- `archive_unwrap_and_rewrap`, exactly one target:
  `{ wrapped_for_archive_b64, wrapping_alg, to_staged_archive_key: true,
  owner_account_id, grant_context, decision }` wraps to the
  staged key of the rotation in progress, which Keeper reads itself (400 when
  nothing is staged); (0.0.58) every shape takes `org_id?`, which picks the
  org's own stage (else the device-wide one) and is passed to the action;
  `{ wrapped_for_archive_b64, wrapping_alg, recipient_public_key,
  recipient_encryption_public_key, recipient_encryption_key_signature,
  owner_account_id, recipient_account_id, rotation_statements?,
  enrollment_evidence?, encryption_key_evidence? }` is a
  break-glass re-grant to a member's account, both ids required, judged by the
  pin (`changed` refuses with `peer_key_changed`). The two encryption key
  fields and the two log proofs are refused with the other two shapes;
  `{ wrapped_for_archive_b64, wrapping_alg, account_archive_public_key, owner_account_id,
  archive_recipient_account_id, grant_context, decision }` is an ownership
  handoff to the named account archive key. The matching prepare request uses
  `recipient_public_key` for that same key.
- `archive_quorum_combine_and_rewrap` (512 KiB):
  `{ app_login, recovery_session_id, rewrapped_shares, wrapped_old_dek_b64,
  wrapping_alg, owner_account_id, recipients, grant_context, decision }`,
  every recipient `{ account_id, public_key, encryption_public_key,
  encryption_key_signature, rotation_statements? }` naming its account; there is no `recipient_public_keys[]`.

Archive share targets require the separate server-signed share authorization
below; they are not authorized by pairing alone. Split preparation retains the
original key and does not complete quorum activation. Archive handoff requires
its own authority contract and remains blocked where that contract is absent.

**Account and device routes.** The App's settings run the account key
rotation and the device wipe. (0.0.60) `rotate_user_keypair_prepare` and
`rotate_user_keypair_promote` are App-only; `rotate_user_keypair_status` and
`rotate_user_keypair_abort` change no key and also answer Native Messaging:

|Route|Action|Route rule|
|---|---|---|
|`/v1/account-key/rotate/status`|`rotate_user_keypair_status`|`{}`|
|`/v1/account-key/rotate/abort`|`rotate_user_keypair_abort`|`{}`|
|`/v1/account-key/rotate/prepare`|`rotate_user_keypair_prepare`||
|`/v1/account-key/rotate/rewrap-group-dek`|`dek_rewrap_to_pending_key`|Only `{ wrapped_for_me_b64, wrapping_alg, grant_context? }`. The target is the pending encryption key of the rotation in progress, which Keeper reads itself (400 when nothing is pending); a self-wrap names no accounts, so no pin applies, as on Native Messaging.|
|`/v1/account-key/rotate/promote`|`rotate_user_keypair_promote`||
|`/v1/device/forget`|`device_key_status`, then `deletedevicekey`|`{}` → `{ forgotten }`. Deletes the device key only when one is stored, so a retry (the server revocation failed after the local wipe) succeeds with `forgotten: false`. The device-wrapped personal DEK left behind cannot be opened without the device key; the next password login writes a new one. The check and the delete run as one unit: no other request runs between them.|

**Group handle routes.** The Secure Message, as the Extension background runs
it. No route takes an AAD or answers a key:

|Route|Action|Route rule|
|---|---|---|
|`/v1/group-dek/open`|`group_session_open`|Opens a grant wrapped to this Keeper's active key into a handle; close it with `/v1/group-dek/close`. `org_id` is optional.|
|`/v1/message/seal`|`group_encrypt_with_aad`|`{ group_handle, org_id, group_id, dek_version, token_expires_at, plaintext_b64 }` (lowercase non-nil UUIDs, 1..512 plaintext bytes). Keeper builds the AAD `dragpass.message\|1\|<org_id>\|<group_id>\|<dek_version>\|<token_expires_at>`; there is no `aad_b64`, so the route cannot seal under another domain.|
|`/v1/message/display-prepare`|`message_display_prepare`|The action's own request; 16 KiB cap.|
|`/v1/message/display`|`group_decrypt_with_aad_for_app_display`|The action's own request; 16 KiB cap. The approved display carve-out: the only App route besides the chat display batch that answers plaintext.|

The App reaches no capability here that its origin did not already reach
through the Extension's admin bridge (`ADMIN_ROTATE_USER_KEYPAIR`,
`ADMIN_FORGET_DEVICE`, `ADMIN_MESSAGE_*`); the
App-origin limit is threat model §4.12.

**Every session request is sealed to the owner that proved itself.** Both
sides derive `session key = HMAC(pairing key,
"dragpass-keeper-app-session-key-v1\n" + origin + "\n" + challenge + "\n" +
client_nonce + "\n" + session + "\n" + csrf + "\n" + expires_at)`. These
newline-joined inputs carry no length prefix, so `client_nonce` must be
canonical unpadded Base64URL of at least 16 bytes: one that only decodes (Go's
decoder skips `\r` and `\n`) is refused with 401. A session
request carries `Authorization: Bearer <session>`, `X-DragPass-CSRF`, and the
body `{ nonce, ct }`: the JSON request AES-256-GCM sealed (key
`HMAC(session key, "aead")`, 12-byte nonce) with AAD
`"dragpass-keeper-app-request-v1\n" + origin + "\n" + session + "\n" + path`.
A 200 answer is `{ nonce, ct }` sealed with AAD
`"dragpass-keeper-app-response-v1\n" + origin + "\n" + session + "\n" + path +
"\n" + request nonce`. The owner refuses a plaintext body, another key, another
route or origin, an unknown envelope field or data after the envelope (403)
and a repeated envelope nonce (409); the app accepts only
an answer that opens. A process that takes the port after the owner exits
(another OS user, a squatter) cannot read a request, cannot answer one, and
cannot open a new session; the app sees a failure and has to open a session
again, which needs the pairing key. `DELETE /v1/session` carries no body.

**Native Messaging proxy (protocol 2).** A Chrome-launched host that cannot
bind the port proves the owner with
`GET /v1/native-proxy/health?challenge=<b64url, 16+ bytes>`; the owner answers
with its random `instance` and `proof = HMAC(HMAC(proxy key, "health"),
"dragpass-keeper-native-proxy-health-v2\n" + challenge + "\n" + instance)`.
Each message is AES-256-GCM sealed (key `HMAC(proxy key, "aead")`) as
`{ instance, ts, nonce, ct }` with AAD
`"dragpass-keeper-native-proxy-request-v2\n" + instance + "\n" + ts`; the owner
refuses a timestamp outside ±60 s, a repeated nonce, or another instance (409,
refused before running, so the host re-proves and retries once). Responses are
sealed with AAD `"dragpass-keeper-native-proxy-response-v2\n" + instance + "\n"
+ request nonce`. When the owner took a request and no valid answer came back
(the connection failed after the request was written, the wait ran out, or
the answer did not open), the host answers a
`credential_http_request` or `credential_exec_request` with
`credential_outcome_unknown` under the request's `request_id`: the owner may
have run it. A frame for which no owner could be reached is answered `owner_unavailable` under its `request_id` (see "When the owner exits"). Any other failure is the plain `Keeper owner request failed`. The proxy and the owner keep a request open 10 s, except the two
credential sinks: 35 s for `credential_http_request` and 65 s for
`credential_exec_request`, their own timeout plus a margin. A
listener that cannot prove the secret (another account's
Keeper, a protocol 1 owner, a port squatter) receives nothing: the host serves
its own stdio instead. E2E mode exists only in a build with the `keeper_e2e`
tag; a release build exits when any `KEEPER_E2E_*` variable is set. With
`KEEPER_E2E_MODE=1` and no `DRAGPASS_KEEPER_LOCAL_DIR`, Keeper never joins the shared address and
`--app-service` refuses to start. An isolated e2e Keeper (both set) may move to
another `127.0.0.1` port with `DRAGPASS_KEEPER_LOCAL_ADDRESS`, so real-process
tests never touch a Keeper the developer runs; the app itself only uses
`127.0.0.1:47623`.

**Operator command channel.** `dragpass-keeper operator recovery-key` uses the
same protocol as the proxy under `/v1/operator-command/health` and
`/v1/operator-command/message`, with the operator command key in the place of
the proxy key, so neither the App's pairing key nor a proxying host opens it.
The sealed messages are `{ op: "read" }`, answered `{ challenge_token, alias?,
wrapped_keeper_b64? }` (the last two only for `record`), `{ op: "complete",
challenge_id, proof, verifier_public_key, verifier_signature? }` (the last one
only for `record`; any other step refuses it) and `{ op: "cancel", challenge_id
}`. None has a field for the recovery key. Before it accepts a completion,
Keeper checks the signed-in account again and verifies the proof over the
request with the given public key. For every step but `record` that key must
have the verifier fingerprint in the request. For `record` the request names no
public key; there Keeper verifies `verifier_signature` with the account's public
key, so the key comes from a holder of the account key. Keeper does not see
whether the RK24 was typed. A process that holds the local secret can read or
cancel the open request, and deliver only what Keeper verifies; it gets no
signature of the account key on this channel. These are not actions: no Native
Messaging frame or App route reaches them.

The limit: the same local secret also yields the App pairing key. With it a
process can open an App session and call `auth_recovery_reissue_prepare` with a
recovery key of its own choosing; Keeper asks for no proof of the old one and
answers with the account's private keys, the signing key and the encryption
key, wrapped together under the new one. The process opens the bundle, signs
the statement for a verifier of its own with the signing key and completes
`record`.
So the recording step is not a defense against a process that holds the local
secret, or against a compromised paired App. What protects the recording from
them is outside Keeper: the server asks for the ceremony's two security key
assertions.
In a `keeper_e2e` build in E2E mode, `KEEPER_E2E_OPERATOR_RECOVERY_KEY_FILE`
names a file that stands in for the terminal; a release build does not contain
it.

The development app origin is accepted only by a `keeper_e2e` build and only
when `DRAGPASS_KEEPER_DEV_APP_ORIGIN` names it. A release build trusts
`https://app.dragpass.io` and the Extension origin alone, and exits at startup
when any `DRAGPASS_KEEPER_DEV_*` variable is set.

### First peer pin with Key Transparency (0.0.57)

The paired App can set `require_transparency: true` on
`peer_key_chain_evaluate` to require an account key traceable to a signed
enrollment in the configured log. Only a successful response with
`transparency_verified: true` and the expected fingerprint confirms that
evaluation. A caller requiring this result must also check the flag on older
Keeper versions. Missing or unusable log trust refuses the evaluation.

On first contact, supply the requester's enrollment proof and, if the key
has rotated, the signed rotation chain and inclusion proof for each link.
A stored pin constrains the chain. A pin established by an MLS leaf or a
rotation with unknown enrollment ancestry still requires enrollment proof.
Keeper can reuse a proven enrollment or a rotation traced to one under
the same log and witness configuration. A change of verifier keys or
freshness policy requires a new proof.
If another observation replaces that evidence with a leaf-only record,
supply the enrollment and any rotations again. An
unexplained change fails the required evaluation and preserves the pin.
This action verifies an account key. Archive share authorization also
requires verification of the device binding and the session-key signature
at the point of release to enforce O2.

When a Key Transparency trust file is active, `dek_rewrap_for_member`,
`dek_unwrap_and_rewrap_for_many`, `archive_unwrap_and_rewrap`, and
`peer_key_chain_evaluate` require `enrollment_evidence` before creating a first
pin for an account. Keeper verifies the signed enrollment statement, expected
account id, exact recipient public-key fingerprint, inclusion proof, checkpoint
signature, witness quorum, and monotonic checkpoint before persisting the pin.
Missing or mismatched evidence refuses the action without creating a pin or
returning a wrapped DEK. With no trust file, the pre-existing behavior remains.
The encryption key needs a proof of its own, see "The encryption key's log
proof".

#### Pinned is not proven (0.0.60)

A pin and a log proof are two separate facts. Several paths store a pin with
no log proof behind it: `mls_join` pins the accounts a Welcome's tree already
holds, an org removal statement pins the signing admin's key, a human
`peer_key_pin_verify` settles a key, and every pin written before this record
existed. Before 0.0.60 the wrap actions took any existing pin of the served key
as enough, so a room creator could put a leaf claiming another account under
its own key into a Welcome, the joiner pinned it, and a later Group DEK wrap to
that account trusted it without a proof, while a Keeper with no pin refused
the same request with `key_transparency_unverified`.

The pin record now carries an optional `key_transparency` entry:
`{ owner_account_id, account_id, fingerprint, source, verified_at }`. It counts
only when its owner, account and fingerprint equal the pin's own, so it cannot
vouch for another owner's view, another account, or a key the pin has since
moved to. It is written only after a log proof verified against the configured
trust:

|Source|When|
|---|---|
|`account_key_enrollment`|The wrap actions or `peer_key_chain_evaluate` verified `enrollment_evidence` for this account and exact key.|
|`mls_leaf_binding`|An entering MLS leaf's leaf-binding statement, which names the account and carries its account key, verified (`mls_group_create`, `mls_commit_build`, `mls_process`, `mls_commit_confirm`). A leaf a Welcome's tree already holds records none.|
|`account_key_rotation`|A rotation chain whose every link was proven moved a pin whose previous key was itself proven. A chain that starts at an unproven key moves the pin but records no proof.|

A pin without a matching entry is unproven. Pins written before 0.0.60 have no
entry and are unproven; nothing marks them proven after the fact. A human
verification leaves the pin unproven unless a proof was already recorded for
that exact key.

When a trust file is configured, `dek_rewrap_for_member`,
`dek_unwrap_and_rewrap_for_many`, `archive_unwrap_and_rewrap`,
`archive_quorum_combine_and_rewrap` and `peer_key_chain_evaluate` apply one
rule after the pin state machine has allowed the key: the pin they are about to
persist must be proven. If it is not, the request's `enrollment_evidence` must
verify for this account and the observed key; otherwise the action is refused
with `key_transparency_unverified`, returns no wrap, and leaves the pin as it
was. A key that differs from the pin still needs a valid rotation chain and its
proofs, and otherwise ends in `peer_key_changed`, as before. With no trust file
nothing is required and nothing changes. The MLS actions themselves do not
apply this rule: they record a proof when one verified and never refuse for a
missing one.

`peer_key_pin_get` and `peer_key_pin_list` report the result as
`key_transparency_verified`, and the App and the Extension fetch the
enrollment proof for a wrap to a pin of the served key that reports `false`.

What this does and does not do: it stops trust that no log proof established
from propagating into DEK wrapping. It does not solve first-contact identity
verification in MLS. `mls_join` still accepts and pins the accounts of a
Welcome's tree on first use without a proof, and chat with such a member works
as before; only a Group DEK wrap to that key asks for the proof. A peer whose
key rotated after an unproven pin has no enrollment proof for its current key,
so a wrap to it is refused under a trust file until a proven path exists, the
same as for a Keeper meeting that key with no pin at all. Without independent
witnesses a log proof is still a server-side record (see "Key Transparency").

#### The statement of a leaf binding

The log holds a statement of kind `mls_leaf_binding` for each accepted leaf
declaration:

```text
dragpass.kt.statement|1|mls_leaf_binding|<account_id>|<device_id>|<signature_key>|<signature_key_alg>|<signature_key_fingerprint>|<not_before>|<not_after>|<reason>|<signature>|<account public key PEM>
```

Each of the ten fields is unpadded Base64url. `signature_key` and `signature`
are encoded as their standard Base64 text, `not_before` and `not_after` as
decimals, and the PEM as its exact bytes. Keeper verifies such a statement
only when it has exactly these ten fields, the account is the expected one,
the declaration is valid by the rules of "MLS leaf declaration and leaf
verification" (`signature_key_alg` included), its signature verifies under
the carried account key, and encoding the fields again gives the same bytes.
A statement of the earlier form, nine fields without the label, does not
verify, and `key_transparency_monitor` refuses the whole batch that contains
one. Logs that hold such statements are development logs and are recreated.

#### The encryption key's log proof

The log holds a statement of kind `account_encryption_key` for each encryption
key an account's signing key vouched for:

```text
dragpass.kt.statement|1|account_encryption_key|<account_id>|<signing_fp>|<encryption_fp>|<alg>|<signing key PEM>|<signature>
```

Each of the six fields is unpadded Base64url. The first four are the fields of
the signed text in "An account's two keys". The PEM is the signing key's exact
bytes, final newline included, and the signature is its raw bytes, not its
Base64 text. Keeper verifies such a statement only when the account is the
expected one, both fingerprints are lowercase hex and differ, the label is the
one of the account encryption key, the PEM hashes to the signing fingerprint,
the signature verifies under it over the signed text, and encoding the fields
again gives the same bytes.

With a trust file, `dek_rewrap_for_member`, `dek_unwrap_and_rewrap_for_many`,
`archive_unwrap_and_rewrap`, `archive_quorum_combine_and_rewrap` and
`peer_key_chain_evaluate` with an encryption key ask for the proof of this
statement. They do so after the signing key was accepted and proven, the
statement verified and the key was not a second one under the same signing key:

1. The pin records a proof for exactly this signing key and encryption key: it
   is accepted and the request's evidence is not read. This also holds while
   the trust file is unusable and after the trust configuration changed, as it
   does for the signing key in a wrap. `peer_key_chain_evaluate` with
   `require_transparency` proves the signing key again under the current
   configuration, but accepts the recorded proof of the pair.
2. The trust file is unusable: `key_transparency_trust_invalid`.
3. Otherwise `encryption_key_evidence`, the same structure as
   `enrollment_evidence`, has to prove the leaf Keeper rebuilds from the
   request. Evidence that is missing, or is for another account, signing key,
   encryption key or label, is `key_transparency_unverified`. A fork, a
   rollback or a failing consistency proof is `key_transparency_fork`.

A refusal writes no pin for any recipient of the call and leaves the checkpoint
as it was before that proof. Checkpoints verified for earlier proofs of the
call stay, so the caller sends every proof of one call under one checkpoint.
How the signing key was proven does not matter: a pin proven only by an MLS
leaf, or by a rotation, still needs this proof. This Keeper's own account and
the org archive key need none. Without a trust file nothing is asked; a
recorded proof for this pair is kept and any other is dropped.

An account without this leaf cannot be wrapped to under a trust file. It gets
one with its next rotation.

The pin records the accepted key and its proof apart from `key_transparency`,
which an entering MLS leaf replaces:

```json
"encryption_key": {"signing_fingerprint": "<hex64>", "fingerprint": "<hex64>"},
"encryption_key_transparency": {
  "owner_account_id": "<uuid>", "account_id": "<uuid>",
  "signing_fingerprint": "<hex64>", "fingerprint": "<hex64>", "verified_at": 1700000000
}
```

`encryption_key` counts only while its `signing_fingerprint` is the pin's
`fingerprint`. The proof counts only when it is for the pin's owner, account,
`fingerprint` and accepted encryption key, which is what
`encryption_key_transparency_verified` reports.

`encryption_key_evidence` needs an account: `other_account_id`, a recipient's
`account_id`, `recipient_account_id`, or in `peer_key_chain_evaluate` the
`encryption_public_key`. Anywhere else it is `validation_error`, and
`dek_rewrap_to_pending_key` refuses it with `not_found`. The request digest of
`group_rewrap_prepare` covers it. In the member digest the field follows
`enrollment_evidence` and is `null` when absent; in the batch, archive and
combine digests an absent one contributes nothing. Evidence changed between the
prepare and the wrap is `not_found`, before a pin is read.


### Archive share rewrap authorization

Archive-share decisions use the distinct `dragpass.archive.share.rewrap|2`
domain. After that prefix, each field is encoded as `|<UTF-8-byte-length>:<value>`
in this order: challenge, account ID, device ID, login token ID, session-issued
nanoseconds, organization ID, recovery-session ID, quorum configuration ID,
request digest, issued-at seconds, expires-at seconds, server key version,
purpose, split operation ID and requester proof digest. For ordinary recovery,
the operation ID is empty. The proof digest is the lowercase hex SHA-256 of
the length-prefixed `dragpass.archive.requester-proof|1` encoding of the
wrapped key and ciphertext, without the label. For reconfiguration, the operation ID matches
the prepared source operation. Both purposes require the encrypted attachment.
The validity window is ten seconds. Keeper checks the configured server signing
key, local challenge deadline and current binding before consuming the challenge
and accessing the private key. Concurrent execution admits one caller only.

The paired App prepares and executes with the selected pending card's
`recovery_target` (requester account ID, group ID and DEK version), or with
the source card's `split_operation_id` and `source_target` (requester account ID,
configuration digest and explicit zero-based session round). The signed
decision must match the challenge purpose. The attachment is wrapped to the approver's
registered archive key. Keeper opens it locally, authenticates the signed
account enrollment and necessary rotations against its configured log and
witnesses, and verifies the logged, account-signed binding of the requester
device's Ed25519 key. It verifies that key's signature over the requester,
device, organization, reserved session ID, group, DEK version and SHA-256
of the recipient key's SPKI. The prepare response may include `requester_pin_fingerprint` for a pin
whose enrollment Keeper proved under the current trust configuration. The
API may use that hint to send the rotation suffix. Keeper verifies against
the pin it reads at release. The device's strict peer policy applies at
release. For a source approval, Keeper verifies the distinct source-key
signature over the requester account, device, organization, operation, session,
configuration digest, journal round and recipient SPKI fingerprint. The
configuration digest and round in the attachment must match the selected
card. All these checks precede decryption of the share.

The SHA-256 request digest covers the domain `dragpass.archive.share.request|1`
and the same length-prefixed encoding of account ID, organization ID,
recovery-session ID, wrapped-key Base64, ciphertext Base64 and the exact session
public-key PEM. Ariadne reconstructs these inputs from the stored participant
share and pending recovery session. It checks current login, membership,
configuration, active archive key, registered receiving key and absence of an
approval. Authorization and its audit event commit together with the account,
group and organization decision horizons. A changed target or source cannot be
authorized merely by declaring a matching digest.

Quorum cancellation, approval, configuration deletion and receiving-key updates
wait for previously issued share authority to expire before committing. Existing
account, membership, organization and archive-key revocation fences also cover
this decision. A wait failure leaves the attempted state change uncommitted.
This gate does not authorize direct archive regrant, key splitting or quorum
combine. Those operations require their own authority contracts. Older callers
without a decision are refused; newer callers do not fall back when preparation
or the server endpoint is unavailable.

### Archive split authorization, share-open proof and finalization

All formats below use the length-prefixed canonical encoding of "Archive share
rewrap authorization": the domain, then `|<UTF-8-byte-length>:<value>` per
field. Integers are decimal. Digests and fingerprints are 64 lowercase hex
characters. Decisions are signed by the configured server signing key, verified
by Keeper with the decision's server key version, and valid for exactly ten
seconds (`expires_at - issued_at = 10`). Challenges and the server nonce are
unpadded base64url of 32 bytes.

Fingerprints. The archive key PEM fingerprint is `hex(SHA-256(public key PEM
as stored))`, the value `archive_key_split` returns as `key_fingerprint`. The
archive key SPKI fingerprint is `hex(SHA-256(PKIX DER))` of the parsed key.
A recipient key fingerprint is `hex(SHA-256(recipient PEM bytes as sent))`.

Split request digest: SHA-256 hex of domain `dragpass.archive.split.request|1`
with account ID, organization ID, operation ID, config digest, threshold N, the
recipient count M, then for each recipient in order its account ID and key
fingerprint.

Split decision (`dragpass.archive.split.decision|1`), field order: challenge,
account ID, device ID, login token ID, session-issued nanoseconds, organization
ID, operation ID, config digest, archive key PEM fingerprint, archive key SPKI
fingerprint, threshold N, recipient count M, then each recipient's account ID
and key fingerprint in order, request digest, issued-at seconds, expires-at
seconds, server key version. JSON carries the recipients as
`recipients: [{ account_id, key_fingerprint }]` and
`session_issued_at_nanos` as a decimal string.

For a target that was never registered, the paired App obtains an
`unregistered_closure` from the owner's operation status response. It shows the
locally observed public key fingerprint and requests explicit confirmation.
The abandon request carries `org_id`, the signed statement, `confirmed: true`
with `expected_fingerprint` and the `expected_login_generation` returned as
`login_generation` by the local status lookup. A new login requires fresh confirmation.
The canonical signature domain is
`dragpass.archive.reconfiguration.closed-unregistered|1`. The fields in order
are operation ID, organization ID, requester account, requester device, source
configuration digest, terminal status and signing key version.

Under the keychain process lock, Keeper matches the requesting account and
device to the journal, the operation to the statement, and the confirmed
fingerprint to the journal and staged public key. A local split journal
contradicts the unregistered statement and prevents disposal, except a
journal whose split write was interrupted (state `writing`): its shares were
never returned, and the cleanup removes it with the target. Signed-out,
ownerless, mismatched and unreadable records are preserved. An interrupted
deletion retains the confirmed public facts for an idempotent retry. A
completed marker prevents a delayed stage from recreating the operation.
Status reports `none` when no journal or staged public key is visible. A private-only
orphan is preserved and blocks staging. A completed journal with a missing key
half also blocks restaging. Existing ownerless journals do not gain ownership on retry. The registered
target closure continues to use the existing v2 receipt.

The reconfiguration split decision encoder uses the domain
`dragpass.archive.split.decision|2`. The prefix through operation ID
and the suffix from threshold N through server key version follow the
v1 field order. Between them, the signed fields are `kind` (exactly
`reconfiguration`), `config_digest`, `source_config_digest`,
`target_key_fingerprint` (PEM), `target_key_spki_fingerprint` and
`active_key_spki_fingerprint`, in that order. The active key fingerprint
identifies the existing key. Both target fingerprints identify the staged
key. For this request the App sends `kind=reconfiguration` and the v2 payload
in `reconfiguration_decision`. It omits the v1 `decision` field. The
challenge binds the SHA-256 hex of the length-prefixed v2 request domain
`dragpass.archive.split.request|2`, the kind and the v1 request digest.
Keeper matches the target to the operation's staged key under the process
lock before splitting it.

Proof key. For each share, `seed = HKDF-SHA256(ikm = x || y (the serialized
share as wrapped), salt = empty, info, 32 bytes)` with `info` the canonical
`dragpass.archive.share.proof-key|1` with operation ID and share index; the key
pair is `ed25519.NewKeyFromSeed(seed)`. `proof_public_key` is the standard
padded Base64 of the 32-byte public key and `proof_key_alg` its label,
`ed25519`. The seed and private key are zeroized
after use.

Share digest: SHA-256 hex of domain `dragpass.archive.share.envelope|1` with
share index, `wrapped_key` Base64 and `ciphertext` Base64 as sent. It is not a
digest of any JSON serialization of the envelope and does not cover
`wrapping_alg`. The envelope's stored and nested JSON form has the member
order `wrapped_key`, `ciphertext`, `wrapping_alg`; the shared fixture
`algorithm-labels-v1.json` pins it with a digest.

Shares digest: SHA-256 hex of domain `dragpass.archive.split.shares|1` with the
share count, then for each share in split order its index, share digest and
proof public key, without the labels.

Proof request digest: SHA-256 hex of domain
`dragpass.archive.share.open-proof.request|1` with account ID, organization ID,
operation ID, config digest, share index, share digest and proof public key.

Share-open proof decision (`dragpass.archive.share.open-proof.decision|1`),
field order: challenge, account ID, device ID, login token ID, session-issued
nanoseconds, organization ID, operation ID, config digest, archive key SPKI
fingerprint, person ID, share index, share digest, proof public key, server
nonce, request digest, issued-at seconds, expires-at seconds, server key
version. Keeper checks the operation, organization, account, share index,
config digest, proof public key and share digest against its request and does
not interpret the person ID; the server verifies it.

Proof statement signed with the share proof key
(`dragpass.archive.share.open-proof|1`), field order: server nonce, operation
ID, config digest, archive key SPKI fingerprint, organization ID, person ID,
account ID, device ID, share index, share digest, proof public key, decision
expires-at seconds. The response is the standard Base64 Ed25519 signature.

Finalization receipt (`dragpass.archive.split.finalized|1`), field order:
operation ID, organization ID, archive key SPKI fingerprint, config digest,
shares digest, finalized-at Unix seconds, server key version. JSON:
`{ operation_id, org_id, archive_key_spki_fingerprint, config_digest,
shares_digest, finalized_at, server_key_version, signature }`.

Closure receipt (`dragpass.archive.split.closed|1`), field order: operation ID,
organization ID, status (`cancelled`, `expired` or `invalidated`), archive key
SPKI fingerprint, server key version. JSON: `{ operation_id, org_id, status,
archive_key_spki_fingerprint, server_key_version, signature }`.

Receipts carry no expiry; Keeper accepts them only against its split journal
and, for finalization, the org's current archive public key. Split, proof and
share-rewrap challenges live in separate process-local stores, so one kind
never satisfies another. A malicious server can still authorize any split or
confirm any finalization; the coordinator Keeper holds the whole key at split
time and derives every proof key.

### Quorum combine authorization boundary

`/v1/group-dek/rewrap-prepare` accepts `combine` for operation
`quorum_combine` and source kind `archive_quorum`. Preparation requires the
live account/device binding, login token identity, recovery-session UUID, grant
context and ordered named recipients. It stores a bounded one-use challenge.
The request commitment covers the entire combine request except the decision,
including encrypted shares and their labels, recovery-session ID, source grant
and its label, policy and peer verification evidence, under `dragpass:archive-combine-request:v1`.
The source commitment is SHA-256 of the JSON string array containing
`dragpass:archive-combine-source:v1`, the recovery-session UUID, canonical
standard-Base64 archive-wrapped DEK, then each ordered approval envelope
(wrapped key, ciphertext). Ariadne reconstructs this commitment from stored
rows, so an opaque full-request digest cannot authorize substituted shares.
Ariadne checks current owner, participants, recipient keys, the ready session,
active historical configuration, grant policy and expiry before reserving the
revocation horizon. Existing account approvals do not prove distinct people.

`archive_quorum_combine_and_rewrap` requires that prepared challenge and a
matching server-signed Group rewrap decision for this distinct operation.
Member or share decisions cannot authorize combine. Signature, request and
live binding checks precede peer-pin mutation and session-private-key reads.
The decision is consumed once and output is withheld if the authority expires
during reconstruction. Missing authority is refused without a compatibility
fallback. The normal recovery caller must prepare the exact request and obtain
its online decision before executing combine.


### Recovery-session key expiry

Each organization's recovery-session private key slot
(`org_archive_session_private_key:<org_id>`) carries its own expiry, so a
session the App never ends (a crash, a closed tab, a lost network) cannot
leave a usable session key behind. Keeper does not rely on the App or the
server reporting that a session ended.

- **Request login.** Every paired slot action and final combine carries
  `app_login` with the initiating `account_id` and 16-byte Base64URL
  `generation`. Keeper checks them against its device binding under the
  process lock. They identify delayed requests from an earlier login.
  Authentication of the paired App and verification of server decisions
  are separate checks.
- **Record.** One keyring write stores
  `dragpass-archive-session-v3 expires_at=<unix> begun_at=<unix> fp=<hex> begin_id=<uuid or -> account=<uuid> generation=<binding generation> account_fp=<hex>`
  followed by a newline and the private PEM. Keeper records the locally
  bound account, numeric binding generation and active account public key
  fingerprint. A resend also matches organization and begin ID.
- **Authorization.** An ended, signed-out or superseded login receives
  `archive_session_login_unavailable`. A different owner receives
  `archive_session_other_owner`. A private record whose owner cannot be
  established, including a v2 record, receives `archive_session_owner_unknown`.
  These refusals omit slot data. A record with unknown ownership survives
  cleanup and explicit discard. Combine also requires the account in the
  signed decision to match and rechecks ownership before releasing output.
- **Trust.** A verified owner's record has a trusted expiry only if the
  fingerprint matches the public half, the times are canonical, begin is
  no later than the current time, and expiry lies between begin and begin
  plus 30 minutes. Begin stores the public half before the private record.
  An owner-bound record with inconsistent times or mismatched halves is
  preserved on use and on sweep. Its owner can confirm discard by the
  fingerprint reported by status.
- **App logout.** The paired route `/v1/account/login/end` takes
  `account_id` and `generation`. When the login commit answer is missing,
  the App can instead send its original `intent_id` and preparation
  `after_sequence`. Keeper settles that notification if the intent is the
  current committed login or can no longer be prepared at that sequence.
  A pending or unrecognized intent without that evidence stays unconfirmed.
  It marks a matching App login ended for
  archive operations and returns `{ settled: true }` for a recorded end,
  a duplicate or a superseded login. The device binding and Extension
  login remain intact. An interrupted login transition or storage failure
  requires retry with the original identity.
- **Deletion.** A slot is deleted all or reported: the private half first,
  then the public half, then the index entry. If the private half cannot
  be deleted nothing else is touched, the slot keeps its classification,
  and the request answers `storage_failure`; if the public half cannot be
  deleted after it, no private key remains, only the public half and the
  index entry (an absent slot), the request answers `storage_failure`, and
  the next sweep removes them. A failure removing the index entry is not
  reported (a sweep drops an entry without a private record). The sweeps
  log a line without key material and retry on their next run.
- **Lock.** An action that cannot take the keychain process lock answers
  `storage_failure` and has read and written nothing.
- **Upper bound.** `archive_session_begin` sets the expiry to begin + 30
  minutes. The server session lives 30 minutes from its open, and the open
  follows begin, so the slot ends no later than the server session even when
  the App never reports `expires_at`; it may end up to the begin-to-open gap
  earlier. `archive_session_set_expiry` can only move it earlier, so a
  missing or forged server `expires_at` never keeps the key past the bound.
- **Organization scope.** Every action names the organization it acts on
  (`org_id`, or the combine's `grant_context.org_id`) and reads, shortens,
  ends or deletes only that organization's slot. A `fingerprint` is compared
  with that organization's session public key only, so a request for one
  organization carrying another organization's session fingerprint answers
  `not_found` (`set_expiry`) or `ended=false` (`end`) and changes nothing.
- **Session index.** The keyring cannot be listed. The original
  `org_archive_session_index` item and its numbered overflow items
  (`org_archive_session_index:1`, `:2`, ...) carry version 1 JSON
  (`{"v":1,"orgs":[...]}`). Each new item fits the 2560-byte platform
  limit. Begin indexes a slot before writing it. Deletion drops its index
  entry afterwards. An empty interior page stays in place so a sweep can
  reach later entries. Older Keepers see only the original item and check
  expiry at use. A newer Keeper can still read overflow when an older
  Keeper removes the original item. Status reads never repair the index.
  A sweep skips an unreadable index. Begin can replace an unreadable
  original item, but refuses an unreadable overflow page. Every use still
  enforces the slot's own expiry.
- **Serialization.** Begin's index and slot writes and every
  read-check-delete or read-check-write of a slot, the index or the
  device-wide slot (use, `archive_session_set_expiry`, `archive_session_end`,
  `archive_session_discard`, `archive_session_status`, the startup and
  periodic sweeps, `archive_session_legacy_discard`) run under the keychain
  process lock, so a Keeper process that starts while another one begins a
  session never deletes the new session on the strength of an earlier read,
  and concurrent begins of different organizations never lose an index
  entry. RSA generation runs outside the lock, and begin takes its whole
  decision again under the lock on a fresh read right before it writes, so
  two begins never both store a key and a begin never overwrites a live one.
  The combine reads the slot again under the lock right before output and
  compares the private key independently of its expiry header. A shortened
  expiry permits output until that instant. At the boundary the current
  trusted expiry applies. A replacement key stays untouched.
- **Use.** Every action that reads a session private key
  (`archive_quorum_combine_and_rewrap`, `archive_session_set_expiry` after its
  fingerprint matched) judges the slot against Keeper's clock first. At or
  after a trusted expiry the slot is deleted and the action answers
  `archive_session_expired`. The combine judges the slot again, under the
  lock, right before output. The
  session actions read slots for nothing else, and
  `archive_session_status` only reports.
- **Sweeps.** The Keeper process sweeps every indexed organization's slot
  once at startup, before it serves any action, and then every minute while
  it runs. A sweep deletes only a trusted slot whose expiry has passed and
  judges each slot on its own expiry; untrusted slots and the device-wide
  slot stay.
- **Device-wide slot.** The slot of Keepers before lv90 is outside all of
  this: it is never read as a session key, never indexed, swept, ended or
  shortened, whatever it holds. It is preserved even after explicit confirmation (see "Device-wide recovery-session slot
  before lv90").
- **Clocks.** The server's `expires_at` is compared with Keeper's clock. A
  device clock ahead of the server ends the slot early; one behind it is
  still held to the begin + 30 minute bound measured on Keeper's own clock.
- **Known limits.** Classifying a slot does not parse its private key, so
  a record whose header fingerprint matches the public half while the
  private PEM is another key (possible only by editing the keychain) reads
  as `live`; the combine then fails closed (`crypto_failure`, no output).
  A begin carrying the `begin_id` of a session that has since ended (or
  been discarded) is not a resend: it stores a new key, which then makes
  the next begin `archive_session_active` until its expiry or a confirmed
  discard. Serialization across separate Keeper processes has been tested
  in-process (the same lock) but not with real separate processes, and the
  session slot behavior has not been run on Windows.
- **Limits.** The expiry limits only this Keeper's copy of the session key. It
  does not revoke envelopes, combine inputs or reconstructed keys a client
  already obtained.

### Direct archive member regrant authorization

`/v1/group-dek/rewrap-prepare` accepts `archive` for operation
`archive_member_regrant` and source kind `stored_archive`. Its explicit organization
must match the grant context. The request includes a named owner and recipient,
registered recipient public key, source envelope, grant context and any peer-key
verification evidence. The full request excluding `decision` is committed under
`dragpass:archive-member-regrant-request:v1`.

The external `archive_unwrap_and_rewrap` handler validates the matching signed
Group rewrap decision and consumes its prepared challenge before pin mutation
or archive-key unwrap. It rechecks expiry before returning encrypted output.
The App obtains the decision using the same login token used for preparation;
it never falls back to an unsigned request. The API requires the current owner,
owner-solo Keeper custody, an active stored archive grant, and the recipient's
current organization/group membership and registered key. Issuance reserves
revocation horizons and records the break-glass access in the same transaction.

This member decision cannot authorize archive-key rotation, ownership handoff,
or quorum combine. Those callers need distinct operation contracts; missing
or incompatible authority is refused.


### Archive ownership handoff authorization

Operation `archive_handoff` uses source kind `stored_archive`, a named owner
and `archive_recipient_account_id`, and commits the exact request under
`dragpass:archive-handoff-request:v1`. It requires its own prepared challenge
and signed decision before private-key access. Member regrant decisions cannot
authorize this operation. Archive recipient keys do not write member peer pins.
The API checks the current owner, active organization membership, the registered
account archive public key, and the stored owner-solo archive grant. The target
need not already belong to the grant's group. Final handoff submission rechecks
authority, source keys/grants and recipient key under transaction locks and waits
out previously issued organization decisions before replacing grants.


### Staged archive rotation authorization

Operation `archive_rotation` uses `stored_archive` and commits the exact request
under `dragpass:archive-rotation-request:v1`. The named owner is the recipient
identity. Preparation includes the expected `recipient_public_key` and
`to_staged_archive_key: true`; execution over App RPC selects that organization's
current staged public key itself. Keeper checks the public stage during prepare
and after decision verification before private-key use. A replaced stage, absent
owner, absent context or unsigned request returns no wrapped grant. No peer pin
is written for the staged archive key.

The server checks current ownership, owner-solo source custody, the stored source
grant and its lifetime, and reserves the existing revocation horizons. Its signed
fingerprint is a commitment to the requested stage, not server proof of custody;
Keeper enforces local custody. Final server rotation rechecks active owner
membership and organization ownership under its transaction locks. The App
requires org-scoped Keeper support and never retries as an unsigned rotation.
