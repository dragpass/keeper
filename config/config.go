package config

const (
	Service                  = "com.dragpass.keeper"
	DeviceKey                = "device_key"
	PersonalDeviceWrappedDEK = "personal_device_wrapped_dek"
	PendingPersonalKeyBundle = "pending_personal_key_bundle"
	// PendingSignupPersonalDEK holds the device-wrapped DEK an App signup
	// prepared. It becomes the personal DEK only when save_session_code
	// promotes the signup's pending keypair.
	PendingSignupPersonalDEK = "pending_signup_personal_device_wrapped_dek"
	// PersonalDEKCommitment is the hash by which Keeper knows the account's
	// personal DEK. Only a signup or a recovery sets it; the two pending items
	// wait for the promotion of the account keys they were staged with.
	PersonalDEKCommitment                = "personal_dek_commitment"
	PendingSignupPersonalDEKCommitment   = "pending_signup_personal_dek_commitment"
	PendingRecoveryPersonalDEKCommitment = "pending_recovery_personal_dek_commitment"

	// The account's two key pairs (docs/protocol.md "An account's two keys").
	// keeper_private_key / keeper_public_key is the signing key, the
	// account's identity. The encryption key is the only wrap target. Each
	// private key is its own item because two do not fit one
	// (keychain.ItemValueLimit); the encryption public item also holds the
	// statement by which the signing key vouches for it.
	DragPassKeeperPrivateKey           = "keeper_private_key"
	DragPassKeeperPublicKey            = "keeper_public_key"
	DragPassKeeperEncryptionPrivateKey = "keeper_encryption_private_key"
	DragPassKeeperEncryptionPublicKey  = "keeper_encryption_public_key"

	SessionCode = "session_code"

	// The same four items staged by a signup or a key rotation.
	PendingDragPassKeeperPrivateKey           = "pending_keeper_private_key"
	PendingDragPassKeeperPublicKey            = "pending_keeper_public_key"
	PendingDragPassKeeperEncryptionPrivateKey = "pending_keeper_encryption_private_key"
	PendingDragPassKeeperEncryptionPublicKey  = "pending_keeper_encryption_public_key"
	// PendingSignupPrepareInput binds the staged signup keypair to a slow hash
	// of the prepare input that staged it, so only that input can retry.
	PendingSignupPrepareInput = "pending_signup_prepare_input"
	// A recovery stages its new account keys here, apart from the signup
	// pending slots, until the server accepts it. save_session_code promotes
	// it only when the server's session code opens with it.
	PendingRecoveryKeeperPrivateKey = "pending_recovery_keeper_private_key"
	PendingRecoveryKeeperPublicKey  = "pending_recovery_keeper_public_key"

	PendingRecoveryKeeperEncryptionPrivateKey = "pending_recovery_keeper_encryption_private_key"
	PendingRecoveryKeeperEncryptionPublicKey  = "pending_recovery_keeper_encryption_public_key"

	// Server public keys are stored by version; the root-signed set record
	// names which versions are usable, the active one and their windows.
	// The legacy active version pointer is neither read nor written; a value
	// an older Keeper left there is inert.
	DragPassServerPublicKeyVersionedPrefix = "server_public_key_v"
	DragPassServerPublicKeySetRecord       = "server_public_key_set"
	DragPassServerPublicKeyActiveVersion   = "server_public_key_active_version"
	DragPassServerRootPublicKeyFingerprint = "server_public_key_root_fingerprint"

	// Per-device request-signing key (Ed25519).
	//
	// Completely separate namespace from the account identity keypair
	// (DragPassKeeperPrivateKey). This key must never be used to perform
	// unwrap / login challenge / recovery. Even if key material is confused,
	// the RSA-OAEP / Ed25519 algorithm difference causes immediate failure,
	// but operational debugging becomes hard, so the slots themselves are
	// separated.
	DragPassRequestSigningPrivateKey = "request_signing_private_key"
	DragPassRequestSigningPublicKey  = "request_signing_public_key"

	// Pending slot for request-signing key rotation. `prepare` stores a new
	// key in the pending slot, `promote` overwrites the active slot. `abort`
	// only empties pending (active is untouched).
	PendingDragPassRequestSigningPrivateKey = "pending_request_signing_private_key"
	PendingDragPassRequestSigningPublicKey  = "pending_request_signing_public_key"

	// MLS leaf signature key (Ed25519), one record naming the account and
	// device it was declared for. Not the request-signing key: that one
	// authenticates this device to the server, this one signs every MLS
	// message and is vouched for to peers by a leaf declaration.
	MLSLeafSignatureKey = "mls_leaf_signature_key"

	// The leaf key and declaration mls_leaf_declare minted and ariadne has not
	// yet accepted. A separate entry rather than a field of the active record:
	// two declarations with their account key PEMs exceed the 2560-byte cap
	// Windows Credential Manager puts on one entry.
	MLSLeafSignatureKeyPending = "mls_leaf_signature_key_pending"

	// Per-org Archive / Recovery keypair (RSA-2048).
	//
	// A break-glass recovery key held on the org owner's device. Completely
	// separate namespace from the account identity keypair
	// (DragPassKeeperPrivateKey) — this key is only used to wrap OLD Group DEKs
	// during rotation (defense-in-depth org_owner_archive grant) and never for
	// identity / login / recovery / request signing. The private key never
	// leaves this slot.
	OrgArchivePrivateKey = "org_archive_private_key"
	OrgArchivePublicKey  = "org_archive_public_key"

	// Staging slot for same-device org archive key rotation.
	//
	// archive_key_generate is idempotent, so on the same device it can never
	// produce a genuinely new key. archive_key_rotate_begin instead generates a
	// new keypair into this staging slot while leaving the active slot
	// (OrgArchivePrivateKey) untouched — existing grants can still be re-wrapped
	// with the OLD active key (archive_unwrap_and_rewrap) until the rotation is
	// committed. archive_key_rotate_commit promotes staging → active and clears
	// staging; archive_key_rotate_abort just clears staging.
	OrgArchivePrivateKeyStaging = "org_archive_private_key_staging"
	OrgArchivePublicKeyStaging  = "org_archive_public_key_staging"

	// Org-scoped archive slots (0.0.58): the four names above with ":" and the
	// org id appended. The unsuffixed names are one keypair and one stage for
	// the whole device, which every org on it shared: committing one org's
	// rotation wiped the key the other orgs' grants were wrapped to, and
	// beginning one org's rotation overwrote another org's stage. A request
	// that names its org_id uses these; the device-wide slots stay readable
	// as the fallback for keys created before.
	OrgArchivePrivateKeyPrefix        = OrgArchivePrivateKey + ":"
	OrgArchivePublicKeyPrefix         = OrgArchivePublicKey + ":"
	OrgArchivePrivateKeyStagingPrefix = OrgArchivePrivateKeyStaging + ":"
	OrgArchivePublicKeyStagingPrefix  = OrgArchivePublicKeyStaging + ":"

	// The key a legacy quorum reconfiguration (lv90) stages for an org,
	// beside the active key and the rotation stage, which it never touches.
	// Only the reconfiguration split reads the private half.
	OrgArchivePrivateKeyReconfigurationPrefix = "org_archive_private_key_reconfiguration:"
	OrgArchivePublicKeyReconfigurationPrefix  = "org_archive_public_key_reconfiguration:"

	// The org's reconfiguration journal (lv90): the operation kind, the
	// operation ID and the staged key's fingerprint. One per org, so a stage
	// for another operation is refused instead of replacing this one.
	OrgArchiveReconfigurationJournalPrefix = "archive_quorum_reconfiguration_pending:"

	// Per-account Archive / Recovery receiving keypair (RSA-2048).
	//
	// The key whose PUBLIC half this account publishes to the server-side
	// account directory (account_archive_keys) so it can RECEIVE material
	// wrapped to it: ownership-handoff re-wrapped grants and archive quorum
	// Shamir shares. A separate slot from the org archive keypair
	// (OrgArchivePrivateKey) — the org key is the org break-glass key that
	// archive_key_split deletes when quorum is enabled, while this account key
	// must survive that wipe (it is what the admin unwraps their quorum share
	// with). Never used for identity / login / request signing.
	AccountArchivePrivateKey = "account_archive_private_key"
	AccountArchivePublicKey  = "account_archive_public_key"

	// Peer account key pins (account key trust v1).
	//
	// One entry per (owner account, peer account) pair holds the pinned
	// fingerprint and its trust state; the index chunks make that set
	// enumerable, because SecretStore offers Get / Set / Delete and no
	// listing. Both names are assembled in keychain/peer_key_pin.go — the
	// prefixes live here so every slot the Keeper owns is visible in one
	// file. Not key material: a pin holds a hash of a public key.
	PeerKeyPinPrefix      = "peer-pin:"
	PeerKeyPinIndexPrefix = "peer-pin-index:"

	// The newest MLS leaf declaration this owner has accepted for each peer
	// account (design L2), next to the pins and just as durable. One entry
	// per (owner, account): `mls-leaf-newest:<owner>:<account>`, assembled in
	// keychain/mls_leaf_newest.go. It is what refuses a superseded
	// declaration, whose account-key signature still verifies. Not key
	// material: a timestamp and a hash of a public key.
	MLSLeafNewestPrefix               = "mls-leaf-newest:"
	KeyTransparencyAnchorAccount      = "key-transparency-checkpoint-anchor"
	KeyTransparencyKnownEventPrefix   = "key-transparency-known-event:"
	KeyTransparencyPendingEventPrefix = "key-transparency-pending-event:"

	// Peer key device policy (account key trust v1, strict mode).
	//
	// A single entry, deliberately not owner-scoped: this is a decision about
	// the machine ("on this device, only wrap to keys somebody compared out
	// of band"), not about one account's view of its peers. Two accounts
	// sharing a device share the policy and keep separate pins.
	//
	// The server has no path to it. There is no action that lets a caller
	// read it on the server's behalf either — the two policy actions are
	// wired to the extension options page only.
	PeerKeyPolicyAccount = "peer-key-policy"

	// The owner account this device's pins belong to (account key trust v1,
	// owner TOFU).
	//
	// A single entry, like the policy and for the same structural reason: it
	// is a fact about the device, not about one account's view of its peers.
	// The owner half of `peer-pin:<owner>:<peer>` arrives in the request and
	// originally came from the server (`GET /account/me`), so a server that
	// reports a different account id would send every lookup into an empty
	// namespace where every peer looks new. This slot records the first owner
	// the Keeper ever saw and refuses the ones that disagree.
	//
	// Cleared only by peer_key_owner_reset, which is the single path that
	// lets a device change owners.
	PeerKeyOwnerAccount = "peer-key-owner"

	// Chat conversation state (ADR S4).
	//
	// The keyring holds the two small things and none of the bulk. The seal
	// key is the 32-byte AES key every chat-state file of one owner is sealed
	// under, which is what makes the files alone worthless; the anchor is the
	// {generation, reserved_before, watermark} triple that decides whether a
	// state file has been rewound. The anchor has to live in a *different*
	// medium from the file it judges, otherwise restoring a backup restores
	// the judge along with the accused.
	//
	// Both names are assembled in chatstate/. The anchor's suffix is an HMAC
	// of (owner, conversation) under a key derived from the seal key, so the
	// keyring never carries a conversation id in a slot name.
	//
	// Deleting the seal key is what makes a purge final: an old state file
	// restored afterwards cannot be opened under the key that replaces it.
	ChatStateSealKeyPrefix = "chat-state-seal:"
	ChatStateAnchorPrefix  = "chat-state-anchor:"

	// Archive quorum recovery-session ephemeral keypair (RSA-2048), one per
	// organization: OrgArchiveSessionPrivateKeyPrefix + org_id.
	//
	// Created by archive_session_begin when the org owner (coordinator) opens a
	// break-glass recovery session, and deleted by archive_session_end. Quorum
	// admins re-wrap their Shamir shares to this session public key; the
	// coordinator's Keeper uses this private key to unwrap them in
	// archive_quorum_combine_and_rewrap. A short-lived slot scoped to a single
	// recovery session — never the archive key itself.
	//
	// The server allows one open session per organization, so one device can
	// hold sessions for several organizations at once; a device-wide slot let
	// the second begin replace the first organization's key.
	OrgArchiveSessionPrivateKeyPrefix = LegacyOrgArchiveSessionPrivateKey + ":"
	OrgArchiveSessionPublicKeyPrefix  = LegacyOrgArchiveSessionPublicKey + ":"

	// The device-wide session slot of Keepers before lv90: an ephemeral
	// RSA-2048 pair from archive_session_begin, which the App removes with
	// archive_session_end after a re-grant or a cancel. Its organization is
	// not recorded, so it is never read as a session key or moved into an
	// organization slot. While it exists archive_session_begin refuses
	// (archive_session_legacy_slot_present); only the user-confirmed
	// archive_session_legacy_discard deletes it.
	LegacyOrgArchiveSessionPrivateKey = "org_archive_session_private_key"
	LegacyOrgArchiveSessionPublicKey  = "org_archive_session_public_key"

	// The organizations that may hold a session slot, so the startup sweep
	// can reach every slot without a keyring listing. Organization IDs only.
	OrgArchiveSessionIndex = "org_archive_session_index"

	// This machine's device id (lowercase UUID), the X-Device-ID the App and
	// the Extension both send once they adopt it. Written once by
	// device_id_ensure; only reset_device_identity removes it. Not a secret.
	DeviceID = "device_id"

	// Which account the App last signed in to on this device, as a hint the
	// Extension uses to sign itself in: {v, account_id, alias, generation,
	// signed_out}. Not a secret and not an identity: every sign-in is still
	// judged by the server's answer and this Keeper's active account key.
	AccountBinding = "account_binding"
)
