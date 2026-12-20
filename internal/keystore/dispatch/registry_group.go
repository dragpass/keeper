// Group DEK action registrations.

package dispatch

import (
	"github.com/dragpass/keeper/internal/keystore/handlers"
	"github.com/dragpass/keeper/internal/keystore/proto"
)

func groupActions() map[string]action {
	return map[string]action{
		// The App's recovery: the handle it acts on is opened by an App-only
		// recovery action.
		proto.ActionDEKRewrapWithOldKeyToSelf: wrap(handlers.HandleDEKRewrapWithOldKeyToSelf).appOnlyAction(),

		// Group DEK opaque handle
		proto.ActionGroupSessionOpen: wrap(handlers.HandleGroupSessionOpen).onMCP(),
		// Drops an in-memory handle and reads no keyring item: a client
		// closes its handles when the screen locks or its session ends,
		// which must work, and must raise no prompt, on a locked keyring.
		proto.ActionGroupSessionClose: wrap(handlers.HandleGroupSessionClose).onMCP().withoutKeyring(),

		// Admin-path raw-free composite actions (Group DEK never crosses into JS).
		// App-only: a Group DEK wrapped to a key the caller holds opens bound
		// tokens offline, and organization administration runs in the App.
		proto.ActionGroupDEKGenerateAndOpen: wrap(handlers.HandleGroupDEKGenerateAndOpen).
			appOnlyAction().e2eFixtureOnNative(),
		// Capped rather than plain wrap: both take account key trust fields
		// whose size the caller controls, and the ceiling has to apply before
		// the Group DEK is unwrapped.
		proto.ActionDEKRewrapForMember: wrapCapped(
			proto.DEKRewrapMaxRequestBytes, handlers.HandleAuthorizedDEKRewrapForMember,
		).appOnlyAction().e2eFixtureOnNative(),
		// Account rotation has a separate, Keeper-chosen pending-key target.
		proto.ActionDEKRewrapToPendingKey: wrapCapped(
			proto.DEKRewrapMaxRequestBytes, handlers.HandleDEKRewrapToPendingKey,
		).appOnlyAction(),
		proto.ActionDEKUnwrapAndRewrapForMany: wrapCapped(
			proto.DEKRewrapMaxRequestBytes, handlers.HandleAuthorizedDEKUnwrapAndRewrapForMany,
		).appOnlyAction().e2eFixtureOnNative(),
		proto.ActionGroupRewrapPrepare: wrapCapped(
			proto.DEKRewrapMaxRequestBytes, handlers.HandleGroupRewrapPrepare,
		).appOnlyAction(),

		// decrypt-to-clipboard (Keeper-owned plaintext sink)
		proto.ActionGroupDecryptToClipboard:  wrap(handlers.HandleGroupDecryptToClipboard),
		proto.ActionGroupDisplayPrepare:      direct(handlers.HandleGroupDisplayPrepare),
		proto.ActionGroupDisplayExecute:      direct(handlers.HandleGroupDisplayExecute),
		proto.ActionAuditGroupDisplayPrepare: direct(handlers.HandleAuditGroupDisplayPrepare),
		proto.ActionAuditGroupDisplayExecute: direct(handlers.HandleAuditGroupDisplayExecute),

		// raw Group DEK direct AES-GCM encrypt (mirror of group_decrypt_to_clipboard).
		proto.ActionGroupEncrypt: wrap(handlers.HandleGroupEncrypt),

		// Bound drag tokens: Keeper-built AAD with authenticated expiry.
		proto.ActionGroupEncryptBound:            wrap(handlers.HandleGroupEncryptBound),
		proto.ActionGroupDecryptBoundToClipboard: wrap(handlers.HandleGroupDecryptBoundToClipboard),

		// AAD-binding variant of group_encrypt: binds a canonical context AAD
		// into the GCM tag to prevent ciphertext swap across contexts.
		proto.ActionGroupEncryptWithAAD: wrap(handlers.HandleGroupEncryptWithAAD),

		// Audit-only version actions. Strict decoders, like the message
		// actions: each request is bound into a server signature.
		proto.ActionGroupEncryptAudit:            direct(handlers.HandleGroupEncryptAudit),
		proto.ActionGroupDecryptAuditToClipboard: direct(handlers.HandleGroupDecryptAuditToClipboard),
	}
}
