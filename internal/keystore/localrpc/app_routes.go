package localrpc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/dragpass/keeper/internal/keystore/errs"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/secure"
)

// appRoute is one fixed App action for recovery and group DEK wrapping. The
// request shape is strict and route-specific: fields that would widen the
// underlying action (a caller-chosen wrap target, the unenforced pre-pin
// recipient list) do not exist here, so the App reaches only the enforced form.
type appRoute struct {
	action string
	input  func() any
	// bind turns the decoded input into the action payload. It runs after
	// the strict decode and may consult this Keeper's own state.
	bind func(s *Server, ctx context.Context, input any) (any, error)
	// plainLimit caps the opened request. Zero means maxRequestBytes.
	plainLimit int
	// run replaces the single action for a route Keeper composes itself
	// (several actions, or none). It gets the decoded input and the opened
	// request, whose session a lease-aware route needs.
	run func(s *Server, request appRequest, input any) (proto.BaseResponse, error)
	// shape replaces a successful answer's data, for an action whose answer
	// carries what the App must not receive.
	shape func(data any) any
}

var errAppRouteRefused = errors.New("request refused by the App route")

// appRoutes is every fixed App route. The table is split by domain; a path
// registered twice is a programming error caught at start-up.
var appRoutes = mergeAppRoutes(authLoginRoutes, authAndGroupRoutes, chatRoutes(), peerKeyRoutes, archiveRoutes, accountRoutes, groupHandleRoutes, passwordRoutes, deviceIdentityRoutes, serverKeyRoutes, operatorRoutes)

func mergeAppRoutes(tables ...map[string]appRoute) map[string]appRoute {
	merged := map[string]appRoute{}
	for _, table := range tables {
		for path, route := range table {
			if _, dup := merged[path]; dup {
				panic("localrpc: App route registered twice: " + path)
			}
			merged[path] = route
		}
	}
	return merged
}

var authAndGroupRoutes = map[string]appRoute{
	"/v1/auth/recovery/begin": {
		action: proto.ActionAuthRecoveryBegin,
		input:  func() any { return &proto.AuthRecoveryBeginRequest{} },
	},
	"/v1/auth/recovery/prepare": {
		action: proto.ActionAuthRecoveryPrepare,
		input:  func() any { return &proto.AuthRecoveryPrepareRequest{} },
	},
	"/v1/auth/signup/abort": {
		action: proto.ActionAuthSignupAbort,
		input:  func() any { return &proto.AuthSignupAbortRequest{} },
	},
	"/v1/auth/recovery/abort": {
		action: proto.ActionAuthRecoveryAbort,
		input:  func() any { return &proto.AuthRecoveryAbortRequest{} },
	},
	"/v1/auth/recovery/close": {
		action: proto.ActionRecoverySessionClose,
		input:  func() any { return &proto.RecoverySessionCloseRequest{} },
	},
	"/v1/auth/recovery/rewrap-group-dek": {
		action: proto.ActionDEKRewrapWithOldKeyToSelf,
		input:  func() any { return &proto.DEKRewrapWithOldKeyToSelfRequest{} },
	},
	"/v1/account-key/public": {
		action: proto.ActionGetPublicKey,
		input:  func() any { return &struct{}{} },
	},
	"/v1/key-transparency/status": {
		action: proto.ActionKeyTransparencyStatus,
		input:  func() any { return &proto.KeyTransparencyStatusRequest{} },
	},
	"/v1/peer-key/pin": {
		action: proto.ActionPeerKeyPinGet,
		input:  func() any { return &proto.PeerKeyPinGetRequest{} },
	},
	"/v1/group-dek/generate": {
		action: proto.ActionGroupDEKGenerateAndOpen,
		input:  func() any { return &appGenerate{} },
		bind:   bindGenerateToOwnKey,
	},
	"/v1/group-dek/close": {
		action: proto.ActionGroupSessionClose,
		input:  func() any { return &proto.GroupSessionCloseRequest{} },
	},
	"/v1/group-dek/rewrap-for-member": {
		action:     proto.ActionDEKRewrapForMember,
		input:      func() any { return &appMemberRewrap{} },
		bind:       bindMemberRewrap,
		plainLimit: proto.DEKRewrapMaxRequestBytes,
	},
	"/v1/group-dek/rewrap-prepare": {
		action:     proto.ActionGroupRewrapPrepare,
		input:      func() any { return &proto.GroupRewrapPrepareRequest{} },
		plainLimit: proto.DEKRewrapMaxRequestBytes,
	},
	"/v1/group-dek/rewrap-for-many": {
		action:     proto.ActionDEKUnwrapAndRewrapForMany,
		input:      func() any { return &appManyRewrap{} },
		bind:       bindManyRewrap,
		plainLimit: proto.DEKRewrapMaxRequestBytes,
	},
}

// appGenerate names the version the new DEK will become. The wrap target is
// always this Keeper's own key.
type appGenerate struct {
	GrantContext *proto.GrantContext `json:"grant_context,omitempty"`
}

// appMemberRewrap always names both accounts, so the pin is always enforced.
type appMemberRewrap struct {
	WrappedForMeB64             string                       `json:"wrapped_for_me_b64"`
	WrappingAlg                 string                       `json:"wrapping_alg"`
	OtherPublicKey              string                       `json:"other_public_key"`
	OtherEncryptionPublicKey    string                       `json:"other_encryption_public_key,omitempty"`
	OtherEncryptionKeySignature string                       `json:"other_encryption_key_signature,omitempty"`
	Operation                   string                       `json:"operation,omitempty"`
	SourceKind                  string                       `json:"source_kind,omitempty"`
	Decision                    *proto.GroupRewrapDecision   `json:"decision,omitempty"`
	OwnerAccountID              string                       `json:"owner_account_id"`
	OtherAccountID              string                       `json:"other_account_id"`
	RotationStatements          []proto.KeyRotationStatement `json:"rotation_statements,omitempty"`
	// The peer's enrollment proof, which a first pin needs under Key
	// Transparency (protocol.md, "First peer pin with Key Transparency").
	EnrollmentEvidence *proto.KeyTransparencyEvidence `json:"enrollment_evidence,omitempty"`
	// The log proof of the peer's encryption key, under the same condition.
	EncryptionKeyEvidence *proto.KeyTransparencyEvidence `json:"encryption_key_evidence,omitempty"`
	GrantContext          *proto.GrantContext            `json:"grant_context,omitempty"`
}

type appManyRewrap struct {
	WrappedForMeB64 string                     `json:"wrapped_for_me_b64"`
	WrappingAlg     string                     `json:"wrapping_alg"`
	SourceHandle    string                     `json:"source_handle,omitempty"`
	Operation       string                     `json:"operation,omitempty"`
	SourceKind      string                     `json:"source_kind,omitempty"`
	Decision        *proto.GroupRewrapDecision `json:"decision,omitempty"`
	OwnerAccountID  string                     `json:"owner_account_id"`
	Recipients      []appManyRecipient         `json:"recipients"`
	GrantContext    *proto.GrantContext        `json:"grant_context,omitempty"`
	// NarrowToDecryptOnly — the audit switch retiring a legacy version.
	NarrowToDecryptOnly bool `json:"narrow_to_decrypt_only,omitempty"`
}

// appManyRecipient without an account id is pin-exempt, as it is on the
// Native Messaging path: either this Keeper's own account (its signing key is
// checked here against the active one, and Keeper wraps to its own encryption
// key) or the org archive key, which is an org resource with no
// account to pin (threat model §4.11 accepted gap).
type appManyRecipient struct {
	AccountID              string                         `json:"account_id,omitempty"`
	PublicKey              string                         `json:"public_key"`
	EncryptionPublicKey    string                         `json:"encryption_public_key,omitempty"`
	EncryptionKeySignature string                         `json:"encryption_key_signature,omitempty"`
	RotationStatements     []proto.KeyRotationStatement   `json:"rotation_statements,omitempty"`
	EnrollmentEvidence     *proto.KeyTransparencyEvidence `json:"enrollment_evidence,omitempty"`
	EncryptionKeyEvidence  *proto.KeyTransparencyEvidence `json:"encryption_key_evidence,omitempty"`
	OrgArchive             bool                           `json:"org_archive,omitempty"`
}

func bindGenerateToOwnKey(s *Server, ctx context.Context, input any) (any, error) {
	in := input.(*appGenerate)
	own, err := s.ownPublicKey(ctx)
	if err != nil {
		return nil, err
	}
	return proto.GroupDEKGenerateAndOpenRequest{MyPublicKey: own, GrantContext: in.GrantContext}, nil
}

func (r appMemberRewrap) ValidateWrappingAlg() error {
	return proto.DEKRewrapForMemberRequest{WrappingAlg: r.WrappingAlg}.ValidateWrappingAlg()
}

func (r appManyRewrap) ValidateWrappingAlg() error {
	return proto.DEKUnwrapAndRewrapForManyRequest{WrappingAlg: r.WrappingAlg}.ValidateWrappingAlg()
}

func bindMemberRewrap(_ *Server, _ context.Context, input any) (any, error) {
	in := input.(*appMemberRewrap)
	if in.OwnerAccountID == "" || in.OtherAccountID == "" {
		return nil, errAppRouteRefused
	}
	return proto.DEKRewrapForMemberRequest{
		WrappedForMeB64:             in.WrappedForMeB64,
		WrappingAlg:                 in.WrappingAlg,
		OtherPublicKey:              in.OtherPublicKey,
		OtherEncryptionPublicKey:    in.OtherEncryptionPublicKey,
		OtherEncryptionKeySignature: in.OtherEncryptionKeySignature,
		Operation:                   in.Operation,
		SourceKind:                  in.SourceKind,
		Decision:                    in.Decision,
		OwnerAccountID:              in.OwnerAccountID,
		OtherAccountID:              in.OtherAccountID,
		RotationStatements:          in.RotationStatements,
		EnrollmentEvidence:          in.EnrollmentEvidence,
		EncryptionKeyEvidence:       in.EncryptionKeyEvidence,
		GrantContext:                in.GrantContext,
	}, nil
}

func bindManyRewrap(s *Server, ctx context.Context, input any) (any, error) {
	in := input.(*appManyRewrap)
	if in.OwnerAccountID == "" || len(in.Recipients) == 0 {
		return nil, errAppRouteRefused
	}
	own := ""
	archives := 0
	recipients := make([]proto.DEKRewrapRecipient, 0, len(in.Recipients))
	for _, recipient := range in.Recipients {
		switch {
		case recipient.AccountID != "":
			if recipient.OrgArchive {
				return nil, errAppRouteRefused
			}
		case recipient.OrgArchive:
			archives++
			if archives > 1 || len(recipient.RotationStatements) > 0 || recipient.EnrollmentEvidence != nil || recipient.EncryptionKeyEvidence != nil {
				return nil, errAppRouteRefused
			}
		default:
			if own == "" {
				key, err := s.ownPublicKey(ctx)
				if err != nil {
					return nil, err
				}
				own = key
			}
			if recipient.PublicKey != own || len(recipient.RotationStatements) > 0 || recipient.EnrollmentEvidence != nil || recipient.EncryptionKeyEvidence != nil {
				return nil, errAppRouteRefused
			}
		}
		recipients = append(recipients, proto.DEKRewrapRecipient{
			AccountID:              recipient.AccountID,
			PublicKey:              recipient.PublicKey,
			EncryptionPublicKey:    recipient.EncryptionPublicKey,
			EncryptionKeySignature: recipient.EncryptionKeySignature,
			RotationStatements:     recipient.RotationStatements,
			EnrollmentEvidence:     recipient.EnrollmentEvidence,
			EncryptionKeyEvidence:  recipient.EncryptionKeyEvidence,
			OrgArchive:             recipient.OrgArchive,
		})
	}
	return proto.DEKUnwrapAndRewrapForManyRequest{
		WrappedForMeB64:     in.WrappedForMeB64,
		WrappingAlg:         in.WrappingAlg,
		SourceHandle:        in.SourceHandle,
		Operation:           in.Operation,
		SourceKind:          in.SourceKind,
		Decision:            in.Decision,
		OwnerAccountID:      in.OwnerAccountID,
		Recipients:          recipients,
		GrantContext:        in.GrantContext,
		NarrowToDecryptOnly: in.NarrowToDecryptOnly,
	}, nil
}

// ownPublicKey is this Keeper's active account public key, read through the
// same action the App could call, so the route holds no keychain access of
// its own.
func (s *Server) ownPublicKey(ctx context.Context) (string, error) {
	return readOwnPublicKey(func(action string, payload []byte) (proto.BaseResponse, error) {
		return s.handle(ctx, "", action, payload)
	})
}

func readOwnPublicKey(step stepFunc) (string, error) {
	response, err := step(proto.ActionGetPublicKey, nil)
	if err != nil || !response.Success {
		return "", errAppRouteRefused
	}
	encoded, err := json.Marshal(response.Data)
	if err != nil {
		return "", err
	}
	var data proto.GetPublicKeyResponseData
	if err := json.Unmarshal(encoded, &data); err != nil || data.PublicKey == "" {
		return "", errAppRouteRefused
	}
	return data.PublicKey, nil
}

func (s *Server) serveAppRoute(w http.ResponseWriter, r *http.Request, route appRoute) {
	request, ok := s.openAppRequest(w, r)
	if !ok {
		return
	}
	defer secure.Zeroize(request.plain)
	input := route.input()
	if err := decodeStrict(bytes.NewReader(request.plain), input); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	var response proto.BaseResponse
	var err error
	switch {
	case route.run != nil:
		response, err = route.run(s, request, input)
	case route.bind != nil:
		// Some binds read this Keeper's public keys from the store. A wrap
		// with an unknown label is refused before that, with the answer the
		// action itself gives.
		if labelled, ok := input.(interface{ ValidateWrappingAlg() error }); ok {
			if labelErr := labelled.ValidateWrappingAlg(); labelErr != nil {
				response = errs.Response(labelErr)
				break
			}
		}
		var bound any
		if bound, err = route.bind(s, request.ctx, input); err == nil {
			var encoded []byte
			if encoded, err = json.Marshal(bound); err == nil {
				response, err = s.handleRequest(request, route.action, encoded)
			}
		}
	default:
		// The action gets the bytes the App sent, not a re-encoding: the
		// chat handlers decode strictly (duplicate keys, missing keys) and a
		// round trip through the route type would hide both.
		response, err = s.handleRequest(request, route.action, request.plain)
	}
	if errors.Is(err, errSessionGone) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	if route.shape != nil && response.Success {
		response.Data = route.shape(response.Data)
	}
	s.writeSealed(w, request, response)
}

// appPlainLimit is the opened-request cap for a path.
func appPlainLimit(path string) int {
	if route, ok := appRoutes[path]; ok && route.plainLimit > 0 {
		return route.plainLimit
	}
	return maxRequestBytes
}

// appSealedLimit bounds the sealed body read for a path: base64 growth of
// the plaintext cap plus framing.
func appSealedLimit(path string) int64 {
	return int64(appPlainLimit(path))*4/3 + 512
}
