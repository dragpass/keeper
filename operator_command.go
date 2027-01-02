package main

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/dragpass/keeper/internal/keystore/crypto"
	"github.com/dragpass/keeper/internal/keystore/localrpc"
	"github.com/dragpass/keeper/internal/keystore/proto"
	"github.com/dragpass/keeper/internal/keystore/recoverykey"
	"github.com/dragpass/keeper/internal/keystore/secure"
)

// `dragpass-keeper operator recovery-key` is the only place where a person
// proves their recovery key (RK24) for an operator ceremony. The key goes from
// the terminal into this process and nowhere else: this process signs the
// server's request with a key derived from it and hands the running Keeper
// the signatures and the public key (docs/protocol.md, "Operator recovery
// proof").

const operatorRecoveryKeyTries = 5

var (
	errOperatorUsage = errors.New("usage: dragpass-keeper operator recovery-key\n" +
		"It takes no arguments. Never put a recovery key on a command line; the command asks for it")
	errOperatorNothingOpen = errors.New("no request is waiting for a recovery key. Start it in the operator console, " +
		"open the operator settings in the DragPass app, and run this command again")
	errOperatorCancelled    = errors.New("cancelled. Nothing was proved; start again in the operator console if you need to")
	errOperatorExpired      = errors.New("the request has expired. Nothing was proved; ask for a new one in the operator console")
	errOperatorTooManyTries = errors.New("five tries did not match. The request was cancelled and nothing was proved; " +
		"ask for a new one in the operator console")
	errRecoveryKeyMismatch = errors.New("the typed key does not match")
)

type operatorKeeper interface {
	Read() (proto.OperatorCommandReadData, error)
	Complete(challengeID, proofB64, publicKeyB64, verifierSignatureB64 string) error
	Cancel(challengeID string) error
}

type operatorCommand struct {
	keeper      operatorKeeper
	terminal    operatorTerminal
	out         io.Writer
	interrupted <-chan os.Signal
	now         func() time.Time
	expiredWait time.Duration
}

// runOperatorCommand handles `dragpass-keeper operator recovery-key`.
func runOperatorCommand(args []string, out io.Writer) error {
	if len(args) != 1 || args[0] != "recovery-key" {
		return errOperatorUsage
	}
	return withTerminalCommand(openOperatorTerminal, func(t terminalCommand) error {
		return (&operatorCommand{
			keeper: t.keeper, terminal: t.terminal, out: out, interrupted: t.interrupted, now: time.Now, expiredWait: commandExpiredWait,
		}).run()
	})
}

func (c *operatorCommand) session() commandSession {
	return commandSession{
		out: c.out, interrupted: c.interrupted, now: func() time.Time { return c.now() }, expiredWait: c.expiredWait,
		typing: "the key", cancelled: errOperatorCancelled, expired: errOperatorExpired,
	}
}

func (c *operatorCommand) run() error {
	data, err := c.keeper.Read()
	var refusal *localrpc.OperatorCommandError
	if errors.As(err, &refusal) && refusal.Code == "not_found" {
		return errOperatorNothingOpen
	}
	if err != nil {
		return fmt.Errorf("could not read the request: %w", err)
	}
	// Keeper verified the server signature and the account when the request
	// was opened. What is shown and signed below is parsed from those bytes.
	request, err := proto.ParseOperatorRecoveryRequest(data.ChallengeToken)
	if err != nil {
		return fmt.Errorf("the request is malformed: %w", err)
	}
	if request.Step == proto.OperatorRecoveryStepRecord &&
		proto.OperatorRecoveryWrappedKeyHash(data.WrappedKeeperB64) != request.WrappedKeyHash {
		return errors.New("the request came with another wrapped key than it names")
	}
	expires := time.Unix(request.ExpiresAt, 0)
	if !c.now().Before(expires) {
		return errOperatorExpired
	}
	deadline := time.NewTimer(expires.Sub(c.now()))
	defer deadline.Stop()
	defer c.terminal.Restore()

	err = c.answer(data, request, deadline.C)
	if err != nil {
		// An expired request is over already; any other end must not leave it
		// open for somebody else at this computer.
		if !errors.Is(err, errOperatorExpired) {
			_ = c.keeper.Cancel(request.ChallengeID)
		}
		return err
	}
	fmt.Fprintf(c.out, "Confirmed. Keeper has the proof, and the DragPass app must fetch it before %s.\n"+
		"Go back to the app now.\n", operatorClock(expires))
	return nil
}

func (c *operatorCommand) answer(data proto.OperatorCommandReadData, request proto.OperatorRecoveryRequest, deadline <-chan time.Time) error {
	session := c.session()
	fmt.Fprint(c.out, operatorRequestText(request))
	line, err := session.wait(c.terminal.ReadLine(`Type "yes" to continue: `, false), deadline)
	if err != nil {
		return err
	}
	confirmed := bytes.EqualFold(bytes.TrimSpace(line.bytes()), []byte("yes"))
	line.destroy()
	if !confirmed {
		return errOperatorCancelled
	}
	fmt.Fprintln(c.out)
	for try := 1; ; try++ {
		typed := c.terminal.ReadLine("Recovery key (not shown as you type): ", true)
		line, err := session.wait(typed, deadline)
		if errors.Is(err, errOperatorExpired) {
			session.discardRest(typed)
		}
		// The typed line break is not echoed either.
		fmt.Fprintln(c.out)
		if err != nil {
			return err
		}
		answer, err := proveRecoveryKey(data, request, line.bytes())
		line.destroy()
		if stop := session.stopped(time.Unix(request.ExpiresAt, 0)); stop != nil {
			return stop
		}
		if err == nil {
			if err := c.keeper.Complete(request.ChallengeID, answer.proof, answer.publicKey, answer.verifierSignature); err != nil {
				return fmt.Errorf("Keeper did not accept the proof: %w", err)
			}
			if request.Step == proto.OperatorRecoveryStepRecord {
				return c.showRecordedKey(answer.publicKey)
			}
			return nil
		}
		fmt.Fprint(c.out, operatorMismatchText(request))
		if try == operatorRecoveryKeyTries {
			fmt.Fprintln(c.out)
			return errOperatorTooManyTries
		}
		fmt.Fprintf(c.out, " Tries left: %d.\n", operatorRecoveryKeyTries-try)
	}
}

// showRecordedKey prints what the person compares in the console before the
// second security key. It is the hash of a public key and no secret.
func (c *operatorCommand) showRecordedKey(publicKeyB64 string) error {
	fingerprint, err := proto.OperatorRecoveryVerifierFingerprint(publicKeyB64)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "\nRecovery key fingerprint:\n  %s\n"+
		"The operator console shows this fingerprint when the second security key\n"+
		"confirms the recording; use that key only if the two are the same.\n\n", fingerprint)
	return nil
}

// operatorAnswer is what leaves the command. verifierSignature is set only for
// the record step.
type operatorAnswer struct{ proof, publicKey, verifierSignature string }

// proveRecoveryKey signs the request with the key pair of the typed RK24,
// after checking that it is the right RK24: against the recorded public key,
// or, when it is being recorded, by opening the account's wrapped key with
// it. Every failure is errRecoveryKeyMismatch, whatever was wrong with the
// typed key.
func proveRecoveryKey(data proto.OperatorCommandReadData, request proto.OperatorRecoveryRequest, typed []byte) (operatorAnswer, error) {
	var answer operatorAnswer
	if recoverykey.WithOperatorProofKey(typed, request.DerivationAccountID, func(key []byte) error {
		answer.publicKey = base64.StdEncoding.EncodeToString(crypto.RecoveryProofKey.PublicOf(key))
		if request.Step != proto.OperatorRecoveryStepRecord {
			fingerprint, err := proto.OperatorRecoveryVerifierFingerprint(answer.publicKey)
			if err != nil || fingerprint != request.VerifierFingerprint {
				return errRecoveryKeyMismatch
			}
		}
		proof, err := crypto.RecoveryProofKey.Sign(key, []byte(data.ChallengeToken))
		if err != nil {
			return err
		}
		answer.proof = base64.StdEncoding.EncodeToString(proof)
		return nil
	}) != nil {
		return operatorAnswer{}, errRecoveryKeyMismatch
	}
	if request.Step == proto.OperatorRecoveryStepRecord {
		signature, err := signVerifierWithAccountKey(data, request, typed, answer.publicKey)
		if err != nil {
			return operatorAnswer{}, errRecoveryKeyMismatch
		}
		answer.verifierSignature = signature
	}
	return answer, nil
}

// signVerifierWithAccountKey opens the account's signing key with the typed RK24 and
// signs the new public key with it. It happens here and not in the running
// Keeper, which cannot tell this command from another program that holds the
// local secret and would sign any key for it. The signature is the account
// key's; on this channel the command gets that key only by opening the wrapped
// key with the typed RK24. It does not prove that the RK24 was typed: see the
// limit in docs/protocol.md, "Operator command channel".
func signVerifierWithAccountKey(data proto.OperatorCommandReadData, request proto.OperatorRecoveryRequest, typed []byte, publicKeyB64 string) (string, error) {
	wrapKey, err := recoverykey.DeriveWrapKey(typed, data.Alias, recoverykey.Version)
	if err != nil {
		return "", err
	}
	opened, err := openAccountKey(wrapKey, data.WrappedKeeperB64)
	if err != nil {
		return "", err
	}
	accountKey, err := parseAccountKey(opened)
	if err != nil {
		return "", err
	}
	return signVerifier(accountKey, request, publicKeyB64)
}

// openAccountKey returns the PEM of the account's signing key, its identity,
// from the recovery bundle. It wipes wrapKey, the bundle and the encryption
// key, which nothing here needs. The caller wipes the PEM it returns.
func openAccountKey(wrapKey []byte, wrappedKeeperB64 string) ([]byte, error) {
	defer secure.Zeroize(wrapKey)
	bundle, err := crypto.AESGCMDecryptBase64(wrapKey, wrappedKeeperB64)
	if err != nil {
		return nil, err
	}
	return signingKeyOfBundle(bundle)
}

// signingKeyOfBundle wipes bundle. The caller wipes the PEM it returns.
func signingKeyOfBundle(bundle []byte) ([]byte, error) {
	defer secure.Zeroize(bundle)
	signingKey, encryptionKey, _, err := recoverykey.ParseBundle(bundle)
	secure.Zeroize(encryptionKey)
	return signingKey, err
}

// parseAccountKey wipes opened. The caller wipes the key it returns.
func parseAccountKey(opened []byte) (*crypto.SigningPrivateKey, error) {
	defer secure.Zeroize(opened)
	return crypto.AccountSigningKey.ParsePrivate(string(opened))
}

// signVerifier wipes accountKey.
func signVerifier(accountKey *crypto.SigningPrivateKey, request proto.OperatorRecoveryRequest, publicKeyB64 string) (string, error) {
	defer accountKey.Wipe()
	public, err := crypto.PublicKeyToPEM(accountKey.Public())
	if err != nil {
		return "", err
	}
	if crypto.AccountKeyFingerprint([]byte(public)) != request.AccountKeyFingerprint {
		return "", errRecoveryKeyMismatch
	}
	signature, err := crypto.SignData(accountKey, proto.OperatorRecoveryVerifierCanonical(request.ChallengeID, publicKeyB64))
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(signature), nil
}

// operatorClock is a time as the person reads it on this computer.
func operatorClock(t time.Time) string { return t.Local().Format("15:04") }

// operatorRequestText is what the person decides on. Every value in it comes
// from the signed request and has a form that cannot move the cursor.
func operatorRequestText(r proto.OperatorRecoveryRequest) string {
	var text strings.Builder
	row := func(name, value string) { fmt.Fprintf(&text, "  %-24s %s\n", name, value) }
	text.WriteString("DragPass Keeper: confirm with your recovery key\n\n")
	row("Purpose", operatorPurposes[r.Step])
	if r.IsGeneration() {
		row("Generation", r.Generation)
	}
	row("Operator console", r.ConsoleOrigin)
	row("Deployment", r.DeploymentID)
	row("Ceremony", r.CeremonyID)
	if r.IsGeneration() {
		row("New operator", r.OperatorID)
		row("Signed-in account", r.AccountID)
		row("Replaced operator", r.ReplacedOperatorID)
		row("Recovery key of account", r.DerivationAccountID)
	} else {
		row("Operator", r.OperatorID)
		row("Account", r.AccountID)
	}
	row("Expires", operatorClock(time.Unix(r.ExpiresAt, 0)))
	text.WriteString("\n")
	switch {
	case r.IsGeneration():
		text.WriteString("Type the recovery key that was recorded for the replaced operator, not one\n" +
			"that was issued later and not the one of the signed-in account.\n")
	case r.Step == proto.OperatorRecoveryStepRecord:
		text.WriteString("Type this account's current recovery key.\n")
	default:
		text.WriteString("Type the recovery key that was recorded for this operator. If a newer\n" +
			"recovery key was issued and not recorded, the newer one does not work here.\n")
	}
	text.WriteString("\nThis is not an account recovery. Your account key, devices, sign-ins and\n" +
		"recovery key do not change. The recovery key is not sent to the App, the\n" +
		"console or the server.\n\n" +
		"If you did not start this in the operator console, press Ctrl+C.\n\n")
	fmt.Fprintf(&text, "Request code: %s\n"+
		"Continue only if the operator console shows the same request code.\n\n", operatorRequestCode(r.ChallengeID))
	return text.String()
}

// operatorRequestCode tells two requests apart that are the same in everything
// else shown, such as those of two console sessions of one account. The parser
// takes only a lowercase hyphenated UUID as the challenge id, so the first
// eight characters are always hex digits.
func operatorRequestCode(challengeID string) string { return challengeID[:4] + "-" + challengeID[4:8] }

var operatorPurposes = map[string]string{
	proto.OperatorRecoveryStepRecord:             "Record this account's recovery key for operator ceremonies",
	proto.OperatorRecoveryStepStart:              "Replace a lost operator security key (start)",
	proto.OperatorRecoveryStepComplete:           "Replace a lost operator security key (completion)",
	proto.OperatorRecoveryStepGenerationClaim:    "Replace an operator in a recovery generation (claim)",
	proto.OperatorRecoveryStepGenerationComplete: "Replace an operator in a recovery generation (completion)",
}

func operatorMismatchText(r proto.OperatorRecoveryRequest) string {
	switch {
	case r.IsGeneration():
		return "That does not match the recovery key recorded for the replaced operator."
	case r.Step == proto.OperatorRecoveryStepRecord:
		return "That does not match this account's recovery key."
	default:
		return "That does not match the recovery key recorded for this operator."
	}
}
