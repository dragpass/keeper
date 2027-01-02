//go:build darwin || linux

package localrpc

import (
	"strings"
	"testing"
)

const passwordPrompt = "DragPass password (not shown as you type): "

func startAccountCommandOnPTY(t *testing.T, p *reissueProcess) *ptyCommand {
	t.Helper()
	c := startOnPTY(t, p.accountCommand(t))
	c.waitFor(t, `Type "yes" to continue: `, 1)
	if !c.echoes(t) {
		t.Fatal("the confirmation is not echoed")
	}
	c.typeText(t, "yes\n")
	c.waitFor(t, passwordPrompt, 1)
	if c.echoes(t) {
		t.Fatal("the echo is on while the password is typed")
	}
	return c
}

func TestAccountCommandOnARealTerminal(t *testing.T) {
	p := startReissueProcess(t)
	before := p.keyring(t)
	request := p.openConfirmation(t)
	c := startAccountCommandOnPTY(t, p)
	for _, shown := range []string{"replace your recovery key without the current one", "operator-alice (1111...)", "Nobody from DragPass will ask you to run this command."} {
		if !strings.Contains(c.screen.String(), shown) {
			t.Fatalf("the command does not show %q:\n%s", shown, c.screen.String())
		}
	}
	const wrong = "another long enough password"
	c.typeText(t, wrong+"\n")
	c.waitFor(t, passwordPrompt, 2)
	c.waitFor(t, "Tries left: 4.", 1)
	c.typeText(t, reissueTestPassword+"\n")
	if code := c.wait(t); code != "0" {
		t.Fatalf("exit %s:\n%s", code, c.screen.String())
	}
	c.waitFor(t, "Confirmed.", 1)
	if strings.Contains(c.screen.String(), wrong) {
		t.Fatal("a typed password was echoed")
	}
	c.checkShellReadsOnlyWhatIsTypedNow(t)
	p.wantState(t, "confirmed")
	p.openReissued(t, p.call(t, "/v1/auth/recovery-key/reissue-prepare", with(request, map[string]any{"new_recovery_key": reissueTestNewKey})))
	p.checkNoSecretLeft(t, before, c.screen.String())
}

func TestAccountCommandCtrlCOnARealTerminal(t *testing.T) {
	p := startReissueProcess(t)
	before := p.keyring(t)
	p.openConfirmation(t)
	c := startAccountCommandOnPTY(t, p)
	c.typeText(t, reissueTestPassword[:12]+"\x03")
	if code := c.wait(t); code != "1" {
		t.Fatalf("Ctrl+C: exit status:\n%s", c.screen.String())
	}
	if strings.Contains(c.screen.String(), reissueTestPassword[:12]) {
		t.Fatal("a part of the password was echoed")
	}
	c.checkShellReadsOnlyWhatIsTypedNow(t)
	p.wantState(t, "cancelled")
	p.checkNoSecretLeft(t, before, c.screen.String())
}
