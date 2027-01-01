//go:build darwin || linux

package localrpc

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// ptyCommand is the command on a real pseudo terminal, started by a shell as a
// person starts it. The shell outlives the command, so the test sees the
// terminal as the command left it and what the next reader gets from it. The
// test keeps the person's side (master) and a second handle of the other.
type ptyCommand struct {
	master, slave *os.File
	screen        *processOutput
	shell         int // process id, also of its session and process group
}

const ptyShell = `trap : INT; "$0" "$@"; echo "exit=$?"; read -r next; echo "next=[$next]"; sleep 60`

func startOnPTY(t *testing.T, cmd *exec.Cmd) *ptyCommand {
	t.Helper()
	return startShellOnPTY(t, cmd.Env, append([]string{"/bin/sh", "-c", ptyShell}, cmd.Args...)...)
}

func startShellOnPTY(t *testing.T, env []string, args ...string) *ptyCommand {
	t.Helper()
	master, slave := openPTY(t)
	p := &ptyCommand{master: master, slave: slave, screen: &processOutput{}}
	shell := exec.Command(args[0], args[1:]...)
	shell.Env = append(append([]string{}, env...), "TERM=dumb")
	shell.Stdin, shell.Stdout, shell.Stderr = slave, slave, slave
	// The shell's controlling terminal, so Ctrl+C arrives as a signal.
	shell.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	if err := shell.Start(); err != nil {
		t.Fatal(err)
	}
	p.shell = shell.Process.Pid
	go func() { _, _ = io.Copy(p.screen, master) }()
	t.Cleanup(func() {
		// The shell and what it runs. An interactive shell gives a command a
		// group of its own; that one ends with the session's terminal.
		_ = syscall.Kill(-shell.Process.Pid, syscall.SIGKILL)
		_ = shell.Wait()
	})
	return p
}

func (p *ptyCommand) waitFor(t *testing.T, text string, count int) {
	t.Helper()
	waitUntil(t, "the prompt \""+text+"\"", 10*time.Second, func() bool { return strings.Count(p.screen.String(), text) >= count })
}

func (p *ptyCommand) typeText(t *testing.T, text string) {
	t.Helper()
	if _, err := p.master.WriteString(text); err != nil {
		t.Fatal(err)
	}
}

func (p *ptyCommand) echoes(t *testing.T) bool {
	t.Helper()
	mode, err := unix.IoctlGetTermios(int(p.slave.Fd()), ptyGetTermios)
	if err != nil {
		t.Fatal(err)
	}
	return mode.Lflag&unix.ECHO != 0
}

// wait returns the command's exit status as the shell reports it.
func (p *ptyCommand) wait(t *testing.T) string {
	t.Helper()
	p.waitFor(t, "exit=", 1)
	waitUntil(t, "the exit status", time.Second, func() bool {
		_, after, _ := strings.Cut(p.screen.String(), "exit=")
		return strings.Contains(after, "\n")
	})
	_, after, _ := strings.Cut(p.screen.String(), "exit=")
	code, _, _ := strings.Cut(after, "\r")
	return code
}

// checkShellReadsOnlyWhatIsTypedNow: nothing of a half typed key is left in
// the terminal for the shell to run, or to echo.
func (p *ptyCommand) checkShellReadsOnlyWhatIsTypedNow(t *testing.T) {
	t.Helper()
	if strings.Contains(p.screen.String(), operatorTestKey[:12]) {
		t.Fatal("a part of the typed key was echoed")
	}
	if !p.echoes(t) {
		t.Fatal("the echo stayed off after the command")
	}
	p.typeText(t, "next\n")
	p.waitFor(t, "next=[", 1)
	waitUntil(t, "the shell's line", time.Second, func() bool {
		_, after, _ := strings.Cut(p.screen.String(), "next=[")
		return strings.Contains(after, "]")
	})
	if !strings.Contains(p.screen.String(), "next=[next]") {
		t.Fatal("the shell read more than what was typed after the command")
	}
}

const keyPrompt = "Recovery key (not shown as you type): "

func TestOperatorCommandOnARealTerminal(t *testing.T) {
	p := startOperatorProcess(t)
	before := p.keyring(t)
	token := p.open(t, operatorTestChallenge, "record", 10*time.Minute)
	c := startOnPTY(t, p.command(t))
	c.waitFor(t, `Type "yes" to continue: `, 1)
	for _, shown := range []string{"Record this account's recovery key for operator ceremonies", "https://operator.example", operatorTestAccount} {
		if !strings.Contains(c.screen.String(), shown) {
			t.Fatalf("the command does not show %q:\n%s", shown, c.screen.String())
		}
	}
	if !c.echoes(t) {
		t.Fatal("the confirmation is not echoed")
	}
	c.typeText(t, "yes\n")
	c.waitFor(t, keyPrompt, 1)
	if c.echoes(t) {
		t.Fatal("the echo is on while the key is typed")
	}
	wrong := "ABCD-EFGH-JKLM-NPQR-STUV-WXYZ"
	c.typeText(t, wrong+"\n")
	c.waitFor(t, keyPrompt, 2)
	c.typeText(t, operatorTestKey+"\n")
	if code := c.wait(t); code != "0" {
		t.Fatalf("exit %s:\n%s", code, c.screen.String())
	}
	c.waitFor(t, "Confirmed.", 1)
	if strings.Contains(c.screen.String(), wrong) {
		t.Fatal("a typed key was echoed")
	}
	c.checkShellReadsOnlyWhatIsTypedNow(t)
	verifyOperatorResult(t, token, p.result(t, operatorTestChallenge))
	p.checkNoTrace(t, before, c.screen.String())
}

// Text typed before a prompt is no part of the answer to it.
func TestOperatorCommandDropsWhatWasTypedBeforeThePrompt(t *testing.T) {
	p := startOperatorProcess(t)
	p.open(t, operatorTestChallenge, "start", 10*time.Minute)
	command := p.command(t)
	// The shell starts the command when it has read its own line, so "early"
	// waits in the terminal before the command exists.
	c := startShellOnPTY(t, command.Env, append([]string{"/bin/sh", "-c", "read -r line; " + ptyShell}, command.Args...)...)
	c.typeText(t, "start\nearly")
	c.waitFor(t, `Type "yes" to continue: `, 1)
	c.typeText(t, "yes\n")
	c.waitFor(t, keyPrompt, 1)
	c.typeText(t, operatorTestKey+"\n")
	if code := c.wait(t); code != "0" {
		t.Fatalf("exit %s:\n%s", code, c.screen.String())
	}
}

// Ctrl+C in the middle of the key cancels the request, turns the echo on again
// and leaves nothing of the typed key for the shell to read.
func TestOperatorCommandCtrlCOnARealTerminal(t *testing.T) {
	p := startOperatorProcess(t)
	before := p.keyring(t)
	p.open(t, operatorTestChallenge, "start", 10*time.Minute)
	c := startOnPTY(t, p.command(t))
	c.waitFor(t, `Type "yes" to continue: `, 1)
	c.typeText(t, "yes\n")
	c.waitFor(t, keyPrompt, 1)
	c.typeText(t, operatorTestKey[:12]+"\x03")
	if code := c.wait(t); code != "1" {
		t.Fatalf("Ctrl+C: exit status:\n%s", c.screen.String())
	}
	c.checkShellReadsOnlyWhatIsTypedNow(t)
	if data := p.result(t, operatorTestChallenge); data["state"] != "cancelled" {
		t.Fatalf("state = %v", data)
	}
	p.checkNoTrace(t, before, c.screen.String())
}

// The request runs out while the key is half typed, and the person, who looks
// at the paper and not at the screen, types on. The rest goes nowhere.
func TestOperatorCommandExpiresOnARealTerminal(t *testing.T) {
	p := startOperatorProcess(t)
	c := keyPromptOf(t, p, 4*time.Second)
	c.typeText(t, operatorTestKey[:12])
	c.waitFor(t, "request has expired", 1)
	// Long enough for a command that ends at the expiry to be gone.
	time.Sleep(300 * time.Millisecond)
	c.typeText(t, operatorTestKey[12:]+"\n")
	if code := c.wait(t); code != "1" {
		t.Fatalf("expiry: exit status:\n%s", c.screen.String())
	}
	time.Sleep(200 * time.Millisecond)
	if strings.Contains(c.screen.String(), operatorTestKey[12:]) {
		t.Fatal("the rest of the key was echoed or read by the shell")
	}
	c.checkShellReadsOnlyWhatIsTypedNow(t)
	if data := p.result(t, operatorTestChallenge); data["state"] != "expired" {
		t.Fatalf("state = %v", data)
	}
}

// keyPromptOf starts the command and stops at the key prompt.
func keyPromptOf(t *testing.T, p *operatorProcess, lifetime time.Duration) *ptyCommand {
	t.Helper()
	p.open(t, operatorTestChallenge, "start", lifetime)
	c := startOnPTY(t, p.command(t))
	c.waitFor(t, `Type "yes" to continue: `, 1)
	c.typeText(t, "yes\n")
	c.waitFor(t, keyPrompt, 1)
	return c
}

// commandPID finds the command by its exact command line: this test's own
// temporary binary, started by this test's own shell.
func (p *ptyCommand) commandPID(t *testing.T) int {
	t.Helper()
	output, err := exec.Command("ps", "-axo", "pid=,ppid=,args=").Output()
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for line := range strings.Lines(string(output)) {
		fields := strings.Fields(line)
		if len(fields) != 5 || fields[1] != strconv.Itoa(p.shell) || fields[2] != builtKeeper(t) || fields[3] != "operator" || fields[4] != "recovery-key" {
			continue
		}
		if found != 0 {
			t.Fatal("two commands run under this test's shell")
		}
		if found, err = strconv.Atoi(fields[0]); err != nil {
			t.Fatal(err)
		}
	}
	if found == 0 {
		t.Fatal("the command does not run")
	}
	return found
}

// Ctrl+Z at the key prompt does nothing. Interactive bash and zsh turn the
// echo on when they bring a stopped command back, and the key would show.
func TestOperatorCommandCtrlZKeepsTheKeyHidden(t *testing.T) {
	for _, shell := range [][]string{{"/bin/bash", "--norc", "--noprofile", "-i"}, {"/bin/zsh", "-f", "-i"}, {"/bin/dash", "-i"}} {
		t.Run(filepath.Base(shell[0]), func(t *testing.T) {
			if _, err := os.Stat(shell[0]); err != nil {
				t.Skip("this computer does not have the shell")
			}
			p := startOperatorProcess(t)
			p.open(t, operatorTestChallenge, "start", 10*time.Minute)
			command := p.command(t)
			c := startShellOnPTY(t, command.Env, shell...)
			c.typeText(t, strings.Join(command.Args, " ")+"; echo exit=$?\n")
			c.waitFor(t, `Type "yes" to continue: `, 1)
			c.typeText(t, "yes\n")
			c.waitFor(t, keyPrompt, 1)
			waitUntil(t, "the echo to go off", 5*time.Second, func() bool { return !c.echoes(t) })
			c.typeText(t, operatorTestKey[:6]+"\x1a")
			// A shell that got the terminal back would take this as its command.
			time.Sleep(500 * time.Millisecond)
			c.typeText(t, "fg\n")
			time.Sleep(500 * time.Millisecond)
			if c.echoes(t) {
				t.Error("the echo is on at the key prompt")
			}
			// What the three shells say when a command stops.
			if screen := strings.ToLower(c.screen.String()); strings.Contains(screen, "stopped") || strings.Contains(screen, "suspended") {
				t.Error("Ctrl+Z stopped the command")
			}
			c.typeText(t, operatorTestKey+"\n")
			c.waitFor(t, "Confirmed.", 1)
			if strings.Contains(c.screen.String(), operatorTestKey) {
				t.Error("the key was shown on the screen")
			}
		})
	}
}

// No program can ignore SIGSTOP. When the command goes on after one, it turns
// the echo off again, whatever the shell did with the terminal in between.
func TestOperatorCommandHidesTheKeyAgainAfterAStop(t *testing.T) {
	p := startOperatorProcess(t)
	c := keyPromptOf(t, p, 10*time.Minute)
	pid := c.commandPID(t)
	if err := syscall.Kill(pid, syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	mode, err := unix.IoctlGetTermios(int(c.slave.Fd()), ptyGetTermios)
	if err != nil {
		t.Fatal(err)
	}
	mode.Lflag |= unix.ECHO
	if err := unix.IoctlSetTermios(int(c.slave.Fd()), ptySetTermios, mode); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Kill(pid, syscall.SIGCONT); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, "the echo to go off again", 5*time.Second, func() bool { return !c.echoes(t) })
	c.typeText(t, operatorTestKey+"\n")
	if code := c.wait(t); code != "0" {
		t.Fatalf("exit %s:\n%s", code, c.screen.String())
	}
	c.checkShellReadsOnlyWhatIsTypedNow(t)
}

// Every signal that ends the command cancels the request and leaves the
// terminal as Ctrl+C does.
func TestOperatorCommandEndedByASignal(t *testing.T) {
	for _, signal := range []syscall.Signal{syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT} {
		t.Run(signal.String(), func(t *testing.T) {
			p := startOperatorProcess(t)
			c := keyPromptOf(t, p, 10*time.Minute)
			c.typeText(t, operatorTestKey[:12])
			if err := syscall.Kill(c.commandPID(t), signal); err != nil {
				t.Fatal(err)
			}
			if code := c.wait(t); code != "1" {
				t.Errorf("exit %s", code)
			}
			if data := p.result(t, operatorTestChallenge); data["state"] != "cancelled" {
				t.Errorf("state = %v", data["state"])
			}
			c.checkShellReadsOnlyWhatIsTypedNow(t)
		})
	}
}

func TestOperatorCommandNeedsItsTextOnTheTerminalToo(t *testing.T) {
	p := startOperatorProcess(t)
	p.open(t, operatorTestChallenge, "start", 10*time.Minute)
	_, slave := openPTY(t)
	cmd := p.command(t)
	cmd.Stdin = slave
	output, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(output), "must run in a terminal window") {
		t.Fatalf("redirected output: %v\n%s", err, output)
	}
}

// The code on the screen is that of the request the App opened, and it is
// there before the command asks for anything.
func TestOperatorCommandShowsTheCodeOfTheOpenRequestOnARealTerminal(t *testing.T) {
	p := startOperatorProcess(t)
	token := p.open(t, "3f9a0c21-7777-4777-8777-777777777777", "start", 10*time.Minute)
	c := startOnPTY(t, p.command(t))
	c.waitFor(t, `Type "yes" to continue: `, 1)
	id := strings.Split(token, "|")[2]
	before, _, _ := strings.Cut(c.screen.String(), `Type "yes" to continue: `)
	if !strings.Contains(before, "\r\nRequest code: "+id[:4]+"-"+id[4:8]+"\r\n") {
		t.Fatalf("the screen before the prompt:\n%s", before)
	}
}

// The fingerprint on the screen is that of the public key the App gets, in the
// form the server gives it.
func TestOperatorCommandShowsTheRecordedFingerprintOnARealTerminal(t *testing.T) {
	for _, step := range []string{"record", "start"} {
		t.Run(step, func(t *testing.T) {
			p := startOperatorProcess(t)
			p.open(t, operatorTestChallenge, step, 10*time.Minute)
			c := startOnPTY(t, p.command(t))
			c.waitFor(t, `Type "yes" to continue: `, 1)
			c.typeText(t, "yes\n")
			c.waitFor(t, keyPrompt, 1)
			c.typeText(t, operatorTestKey+"\n")
			if code := c.wait(t); code != "0" {
				t.Fatalf("exit %s:\n%s", code, c.screen.String())
			}
			public, err := base64.StdEncoding.DecodeString(p.result(t, operatorTestChallenge)["verifier_public_key"].(string))
			if err != nil {
				t.Fatal(err)
			}
			_, after, _ := strings.Cut(c.screen.String(), keyPrompt)
			line := fmt.Sprintf("\r\nRecovery key fingerprint:\r\n  %x\r\n", sha256.Sum256(public))
			if strings.Contains(after, line) != (step == "record") || strings.Contains(after, "fingerprint") != (step == "record") {
				t.Fatalf("the screen after the key prompt:\n%s", after)
			}
		})
	}
}
