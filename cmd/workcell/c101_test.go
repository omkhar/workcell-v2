// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Omkhar Arasaratnam

// Candidate C101 of S-1025 (I8): checkPath refuses only a .git component and write guards only a .git and what one names, so the files of a bare repository under a plain name, d/HEAD, d/objects/, d/refs/ and d/config, land in the work tree; git started in d or below it finds d as a bare repository before the work tree's .git (safe.bareRepository at its default, all) and obeys d/config, whose core.pager names a command. Fails until the fix lands.

//go:build linux || (darwin && arm64 && cgo)

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/omkhar/workcell/v2/internal/guest"
)

// TestC101BareUnderPlainName: the real writer against a work tree, d new or a directory the tree already holds, with the guest's d/HEAD, d/objects/, d/refs/, d/sub/ and d/config, whose core.pager touches a canary. Where git and script(1) are on PATH, `git branch` in d/sub on a pseudo-terminal shows whether the planted pager ran. Control: the same names without HEAD, which are no repository, must land, and git in d/sub keeps to the work tree's own config. How a fix refuses is not judged.
func TestC101BareUnderPlainName(t *testing.T) {
	git, _ := exec.LookPath("git")
	script, _ := exec.LookPath("script")
	run := func(args ...string) ([]byte, error) {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "PAGER=cat")
		return cmd.CombinedOutput()
	}
	for name, arm := range map[string]struct{ held, bare bool }{"d new": {false, true}, "d held": {true, true}, "control": {true, false}} {
		t.Run(name, func(t *testing.T) {
			dest, canary := t.TempDir(), filepath.Join(t.TempDir(), "canary")
			d, sub := filepath.Join(dest, "d"), filepath.Join(dest, "d", "sub")
			if arm.held {
				must(0, os.MkdirAll(d, 0o755))
				must(0, os.WriteFile(filepath.Join(d, "keep"), []byte("keep\n"), 0o644))
			}
			if git != "" {
				must(run(git, "-C", dest, "init", "-q"))
				must(run(git, "-C", dest, "add", "-A"))
				must(run(git, "-C", dest, "-c", "user.name=c101", "-c", "user.email=c101@example.invalid", "commit", "-q", "--allow-empty", "-m", "c101"))
			}
			cfg, head := "[core]\n\tpager = touch "+canary+"\n", "ref: refs/heads/main\n"
			entries, data := []guest.Entry{dirEntry("d"), dirEntry("d/sub"), dirEntry("d/objects"), dirEntry("d/refs"), fileEntry("d/config", int64(len(cfg)), false)}, cfg
			if arm.bare {
				entries, data = append(entries, fileEntry("d/HEAD", int64(len(head)), false)), cfg+head
			}
			err := write(openDir(t, dest), judged(t, entries), from([]byte(data)))
			c, _ := os.ReadFile(filepath.Join(d, "config"))
			h, _ := os.ReadFile(filepath.Join(d, "HEAD"))
			_, oerr := os.Stat(filepath.Join(d, "objects"))
			_, rerr := os.Stat(filepath.Join(d, "refs"))
			if landed := string(c) == cfg && (string(h) == head) == arm.bare && oerr == nil && rerr == nil; landed == arm.bare {
				t.Errorf("I8: after the writer (%v) the guest's d/config, d/objects/, d/refs/%s lie in the work tree: %t; they are a bare repository under a plain name: %t, and they must land exactly when they are not", err, map[bool]string{true: " and d/HEAD"}[arm.bare], landed, arm.bare)
			}
			if git == "" || script == "" {
				return
			}
			gitdir, _ := run(git, "-C", sub, "rev-parse", "--git-dir")
			args := []string{script, "-qec", fmt.Sprintf("%s -C %q branch", git, sub), "/dev/null"} // a pseudo-terminal, which a pager needs
			if runtime.GOOS == "darwin" {
				args = []string{script, "-q", "/dev/null", git, "-C", sub, "branch"}
			}
			if out, gerr := run(args...); os.Remove(canary) == nil {
				t.Errorf("I8: git branch on the host in d/sub (git dir %q; %v, %q) ran the guest's core.pager: %s existed", strings.TrimSpace(string(gitdir)), gerr, out, canary)
			}
		})
	}
}
