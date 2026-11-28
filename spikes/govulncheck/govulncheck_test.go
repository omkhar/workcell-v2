// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Omkhar Arasaratnam

// Package govulncheck runs one pass of govulncheck over the module (SPEC S10) and prints the
// whole report into the -v log, so that the pass can be read from a hosted CI run where the
// vulnerability database is reachable. Findings never make the test red: they are triaged
// under S4, and a gate never fails because of what a third party published that day (W8).
// Only a changed go.mod or go.sum fails it. This file is temporary and leaves with its unit.
package govulncheck

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const (
	scanner   = "golang.org/x/vuln/cmd/govulncheck@v1.10.0"
	toolchain = "GOTOOLCHAIN=go1.27.4" // go.mod says go 1.27.4; an older toolchain cannot load the packages
	timeout   = 10 * time.Minute       // well inside the gate's 15 minutes
)

// moduleRoot walks up from the working directory to the directory holding go.mod.
func moduleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod above the working directory")
		}
		dir = parent
	}
}

func readFile(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestGovulncheck(t *testing.T) {
	root := moduleRoot(t)
	goMod, goSum := filepath.Join(root, "go.mod"), filepath.Join(root, "go.sum")
	modBefore, sumBefore := readFile(t, goMod), readFile(t, goSum)

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", "run", scanner, "-show", "verbose", "./...")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), toolchain)
	cmd.WaitDelay = 3 * time.Second
	start := time.Now()
	out, err := cmd.CombinedOutput()
	took := time.Since(start).Round(time.Second)

	code := 0
	var exit *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		code = exit.ExitCode()
	default:
		code = -1 // it did not run to an exit status: not found, killed by the timeout, ...
		out = append(out, []byte("\n"+err.Error()+"\n")...)
	}

	t.Logf("GOVULNCHECK BEGIN\n%s\nGOVULNCHECK END", bytes.TrimRight(out, "\n"))
	t.Logf("govulncheck exit %d", code)
	t.Logf("%s/%s %s, %s, %v", runtime.GOOS, runtime.GOARCH, runtime.Version(), scanner, took)

	if !bytes.Equal(modBefore, readFile(t, goMod)) || !bytes.Equal(sumBefore, readFile(t, goSum)) {
		t.Fatal("go.mod or go.sum changed during the run")
	}
	if code != 0 && strings.Contains(string(out), "fetching vulnerabilities:") {
		t.Skip("the vulnerability database is not reachable from here; read the pass from hosted CI")
	}
	if ctx.Err() != nil {
		t.Logf("the scanner did not finish within %v", timeout)
	}
}
