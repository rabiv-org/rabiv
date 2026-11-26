package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rabiv-org/rabiv/internal/adapters/launcher"
)

func TestPublicCommandsRejectUntrustedExecutionAndPrivilegeInputs(t *testing.T) {
	for _, args := range [][]string{{"exec", "/bin/sh"}, {"monitor", "--unit-property", "User=0"}, {"auth", "configure", "--token", "must-not-be-logged"}, {"auth", "check", "--deployment", "/tmp/untrusted.json"}, {"policy", "validate", "--file", "/nonexistent"}, {"--internal-launcher", "--command", "/bin/sh"}} {
		var out bytes.Buffer
		err := run(context.Background(), args, &out)
		if err == nil || strings.Contains(err.Error(), "must-not-be-logged") || strings.Contains(out.String(), "must-not-be-logged") {
			t.Fatalf("unsafe CLI %q: %v %s", args, err, out.String())
		}
	}
}

func TestPolicyValidationDoesNotClaimAdministrativeOwnership(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.json")
	raw := `{"schema_version":1,"id":"draft","version":"1","rules":[{"id":"r","type":"process.deny","parameters":{"executables":["/bin/blocked"]}}]}`
	if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run(context.Background(), []string{"policy", "validate", "--file", path}, &out); err != nil || !strings.Contains(out.String(), `"valid":true`) {
		t.Fatalf("draft validation: %v %s", err, out.String())
	}
	if err := os.WriteFile(path, []byte(raw+`{}`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run(context.Background(), []string{"policy", "validate", "--file", path}, &out); err == nil {
		t.Fatal("accepted trailing JSON")
	}
}

func TestTerminalTokenBoundsEditingAndCancellation(t *testing.T) {
	for _, tc := range []struct {
		name, input, want string
		reject            bool
	}{{"valid", "synthetic-token\n", "synthetic-token", false}, {"edited", "abc\bZ\n", "abZ", false}, {"empty", "\n", "", true}, {"embedded_nul", "abc\x00\n", "", true}, {"oversized", strings.Repeat("x", 4097) + "\n", "", true}, {"boundary", strings.Repeat("x", 4096) + "\n", strings.Repeat("x", 4096), false}} {
		t.Run(tc.name, func(t *testing.T) {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = r.Close(); _ = w.Close() }()
			done := make(chan struct{})
			go func() { defer close(done); _, _ = w.WriteString(tc.input); _ = w.Close() }()
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			token, err := terminalToken(ctx, int(r.Fd()))
			defer clear(token)
			if (err != nil) != tc.reject || string(token) != tc.want {
				t.Fatal("token parsing did not preserve validation semantics")
			}
			_ = r.Close()
			<-done
		})
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close(); _ = w.Close() }()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if b, err := terminalToken(ctx, int(r.Fd())); err == nil || len(b) != 0 {
		t.Fatal("ignored cancellation")
	}
}

func TestInvalidCredentialNeverStartsEncryption(t *testing.T) {
	for _, secret := range [][]byte{nil, []byte("line\nbreak"), []byte(strings.Repeat("x", 4097))} {
		if _, err := launcher.EncryptCredential(context.Background(), secret); err == nil {
			t.Fatal("accepted invalid credential")
		}
	}
}
