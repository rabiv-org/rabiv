package launcher

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"time"

	"golang.org/x/sys/unix"
)

const MaxCiphertext = 16 << 10

var ErrCredential = errors.New("encrypted credential operation failed")
var ErrCredentialCommit = errors.New("credential replacement visible; durability uncertain")

// CredentialStore is administrator-only ciphertext storage. It never receives
// plaintext on disk. Its directory is provisioned externally, not repaired here.
type CredentialStore struct{ dir *os.File }

func OpenCredentialStore(path string) (*CredentialStore, error) {
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return nil, ErrUnauthorized
	}
	f, err := openBase(path, 0700)
	if err != nil {
		return nil, err
	}
	return &CredentialStore{dir: f}, nil
}
func (s *CredentialStore) Close() error { return s.dir.Close() }

// EncryptCredential passes a token only on stdin to the installed systemd
// implementation. Diagnostics are discarded because errors may contain secrets.
func EncryptCredential(ctx context.Context, token []byte) ([]byte, error) {
	if len(token) == 0 || len(token) > 4096 || bytes.ContainsAny(token, "\x00\r\n") {
		return nil, ErrCredential
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/bin/systemd-creds", "encrypt", "--with-key=host", "--name=gitlab-api", "-", "-")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	cmd.Stdin = bytes.NewReader(token)
	cmd.Stderr = io.Discard
	cmd.WaitDelay = time.Second
	out := &commandOutput{limit: MaxCiphertext}
	cmd.Stdout = out
	if cmd.Run() != nil || out.Len() == 0 {
		return nil, ErrCredential
	}
	return out.Bytes(), nil
}

func (s *CredentialStore) Stage(cipher []byte) (string, error) {
	if len(cipher) == 0 || len(cipher) > MaxCiphertext {
		return "", ErrCredential
	}
	name := opaque("candidate")
	if writeExclusive(s.dir, name, cipher, 0600) != nil {
		return "", ErrCredential
	}
	return name, nil
}

func (s *CredentialStore) validate(name string) error {
	if name != "gitlab-api.cred" && (!childName(name) || len(name) < 11 || name[:10] != "candidate-") {
		return ErrCredential
	}
	var st unix.Stat_t
	if unix.Fstatat(int(s.dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || !validCipherMetadata(st) {
		return ErrCredential
	}
	return nil
}

func validCipherMetadata(st unix.Stat_t) bool {
	return st.Mode&unix.S_IFMT == unix.S_IFREG && st.Mode&07777 == 0600 && st.Uid == 0 && st.Gid == 0 && st.Nlink == 1 && st.Size > 0 && st.Size <= MaxCiphertext
}

func (s *CredentialStore) Commit(name string) error {
	if name == "gitlab-api.cred" || s.validate(name) != nil {
		return ErrCredential
	}
	if err := s.validate("gitlab-api.cred"); err != nil {
		var st unix.Stat_t
		if !errors.Is(unix.Fstatat(int(s.dir.Fd()), "gitlab-api.cred", &st, unix.AT_SYMLINK_NOFOLLOW), unix.ENOENT) {
			return ErrCredential
		}
	}
	if unix.Renameat(int(s.dir.Fd()), name, int(s.dir.Fd()), "gitlab-api.cred") != nil {
		return ErrCredential
	}
	if s.dir.Sync() != nil {
		return ErrCredentialCommit
	}
	return nil
}

func (s *CredentialStore) Remove(name string) error {
	if s.validate(name) != nil {
		return ErrCredential
	}
	if unix.Unlinkat(int(s.dir.Fd()), name, 0) != nil {
		return ErrCredential
	}
	if s.dir.Sync() != nil {
		return ErrCredentialCommit
	}
	return nil
}
