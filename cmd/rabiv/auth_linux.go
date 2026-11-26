package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/rabiv-org/rabiv/internal/adapters/launcher"
	"github.com/rabiv-org/rabiv/internal/app/monitor"
	"golang.org/x/sys/unix"
)

func runAuth(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("use rabiv auth configure|check|remove")
	}
	if args[0] != "configure" && args[0] != "check" && args[0] != "remove" {
		return errors.New("invalid auth operation")
	}
	f := flags("auth")
	path := f.String("deployment", launcher.DefaultDeployment, "trusted deployment")
	if f.Parse(args[1:]) != nil || f.NArg() != 0 || *path != launcher.DefaultDeployment {
		return errors.New("invalid auth arguments")
	}
	if os.Getuid() != 0 || os.Geteuid() != 0 {
		return launcher.ErrUnauthorized
	}
	d, err := launcher.LoadDeployment(*path)
	if err != nil {
		return err
	}
	if args[0] == "check" {
		_, err := authCheck(ctx, d, "", out)
		return err
	}
	store, err := launcher.OpenCredentialStore(d.CredentialDir)
	if err != nil {
		return err
	}
	defer func() { _ = store.Close() }()
	if args[0] == "remove" {
		if err := store.Remove("gitlab-api.cred"); err != nil {
			return err
		}
		_, err = io.WriteString(out, "Encrypted credential removed; loaded roles retain it until exit. Revoke the token in GitLab separately.\n")
		return err
	}
	return configureCredential(ctx, d, store, out)
}

func configureCredential(ctx context.Context, d launcher.Deployment, store *launcher.CredentialStore, out io.Writer) error {
	ctx, cancel := context.WithTimeout(ctx, 120*time.Second)
	defer cancel()
	token, err := readHiddenToken(ctx)
	if err != nil {
		return err
	}
	defer clear(token)
	cipher, err := launcher.EncryptCredential(ctx, token)
	clear(token)
	if err != nil {
		return err
	}
	defer clear(cipher)
	name, err := store.Stage(cipher)
	if err != nil {
		return err
	}
	// A failed candidate check never replaces the previous credential. Cleanup
	// errors remain visible, including uncertain directory synchronization.
	if _, err = authCheck(ctx, d, name, out); err != nil {
		return errors.Join(err, store.Remove(name))
	}
	if ctx.Err() != nil {
		return errors.Join(ctx.Err(), store.Remove(name))
	}
	if err = store.Commit(name); err != nil {
		if !errors.Is(err, launcher.ErrCredentialCommit) {
			err = errors.Join(err, store.Remove(name))
		}
		return err
	}
	_, err = io.WriteString(out, "Encrypted credential committed. Subsequent roles use it; revoke expired or replaced tokens in GitLab separately.\n")
	return err
}

func authCheck(ctx context.Context, d launcher.Deployment, candidate string, out io.Writer) (monitor.Reply, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	c, err := launcher.Dial(ctx, d.SocketPath)
	if err != nil {
		return monitor.Reply{}, err
	}
	defer func() { _ = c.Close() }()
	r, err := c.Execute(ctx, monitor.Request{Operation: monitor.AuthCheck, Candidate: candidate}, nil)
	if err != nil {
		return r, err
	}
	if err = json.NewEncoder(out).Encode(struct{ State, Code, ArtifactAccess string }{r.State, r.Code, r.ArtifactAccess}); err != nil {
		return r, err
	}
	if r.State != "COMPLETED" {
		return r, errors.New("credential access validation failed; saved credential unchanged")
	}
	return r, nil
}

// readHiddenToken uses the local controlling terminal, never arguments, an
// environment variable or a conversation. Restore termios on ordinary signals
// and timeout; no guarantee is made after SIGKILL or a host failure.
func readHiddenToken(ctx context.Context) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, errors.New("credential configure requires an interactive terminal")
	}
	defer func() { _ = tty.Close() }()
	fd := int(tty.Fd())
	old, err := unix.IoctlGetTermios(fd, unix.TCGETS)
	if err != nil {
		return nil, errors.New("terminal unavailable")
	}
	quiet := *old
	quiet.Lflag &^= unix.ECHO | unix.ECHONL | unix.ICANON
	quiet.Cc[unix.VMIN] = 1
	quiet.Cc[unix.VTIME] = 0
	if unix.IoctlSetTermios(fd, unix.TCSETS, &quiet) != nil {
		return nil, errors.New("cannot disable terminal echo")
	}
	defer func() { _ = unix.IoctlSetTermios(fd, unix.TCSETS, old); _, _ = fmt.Fprintln(tty) }()
	if _, err = fmt.Fprint(tty, "Dedicated GitLab access token (not account password): "); err != nil {
		return nil, errors.New("terminal write failed")
	}
	return terminalToken(ctx, fd)
}

func terminalToken(ctx context.Context, fd int) ([]byte, error) {
	buf := make([]byte, 0, 4096)
	for ctx.Err() == nil {
		ch, err := terminalByte(ctx, fd)
		if err != nil {
			break
		}
		switch ch {
		case '\n', '\r':
			if len(buf) > 0 {
				return buf, nil
			}
			clear(buf)
			return nil, launcher.ErrCredential
		case 127, 8:
			if len(buf) > 0 {
				buf[len(buf)-1] = 0
				buf = buf[:len(buf)-1]
			}
		default:
			if ch < 33 || ch > 126 || len(buf) == 4096 {
				clear(buf)
				return nil, launcher.ErrCredential
			}
			buf = append(buf, ch)
		}
	}
	clear(buf)
	return nil, errors.New("credential input interrupted or unavailable")
}

func terminalByte(ctx context.Context, fd int) (byte, error) {
	var ch [1]byte
	defer clear(ch[:])
	for ctx.Err() == nil {
		fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
		_, err := unix.Poll(fds, 100)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil || fds[0].Revents&(unix.POLLERR|unix.POLLNVAL) != 0 {
			return 0, launcher.ErrCredential
		}
		if fds[0].Revents&unix.POLLIN != 0 {
			n, err := unix.Read(fd, ch[:])
			if err != nil || n != 1 {
				return 0, launcher.ErrCredential
			}
			return ch[0], nil
		}
		if fds[0].Revents&unix.POLLHUP != 0 {
			return 0, launcher.ErrCredential
		}
	}
	return 0, ctx.Err()
}
