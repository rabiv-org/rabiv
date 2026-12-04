package tetragon

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/rabiv-org/rabiv/internal/app/correlate"
)

func TestNativePIDNamespaceIsPreserved(t *testing.T) {
	for _, tc := range []struct {
		name, namespace string
		inum            uint32
		host            bool
	}{
		{"host", `{"inum":4026531836,"is_host":true}`, 4026531836, true},
		{"container_proto_default", `{"inum":4026532561}`, 4026532561, false},
		{"explicit_non_host", `{"inum":4026532561,"is_host":false}`, 4026532561, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := `{"time":"2026-01-02T03:04:05Z","process_exec":{"process":{"exec_id":"exec","pid":7,"ns":{"pid":` + tc.namespace + `},"arguments":"not retained"}}}`
			e, err := Normalize([]byte(raw), 4096)
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(e)
			if err != nil {
				t.Fatal(err)
			}
			var fields struct {
				PIDNamespace struct {
					Inum   uint32 `json:"inum"`
					IsHost bool   `json:"is_host"`
				} `json:"pid_namespace"`
			}
			if json.Unmarshal(encoded, &fields) != nil || fields.PIDNamespace.Inum != tc.inum || fields.PIDNamespace.IsHost != tc.host || strings.Contains(string(encoded), "not retained") {
				t.Fatalf("native process.ns.pid lost or secrets retained: %s", encoded)
			}
		})
	}
}

func TestNativePIDNamespaceMissingAndMalformed(t *testing.T) {
	for _, tc := range []struct {
		field string
		valid bool
	}{
		{"", true},
		{`,"ns":null`, true},
		{`,"ns":{"pid":null}`, true},
		{`,"ns":{"pid":{}}`, true},
		{`,"namespaces":{"pid":{"inum":42,"is_host":true}}`, true},
		{`,"ns":{"pid":{"inum":-1,"is_host":true}}`, false},
		{`,"ns":{"pid":{"inum":4294967296,"is_host":true}}`, false},
		{`,"ns":{"pid":{"inum":1.5}}`, false},
		{`,"ns":{"pid":{"inum":42,"is_host":"true"}}`, false},
		{`,"ns":{"pid":{"inum":42,"inum":43,"is_host":true}}`, false},
	} {
		raw := `{"time":"2026-01-02T03:04:05Z","process_exec":{"process":{"exec_id":"exec","pid":7` + tc.field + `}}}`
		e, err := Normalize([]byte(raw), 4096)
		if (err == nil) != tc.valid || err == nil && e.PIDNamespace != (correlate.PIDNamespace{}) {
			t.Fatalf("missing/malformed namespace %s: %+v %v", tc.field, e, err)
		}
	}
}

func FuzzNormalize(f *testing.F) {
	for _, raw := range []string{`{"time":"2026-01-02T03:04:05Z","process_exec":{"process":{"exec_id":"exec"}}}`, `{"time":"2026-01-02T03:04:05Z","rate_limit_info":{"number_of_dropped_process_events":"7"}}`, `{`, `{"time":null}`} {
		f.Add([]byte(raw))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 8192 {
			t.Skip()
		}
		e, err := Normalize(data, 8192)
		if err != nil {
			return
		}
		if e.At.IsZero() || e.Source != "TETRAGON" || (e.Kind == correlate.SourceLoss) != (e.LossCount != nil) {
			t.Fatal("accepted event violated source/time/loss representation")
		}
	})
}

func TestNativeProfile(t *testing.T) {
	for _, tc := range []struct {
		name, kind, fields string
		want               correlate.EventKind
		valid              bool
	}{
		{"exec", "process_exec", "", correlate.ProcessExec, true},
		{"exit", "process_exit", "", correlate.ProcessExit, true},
		{"file", "process_kprobe", `,"function_name":"security_file_permission","args":[{"file_arg":{"path":"/build/out/中"}},{"int_arg":2}]`, correlate.FileWriteIntent, true},
		{"tcp", "process_kprobe", `,"function_name":"tcp_connect","args":[{"sock_arg":{"daddr":"203.0.113.7","dport":443,"protocol":"IPPROTO_TCP"}}]`, correlate.TCPConnect, true},
		{"no_index_in_wire", "process_kprobe", `,"function_name":"tcp_connect","args":[{"index":0,"sock_arg":{"daddr":"203.0.113.7","dport":443,"protocol":"IPPROTO_TCP"}}]`, correlate.TCPConnect, true},
		{"other_policy", "process_kprobe", `,"function_name":"other_hook","args":[]`, correlate.Unsupported, true},
		{"wrong_profile", "process_kprobe", `,"function_name":"security_file_permission","args":[{"int_arg":2}]`, "", false},
		{"conflicting_file", "process_kprobe", `,"function_name":"security_file_permission","args":[{"file_arg":{"path":"/out"},"int_arg":7},{"int_arg":2}]`, "", false},
		{"conflicting_socket", "process_kprobe", `,"function_name":"tcp_connect","args":[{"sock_arg":{"daddr":"203.0.113.7","dport":443,"protocol":"IPPROTO_TCP"},"string_arg":"conflict"}]`, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := fmt.Sprintf(`{"time":"2026-01-02T03:04:05.123456789Z",%q:{"process":{"exec_id":"opaque-process","docker":%q,"arguments":"not retained","pid":41}%s}}`, tc.kind, strings.Repeat("a", 23), tc.fields)
			e, err := Normalize([]byte(data), 4096)
			if (err == nil) != tc.valid || err == nil && (e.Kind != tc.want || e.At.Nanosecond() != 123456789) {
				t.Fatalf("event=%+v err=%v", e, err)
			}
		})
	}
	for _, raw := range []string{`{`, `{"time":"2026-01-02T03:04:05Z","time":"2026-01-02T03:04:06Z"}`, `{"process_exec":{}}`, `{"time":"2026-01-02T03:04:05Z","process_exec":{"process":{"exec_id":"\ud800"}}}`} {
		if _, err := Normalize([]byte(raw), 4096); err == nil {
			t.Fatal("accepted malformed record")
		}
	}
}

func TestProcessIdentityBounds(t *testing.T) {
	for _, event := range []string{
		`"process_exec":{"process":{"exec_id":"exec"},"parent":{"exec_id":"%s"}}`,
		`"process_kprobe":{"process":{"exec_id":"exec"},"parent":{"exec_id":"%s"},"function_name":"security_file_permission","args":[{"file_arg":{"path":"/file"}},{"int_arg":4}]}`,
		`"process_kprobe":{"process":{"exec_id":"%s"},"function_name":"security_file_permission","args":[{"file_arg":{"path":"/file"}},{"int_arg":4}]}`,
	} {
		data := fmt.Appendf(nil, `{"time":"2026-01-02T03:04:05Z",`+event+`}`, strings.Repeat("x", 1025))
		if _, err := Normalize(data, 4096); !errors.Is(err, ErrRecord) {
			t.Fatalf("oversized ID accepted: %v", err)
		}
	}
}

type failingReader struct{ err error }

func (r failingReader) Read([]byte) (int, error) { return 0, r.err }

func TestStreamReadFailureIsNotTruncation(t *testing.T) {
	readErr := errors.New("test transport failure")
	s, err := NewStream(io.NopCloser(failingReader{readErr}), 4096)
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Next()
	if !errors.Is(err, readErr) || errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("read failure misclassified: %v", err)
	}
}

func TestLossReportsAndTruncatedStream(t *testing.T) {
	for _, count := range []string{`"7"`, `7`, `"0"`} {
		raw := `{"time":"2026-01-02T03:04:05Z","rate_limit_info":{"number_of_dropped_process_events":` + count + `}}`
		e, err := Normalize([]byte(raw), 4096)
		if err != nil || e.Kind != correlate.SourceLoss || e.LossCount == nil {
			t.Fatalf("loss hidden: %+v %v", e, err)
		}
	}
	s, err := NewStream(io.NopCloser(strings.NewReader("{\n")), 1024)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Next(); err == nil {
		t.Fatal("truncated JSON accepted")
	}
	if _, err = s.Next(); err != io.EOF { //nolint:errorlint // Clean exhaustion must return the unwrapped io.EOF sentinel.
		t.Fatal("stream EOF lost")
	}
}
