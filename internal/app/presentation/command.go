// Package presentation contains bounded read-only projections, not verification authority.
package presentation

import (
	"errors"
	"flag"
	"io"
	"strings"

	"github.com/rabiv-org/rabiv/internal/domain/artifact"
)

var ErrArguments = errors.New("invalid presentation arguments; use rabiv watch --help or rabiv report --help")

// ErrReported means the UI child already emitted its sanitized diagnostic.
var ErrReported = errors.New("presentation command failed")

type Options struct {
	Command, Format, Session, Job string
	Limit                         int
	NoColor                       bool
	Help                          string
}

const RootHelp = `Usage: rabiv <command> [options]

  watch              Observe the active monitoring session
  report             Browse committed session and job reports
  monitor            Run a bounded monitoring session
  auth               Configure, check or remove the GitLab credential
  policy validate    Validate a policy document

Use rabiv <command> --help for details.
`

const reportHelp = `Usage: rabiv report <command> [options]

  list    List committed monitoring sessions
  show    Show a session summary or a job assessment

Use rabiv report <command> --help for details.
`

func ParseCommand(args []string) (Options, error) {
	o, args, err := parseAction(args)
	if err != nil || o.Help != "" {
		return o, err
	}
	f := flag.NewFlagSet(o.Command, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	f.StringVar(&o.Format, "format", "styled", "styled or json")
	f.BoolVar(&o.NoColor, "no-color", false, "disable color")
	if o.Command == "list" {
		f.IntVar(&o.Limit, "limit", 20, "number of sessions (1..100)")
	}
	if o.Command == "show" {
		f.StringVar(&o.Session, "session", "", "committed session ID")
		f.StringVar(&o.Job, "job", "", "job ID within that session")
	}
	if err := f.Parse(args); errors.Is(err, flag.ErrHelp) {
		o.Help = commandHelp(o.Command)
		return o, nil
	} else if err != nil || f.NArg() != 0 {
		return o, ErrArguments
	}
	if o.Format != "styled" && o.Format != "json" || o.Limit < 1 || o.Limit > 100 || o.Command == "show" && (!ValidSession(o.Session) || o.Job != "" && !ValidJobID(o.Job)) {
		return o, ErrArguments
	}
	return o, nil
}

func parseAction(args []string) (Options, []string, error) {
	o := Options{Format: "styled", Limit: 20}
	if len(args) == 0 {
		return o, nil, ErrArguments
	}
	switch args[0] {
	case "watch":
		o.Command = "watch"
		args = args[1:]
	case "report":
		if len(args) == 1 || len(args) == 2 && (args[1] == "-h" || args[1] == "--help") {
			o.Help = reportHelp
			return o, nil, nil
		}
		if args[1] != "list" && args[1] != "show" {
			return o, nil, ErrArguments
		}
		o.Command, args = args[1], args[2:]
	default:
		return o, nil, ErrArguments
	}
	return o, args, nil
}

func commandHelp(command string) string {
	usage, extra := "rabiv watch [options]", ""
	switch command {
	case "list":
		usage, extra = "rabiv report list [options]", "  --limit N           Sessions to list (1..100; default 20)\n"
	case "show":
		usage, extra = "rabiv report show --session ID [options]", "  --session ID        Required session ID\n  --job ID            Show this job within the session\n"
	}
	return "Usage: " + usage + "\n\n" + extra + "  --format FORMAT     styled (default) or json\n  --no-color          Disable color\n  -h, --help          Show help\n"
}

func ValidSession(id string) bool {
	return artifact.ValidateID(id) == nil && id != "." && id != ".."
}

func ValidJobID(id string) bool {
	return len(id) > 0 && len(id) <= 1024 && id[0] != '0' && strings.IndexFunc(id, func(r rune) bool { return r < '0' || r > '9' }) == -1
}
