package presentation

import "testing"

func TestPresentationCommands(t *testing.T) {
	for _, args := range [][]string{{"watch"}, {"watch", "--format", "json"}, {"report", "list", "--limit", "100"}, {"report", "show", "--session", "s-abc", "--job", "123"}, {"watch", "--help"}, {"report", "show", "-h"}, {"report"}} {
		if _, err := ParseCommand(args); err != nil {
			t.Fatalf("valid command %v: %v", args, err)
		}
	}
	for _, args := range [][]string{{"watch", "--latest"}, {"watch", "extra"}, {"watch", "--format", "plain"}, {"report", "list", "--limit", "101"}, {"report", "list", "--limit", "0"}, {"report", "show"}, {"report", "show", "--session", ".."}, {"report", "show", "--session", "s/a"}, {"report", "show", "--session", "s", "--job", "01"}, {"report", "show", "--session", "s", "--job", "1/2"}, {"report", "show", "--session", "s", "--root", "/tmp"}} {
		if _, err := ParseCommand(args); err == nil {
			t.Fatalf("accepted invalid command %v", args)
		}
	}
}
