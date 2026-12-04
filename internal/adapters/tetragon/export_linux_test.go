package tetragon

import "testing"

func TestNativeExporterDestinationsAreLocalAndLiteral(t *testing.T) {
	for _, tc := range []struct {
		address string
		want    bool
	}{
		{"unix:///run/tetragon/tetragon.sock", true},
		{"127.0.0.1:54321", true}, {"[::1]:54321", true}, {"localhost:54321", true},
		{"unapproved.example:54321", false}, {"10.0.0.1:54321", false}, {"127.0.0.1:0", false}, {"localhost:99999", false},
		{"unix:///run/../etc/socket", false}, {"unix:///run/socket%n", false}, {"unix:///run/socket\n", false},
	} {
		if got := ValidExportAddress(tc.address); got != tc.want {
			t.Fatalf("%q: got %v", tc.address, got)
		}
	}
}
