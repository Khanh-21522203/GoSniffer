package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestWantsVersion(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want bool
	}{
		{name: "long flag", args: []string{"--version"}, want: true},
		{name: "subcommand", args: []string{"version"}, want: true},
		{name: "mixed args", args: []string{"--pcap", "x.pcap", "--version"}, want: true},
		{name: "no version", args: []string{"--interface", "eth0"}, want: false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := wantsVersion(tc.args)
			if got != tc.want {
				t.Fatalf("unexpected wantsVersion result: got=%v want=%v", got, tc.want)
			}
		})
	}
}

func TestPrintVersion(t *testing.T) {
	prevVersion, prevCommit, prevBuildDate := version, commit, buildDate
	version = "1.2.3"
	commit = "abc1234"
	buildDate = "2026-03-13T00:00:00Z"
	t.Cleanup(func() {
		version = prevVersion
		commit = prevCommit
		buildDate = prevBuildDate
	})

	var buf bytes.Buffer
	printVersion(&buf)

	out := buf.String()
	if !strings.Contains(out, "GoSniffer 1.2.3") {
		t.Fatalf("missing version line: %q", out)
	}
	if !strings.Contains(out, "commit=abc1234") {
		t.Fatalf("missing commit line: %q", out)
	}
	if !strings.Contains(out, "date=2026-03-13T00:00:00Z") {
		t.Fatalf("missing build date line: %q", out)
	}
}
