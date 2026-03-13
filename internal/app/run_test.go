package app

import (
	"testing"

	"gosniffer/internal/config"
)

func TestSelectFormatterByOutputMode(t *testing.T) {
	tests := []struct {
		name    string
		mode    string
		wantErr bool
	}{
		{name: "text", mode: config.OutputText, wantErr: false},
		{name: "json", mode: config.OutputJSON, wantErr: false},
		{name: "invalid", mode: "xml", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			formatter, err := selectFormatter(tc.mode)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for mode %s", tc.mode)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if formatter == nil {
				t.Fatalf("expected non-nil formatter")
			}
		})
	}
}
