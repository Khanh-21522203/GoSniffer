package tlsdecrypt

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadKeyLogSuccess(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sslkeys.log")
	content := "# test\nCLIENT_TRAFFIC_SECRET_0 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write keylog: %v", err)
	}

	store, err := LoadKeyLog(path)
	if err != nil {
		t.Fatalf("load keylog: %v", err)
	}
	if _, ok := store.get("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", "CLIENT_TRAFFIC_SECRET_0"); !ok {
		t.Fatalf("expected secret to be loaded")
	}
}

func TestLoadKeyLogRejectsInvalidLine(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sslkeys.log")
	content := "CLIENT_TRAFFIC_SECRET_0 only-two-fields\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write keylog: %v", err)
	}

	if _, err := LoadKeyLog(path); err == nil {
		t.Fatalf("expected invalid line error")
	}
}
