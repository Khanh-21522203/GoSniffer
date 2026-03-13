package tlsdecrypt

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
)

// SecretStore keeps parsed key log secrets indexed by client random and label.
type SecretStore struct {
	byClientRandom map[string]map[string][]byte
}

func newSecretStore() *SecretStore {
	return &SecretStore{byClientRandom: make(map[string]map[string][]byte)}
}

func (s *SecretStore) put(clientRandom string, label string, secret []byte) {
	clientRandom = strings.ToLower(clientRandom)
	label = strings.ToUpper(label)
	if _, ok := s.byClientRandom[clientRandom]; !ok {
		s.byClientRandom[clientRandom] = make(map[string][]byte)
	}
	s.byClientRandom[clientRandom][label] = append([]byte(nil), secret...)
}

func (s *SecretStore) get(clientRandom string, label string) ([]byte, bool) {
	if s == nil {
		return nil, false
	}
	clientRandom = strings.ToLower(clientRandom)
	label = strings.ToUpper(label)
	labels, ok := s.byClientRandom[clientRandom]
	if !ok {
		return nil, false
	}
	secret, ok := labels[label]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), secret...), true
}

// LoadKeyLog loads secrets from an NSS-style TLS key log file.
func LoadKeyLog(path string) (*SecretStore, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open key log: %w", err)
	}
	defer f.Close()

	store := newSecretStore()
	scanner := bufio.NewScanner(f)
	buf := make([]byte, 0, 1024)
	scanner.Buffer(buf, 1024*1024)

	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		parts := strings.Fields(line)
		if len(parts) != 3 {
			return nil, fmt.Errorf("invalid key log line %d: expected 3 fields", lineNo)
		}

		label := strings.ToUpper(parts[0])
		clientRandom := strings.ToLower(parts[1])
		secretHex := strings.ToLower(parts[2])

		if _, err := hex.DecodeString(clientRandom); err != nil {
			return nil, fmt.Errorf("invalid client random on line %d: %w", lineNo, err)
		}
		secret, err := hex.DecodeString(secretHex)
		if err != nil {
			return nil, fmt.Errorf("invalid secret on line %d: %w", lineNo, err)
		}
		if len(secret) == 0 {
			return nil, fmt.Errorf("empty secret on line %d", lineNo)
		}

		store.put(clientRandom, label, secret)
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read key log: %w", err)
	}

	return store, nil
}
