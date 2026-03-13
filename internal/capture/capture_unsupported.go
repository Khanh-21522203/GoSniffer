//go:build !linux

package capture

import "errors"

func New(cfg Config) (Capturer, error) {
	if cfg.PCAPPath != "" {
		return newPCAPReplayCapturer(cfg)
	}
	return nil, errors.New("packet capture is supported only on Linux")
}
