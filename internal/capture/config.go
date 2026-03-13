package capture

import "time"

// Config controls capture behavior.
type Config struct {
	InterfaceName string
	PCAPPath      string
	SnapLen       int
	Promiscuous   bool
	ReadTimeout   time.Duration
	BufferSizeMB  int
}
