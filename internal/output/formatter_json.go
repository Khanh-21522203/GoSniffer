package output

import (
	"encoding/json"

	"gosniffer/internal/model"
)

type JSONFormatter struct{}

func NewJSONFormatter() *JSONFormatter {
	return &JSONFormatter{}
}

func (f *JSONFormatter) Format(e model.EnrichedPacketEvent) ([]byte, error) {
	return json.Marshal(e)
}
