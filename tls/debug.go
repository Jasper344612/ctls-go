package tls

import (
	"os"
	"strings"
)

// debugSetting reads the TLS knobs exposed by the upstream implementation.
type debugSetting string

func (s debugSetting) Value() string {
	fields := strings.Split(os.Getenv("GODEBUG"), ",")
	for i := len(fields) - 1; i >= 0; i-- {
		if value, ok := strings.CutPrefix(fields[i], string(s)+"="); ok {
			return value
		}
	}
	return ""
}
