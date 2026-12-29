package attack

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/addxemmm/wifi-test-tool/internal/job"
)

func newTimer(seconds int) *time.Timer {
	return time.NewTimer(time.Duration(seconds) * time.Second)
}

func after(seconds int) <-chan time.Time {
	return time.After(time.Duration(seconds) * time.Second)
}

// randHex returns n random bytes encoded as lowercase hex. It falls back to a
// time-derived suffix only if the system entropy source fails.
func randHex(nBytes int) string {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", uint64(time.Now().UnixNano())&((1<<(uint(nBytes)*8))-1))
	}
	return hex.EncodeToString(b)
}

// captureSuffix returns a collision-resistant suffix for generated capture
// filenames: the job ID when available, otherwise fresh random bytes.
func captureSuffix(j *job.Job) string {
	if j != nil {
		if id := j.ID(); id != "" {
			return id
		}
	}
	return randHex(4)
}
