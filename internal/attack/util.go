package attack

import "time"

func newTimer(seconds int) *time.Timer {
	return time.NewTimer(time.Duration(seconds) * time.Second)
}

func after(seconds int) <-chan time.Time {
	return time.After(time.Duration(seconds) * time.Second)
}
