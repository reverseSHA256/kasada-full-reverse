//go:build !windows

package main

import (
	"syscall"
	"time"
)

// liveProcessCPU is this process's user+system CPU so far.
func liveProcessCPU() time.Duration {
	var u syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &u)
	return time.Duration(u.Utime.Nano() + u.Stime.Nano())
}
