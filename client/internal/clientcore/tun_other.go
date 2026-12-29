//go:build !windows

package clientcore

import (
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func KillStaleCoreByPath(_ string) int {
	return 0
}

func RecoverStaleTunPlatformState(paths Paths) {
	raw, err := os.ReadFile(paths.CorePIDFile)
	if err != nil {
		return
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err == nil && pid > 1 && pid != os.Getpid() {
		_ = syscall.Kill(pid, syscall.SIGTERM)
	}
	_ = os.Remove(paths.CorePIDFile)
}

func PrepareTunUplinkSession(_ Paths, _ string) (*ForwardingLease, string, error) {
	return nil, "", nil
}

func SwitchTunUplinkIfNeeded(_ Paths, _, _ string, _ *CoreProcess) (string, bool, error) {
	return "", false, nil
}

func WaitTunInterfaceReady(_ string, _ time.Duration, _ <-chan struct{}) error {
	return nil
}

func EnsureLanFirewallRule(_ string) error {
	return nil
}

func FlushSystemDNSCache() {}
