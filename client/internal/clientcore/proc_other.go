//go:build !windows

package clientcore

import "os/exec"

func hideSubprocessWindow(_ *exec.Cmd) {}
