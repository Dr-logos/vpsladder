//go:build !windows

package core

import "os/exec"

func hideWindow(_ *exec.Cmd) {}

func isSingBoxProcess(_ int) bool { return false }

// CoreProcessAlive 在非 Windows 平台不做进程名校验，返回 false。
func CoreProcessAlive(_ int) bool { return false }

func attachKillOnCloseJob(_ int) (func(), error) { return func() {}, nil }
