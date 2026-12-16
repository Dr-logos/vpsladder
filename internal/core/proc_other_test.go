//go:build !windows

package core

import "syscall"

func hiddenAttr() *syscall.SysProcAttr { return nil }
