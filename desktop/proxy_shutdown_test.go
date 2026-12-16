package main

import "testing"

// TestRestoreIfOwnedOnlyTouchesOwnedProxy 确保本程序未接管系统代理时，
// 退出或停止代理不会误关用户本机正在使用的其他代理软件。
func TestRestoreIfOwnedOnlyTouchesOwnedProxy(t *testing.T) {
	called := false
	restoreIfOwned(
		func() bool { return false },
		func() error { called = true; return nil },
	)
	if called {
		t.Fatal("系统代理并非由本程序接管，不应调用关闭/还原")
	}

	restoreIfOwned(
		func() bool { return true },
		func() error { called = true; return nil },
	)
	if !called {
		t.Fatal("系统代理正由本程序接管，退出时必须调用还原")
	}
}
