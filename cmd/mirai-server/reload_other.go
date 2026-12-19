//go:build !unix

package main

import "github.com/zsancc/mirai/pkg/server"

func watchReloadSignal(_ string, _ *server.UserManager) func() {
	return func() {}
}
