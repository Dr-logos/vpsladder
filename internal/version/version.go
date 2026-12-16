// Package version 保存构建版本号。
//
// 版本号的唯一来源是仓库根目录的 VERSION 文件，
// 由 build.ps1 通过 -ldflags "-X vpsladder/internal/version.Version=<ver>" 注入。
// 直接 go build 时得到的是 dev 版本，用来区分非发布构建。
package version

// Version 是当前构建版本。
var Version = "0.0.0-dev"
