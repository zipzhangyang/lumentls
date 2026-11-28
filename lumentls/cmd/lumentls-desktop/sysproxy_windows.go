//go:build windows

package main

import (
	"syscall"

	"golang.org/x/sys/windows/registry"
)

var (
	wininet            = syscall.NewLazyDLL("wininet.dll")
	procInternetSetOpt = wininet.NewProc("InternetSetOptionW")
)

const (
	internetOptionSettingsChanged = 39
	internetOptionRefresh         = 37
)

func ApplySystemProxy(enable bool, proxyAddr string) {
	k, _, err := registry.CreateKey(
		registry.CURRENT_USER,
		`Software\Microsoft\Windows\CurrentVersion\Internet Settings`,
		registry.SET_VALUE,
	)
	if err != nil {
		return
	}
	defer k.Close()

	if enable && proxyAddr != "" {
		_ = k.SetDWordValue("ProxyEnable", 1)
		_ = k.SetStringValue("ProxyServer", proxyAddr)
		_ = k.SetStringValue("ProxyOverride", "localhost;127.*;10.*;172.16.*;172.17.*;172.18.*;172.19.*;172.2*;172.30.*;172.31.*;192.168.*;<local>")
	} else {
		_ = k.SetDWordValue("ProxyEnable", 0)
	}

	_, _, _ = procInternetSetOpt.Call(0, internetOptionSettingsChanged, 0, 0)
	_, _, _ = procInternetSetOpt.Call(0, internetOptionRefresh, 0, 0)
}
