package main

import "errors"

func serviceInstalled() bool { return false }

func restartService() error { return nil }

func install() error {
	return errors.New("no service installer on macOS yet: run 'sudo marmot up' from launchd or a terminal")
}

func uninstall() error { return errors.New("nothing was installed on macOS") }
