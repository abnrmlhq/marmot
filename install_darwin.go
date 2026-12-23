package main

import (
	"errors"
	"io"
	"os"
)

const installedBinary = "/usr/local/bin/marmot"

func serviceInstalled() bool { return false }

func restartService() error { return nil }

func install() error {
	return errors.New("no service installer on macOS yet: run 'sudo marmot up' from launchd or a terminal")
}

func uninstall() error { return errors.New("nothing was installed on macOS") }

func autoUpdate(string) error {
	return errors.New("no scheduled updates on macOS yet: run 'sudo marmot update'")
}

func copyFile(from, to string) error {
	src, err := os.Open(from)
	if err != nil {
		return err
	}
	defer src.Close()
	tmp := to + ".new"
	dst, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		return err
	}
	if err := dst.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, to)
}
