package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
)

const (
	installedBinary = "/usr/local/bin/marmot"
	unitPath        = "/etc/systemd/system/marmot.service"
	unitText        = `[Unit]
Description=marmot private mesh
After=network-online.target
Wants=network-online.target
ConditionPathExists=/var/lib/marmot/state.json

[Service]
ExecStart=/usr/local/bin/marmot up
Restart=always
RestartSec=2
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_ADMIN
ProtectHome=yes
PrivateTmp=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
ProtectHostname=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
`
	updateUnitPath  = "/etc/systemd/system/marmot-update.service"
	updateTimerPath = "/etc/systemd/system/marmot-update.timer"
	updateUnitText  = `[Unit]
Description=marmot self-update
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/bin/marmot update
`
	updateTimerText = `[Unit]
Description=check for marmot updates

[Timer]
OnCalendar=hourly
RandomizedDelaySec=15min
Persistent=true

[Install]
WantedBy=timers.target
`
)

func autoUpdate(setting string) error {
	if os.Geteuid() != 0 {
		return errors.New("autoupdate needs root: run it with sudo")
	}
	switch setting {
	case "on":
		if _, err := releaseSource(); err != nil {
			return err
		}
		if err := os.WriteFile(updateUnitPath, []byte(updateUnitText), 0o644); err != nil {
			return err
		}
		if err := os.WriteFile(updateTimerPath, []byte(updateTimerText), 0o644); err != nil {
			return err
		}
		if err := run("systemctl", "daemon-reload"); err != nil {
			return err
		}
		if err := run("systemctl", "enable", "--now", "marmot-update.timer"); err != nil {
			return err
		}
		fmt.Println("this device now checks for signed releases hourly and installs them itself")
		return nil
	case "off":
		exec.Command("systemctl", "disable", "--now", "marmot-update.timer").Run()
		os.Remove(updateTimerPath)
		os.Remove(updateUnitPath)
		exec.Command("systemctl", "daemon-reload").Run()
		fmt.Println("this device no longer updates itself: use 'sudo marmot update'")
		return nil
	}
	return errors.New("usage: marmot autoupdate on|off")
}

func serviceInstalled() bool {
	_, err := os.Stat(unitPath)
	return err == nil
}

func restartService() error { return run("systemctl", "restart", "marmot.service") }

func install() error {
	if os.Geteuid() != 0 {
		return errors.New("install needs root: run it with sudo")
	}
	if _, err := exec.LookPath("systemctl"); err != nil {
		return errors.New("systemd not found: copy the binary into place and run 'marmot up' from your own service manager")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if self != installedBinary {
		if err := copyFile(self, installedBinary); err != nil {
			return err
		}
	}
	if err := os.WriteFile(unitPath, []byte(unitText), 0o644); err != nil {
		return err
	}
	if err := run("systemctl", "daemon-reload"); err != nil {
		return err
	}
	if err := run("systemctl", "enable", "marmot.service"); err != nil {
		return err
	}
	if _, err := os.Stat((paths{defaultDir}).state()); err == nil {
		if err := restartService(); err != nil {
			return err
		}
		fmt.Println("marmot installed and running")
		return nil
	}
	fmt.Println("marmot installed. Next: 'sudo marmot init' for the first device, or 'sudo marmot join <invite>'")
	return nil
}

func uninstall() error {
	if os.Geteuid() != 0 {
		return errors.New("uninstall needs root: run it with sudo")
	}
	exec.Command("systemctl", "disable", "--now", "marmot.service", "marmot-update.timer").Run()
	os.Remove(unitPath)
	os.Remove(updateTimerPath)
	os.Remove(updateUnitPath)
	os.Remove(installedBinary + ".previous")
	exec.Command("systemctl", "daemon-reload").Run()
	os.Remove(installedBinary)
	fmt.Println("marmot removed. Keys and network membership remain in " + defaultDir)
	return nil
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
