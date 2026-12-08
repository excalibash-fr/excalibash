//go:build !windows

package main

import "errors"

// runAsService only exists on Windows: elsewhere systemd, launchd or cron run the agent directly.
func runAsService([]string, string) error {
	return errors.New("--service n'existe que sous Windows (ailleurs, systemd ou launchd lancent l'agent directement)")
}
