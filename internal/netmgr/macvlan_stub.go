//go:build !linux

package netmgr

import "errors"

func ensureMacvlanInterface(_, _, _, _ string) error {
	return errors.New("macvlan unique-IP mode is only supported on Linux hosts")
}

func removeMacvlanInterface(_ string) error {
	return nil
}
