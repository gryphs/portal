package service

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

const serviceUser = "portal-svc"
const credentialPath = "/run/credentials/portal.service/master.key"

var ErrIdentity = errors.New("portal.service requires its own dynamic user and group")

// systemd reuses static users even with DynamicUser=yes. Do not mix the
// service's state or credentials with an existing local login or group.
// Read just the local authorities here so a live dynamic user supplied
// through nss-systemd does not cause a false collision on an upgrade.
func (m Manager) checkIdentity(uid, gid int) error {
	for _, file := range []string{"/etc/passwd", "/etc/group"} {
		if err := m.checkFile(file, uid, gid); err != nil {
			return fmt.Errorf("%s: %w", file, err)
		}
	}
	return nil
}

func (m Manager) checkFile(path string, uid, gid int) error {
	f, err := os.Open(m.path(path))
	if err != nil {
		return err
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	s.Buffer(make([]byte, 4096), 4<<20)
	for s.Scan() {
		line := s.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		parts := strings.SplitN(line, ":", 5)
		if parts[0] == serviceUser {
			return ErrIdentity
		}
		if len(parts) < 4 {
			continue
		}
		id, _ := strconv.Atoi(parts[2])
		if path == "/etc/group" {
			if gid > 0 && id == gid {
				return ErrIdentity
			}
			for member := range strings.SplitSeq(parts[3], ",") {
				if member == serviceUser {
					return ErrIdentity
				}
			}
		} else if uid > 0 || gid > 0 {
			primary, _ := strconv.Atoi(parts[3])
			if uid > 0 && id == uid || gid > 0 && primary == gid {
				return ErrIdentity
			}
		}
	}
	return s.Err()
}

// CheckRuntime also runs on boot, before opening the database or key.
// The managed unit uses a credential provided by systemd on Linux.
func CheckRuntime(key string) error {
	if key != credentialPath {
		return nil
	}
	return System().checkDynamic(os.Geteuid(), os.Getegid(), os.Getenv("CREDENTIALS_DIRECTORY"))
}

func (m Manager) checkDynamic(uid, gid int, dir string) error {
	dynamic := func(n int) bool { return n >= 61184 && n <= 65519 }
	if !dynamic(uid) || !dynamic(gid) || dir+"/master.key" != credentialPath {
		return ErrIdentity
	}
	return m.checkIdentity(uid, gid)
}
