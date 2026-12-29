package vault

import (
	"encoding/binary"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

const serviceCredentialDir = "/run/credentials/portal.service"

// systemd may give the DynamicUser read access to a root-owned credential
// with a named POSIX ACL. The group class bits in stat(2) then represent the
// ACL mask, not the owning group's permissions. Never extend this exception
// to the persistent master key, ordinary files, or different service units.
func isServiceCredential(f *os.File) bool {
	uid := os.Geteuid()
	if uid == 0 || f.Name() != serviceCredentialDir+"/master.key" || os.Getenv("CREDENTIALS_DIRECTORY") != serviceCredentialDir {
		return false
	}
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0440 || fi.Size() != KeySize {
		return false
	}
	info := fi.Sys().(*syscall.Stat_t)
	if info.Nlink != 1 || info.Uid != 0 || info.Gid != 0 {
		return false
	}
	var fs unix.Statfs_t
	if unix.Fstatfs(int(f.Fd()), &fs) != nil || fs.Flags&unix.ST_RDONLY == 0 {
		return false
	}
	var acl [44]byte
	n, err := unix.Fgetxattr(int(f.Fd()), "system.posix_acl_access", acl[:])
	return err == nil && n == len(acl) && credentialACL(acl[:], uint32(uid))
}

// Linux uapi linux/posix_acl{,_xattr}.h. Match one exact, minimal ACL.
// No extra user, group or "other" permissions may be present.
func credentialACL(raw []byte, uid uint32) bool {
	const noID = ^uint32(0)
	if len(raw) != 4+5*8 || binary.LittleEndian.Uint32(raw) != 2 || uid == 0 || uid == noID {
		return false
	}
	for i, entry := range [...]struct {
		tag, perm uint16
		id        uint32
	}{
		{0x01, 4, noID}, // owner (root)
		{0x02, 4, uid},  // named service user
		{0x04, 0, noID}, // owning group
		{0x10, 4, noID}, // mask
		{0x20, 0, noID}, // other
	} {
		b := raw[4+i*8:]
		if binary.LittleEndian.Uint16(b) != entry.tag || binary.LittleEndian.Uint16(b[2:]) != entry.perm || binary.LittleEndian.Uint32(b[4:]) != entry.id {
			return false
		}
	}
	return true
}
