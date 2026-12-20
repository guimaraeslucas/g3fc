//go:build unix

package g3fc

import (
	"io/fs"
	"syscall"
	"time"
)

type fileMeta struct {
	permissions  uint16
	uid          *uint32
	gid          *uint32
	creationTime int64
	modTime      int64
}

// readPlatformFileMeta extracts POSIX permissions, UID/GID, and timestamps from fs.FileInfo.
func readPlatformFileMeta(info fs.FileInfo) fileMeta {
	now := time.Now()
	modTime := info.ModTime()
	if modTime.IsZero() {
		modTime = now
	}
	meta := fileMeta{
		permissions:  uint16(info.Mode().Perm()),
		creationTime: timeToTicks(modTime),
		modTime:      timeToTicks(modTime),
	}
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st != nil {
		uid := uint32(st.Uid)
		gid := uint32(st.Gid)
		meta.uid = &uid
		meta.gid = &gid
	}
	return meta
}
