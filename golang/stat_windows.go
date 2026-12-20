//go:build windows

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

// readPlatformFileMeta extracts Windows creation/modification timestamps and synthesized POSIX mode bits.
func readPlatformFileMeta(info fs.FileInfo) fileMeta {
	modTime := info.ModTime()
	if modTime.IsZero() {
		modTime = time.Now()
	}
	perm := uint16(info.Mode().Perm())
	if perm == 0 {
		if info.IsDir() {
			perm = 0o755
		} else {
			perm = 0o644
		}
	}
	meta := fileMeta{
		permissions:  perm,
		creationTime: timeToTicks(modTime),
		modTime:      timeToTicks(modTime),
	}
	if fad, ok := info.Sys().(*syscall.Win32FileAttributeData); ok && fad != nil {
		ct := time.Unix(0, fad.CreationTime.Nanoseconds())
		meta.creationTime = timeToTicks(ct)
	}
	return meta
}
