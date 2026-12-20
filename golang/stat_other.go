//go:build !unix && !windows

package g3fc

import (
	"io/fs"
	"time"
)

type fileMeta struct {
	permissions  uint16
	uid          *uint32
	gid          *uint32
	creationTime int64
	modTime      int64
}

// readPlatformFileMeta extracts portable permissions and timestamps from fs.FileInfo.
func readPlatformFileMeta(info fs.FileInfo) fileMeta {
	modTime := info.ModTime()
	if modTime.IsZero() {
		modTime = time.Now()
	}
	return fileMeta{
		permissions:  uint16(info.Mode().Perm()),
		creationTime: timeToTicks(modTime),
		modTime:      timeToTicks(modTime),
	}
}
