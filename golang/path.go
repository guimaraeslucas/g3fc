package g3fc

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

type inputItem struct {
	localPath     string
	archivePath   string
	entryType     string
	size          uint64
	meta          fileMeta
	symlinkTarget string
}

// validateArchivePath verifies that p is a safe relative POSIX path per G3FC v2.0 Section 5.1 and 12.
// It rejects empty paths, invalid UTF-8, NUL bytes, backslashes, leading slashes, Windows drive
// prefixes, empty segments, and "." or ".." traversal segments.
func validateArchivePath(p string) (string, error) {
	if p == "" {
		return "", fmt.Errorf("%w: empty archive path", ErrPathTraversal)
	}
	if !utf8.ValidString(p) {
		return "", fmt.Errorf("%w: non-UTF-8 archive path", ErrPathTraversal)
	}
	if strings.ContainsRune(p, '\x00') || strings.ContainsRune(p, '\\') {
		return "", fmt.Errorf("%w: forbidden character in path %q", ErrPathTraversal, p)
	}
	if strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("%w: absolute path %q", ErrPathTraversal, p)
	}
	if len(p) >= 2 && isASCIIAlpha(p[0]) && p[1] == ':' {
		return "", fmt.Errorf("%w: drive-prefixed path %q", ErrPathTraversal, p)
	}
	parts := strings.SplitSeq(p, "/")
	for seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return "", fmt.Errorf("%w: unsafe segment %q in path %q", ErrPathTraversal, seg, p)
		}
	}
	return p, nil
}

// validateSymlinkTarget ensures a symbolic link target is relative and cannot escape the extraction root.
func validateSymlinkTarget(linkArchivePath, target string) error {
	if target == "" {
		return fmt.Errorf("%w: empty symlink target for %q", ErrPathTraversal, linkArchivePath)
	}
	if !utf8.ValidString(target) || strings.ContainsRune(target, '\x00') || strings.ContainsRune(target, '\\') {
		return fmt.Errorf("%w: unsafe symlink target %q", ErrPathTraversal, target)
	}
	if strings.HasPrefix(target, "/") {
		return fmt.Errorf("%w: absolute symlink target %q", ErrPathTraversal, target)
	}
	if len(target) >= 2 && isASCIIAlpha(target[0]) && target[1] == ':' {
		return fmt.Errorf("%w: drive-prefixed symlink target %q", ErrPathTraversal, target)
	}
	dir := path.Dir(linkArchivePath)
	if dir == "." {
		dir = ""
	}
	resolved := path.Clean(path.Join(dir, target))
	if resolved == ".." || strings.HasPrefix(resolved, "../") || strings.HasPrefix(resolved, "/") {
		return fmt.Errorf("%w: symlink %q -> %q escapes extraction root", ErrPathTraversal, linkArchivePath, target)
	}
	return nil
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

// normalizeArchiveQuery converts a caller-supplied path or pattern into a clean POSIX-like path.
func normalizeArchiveQuery(p string) string {
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.TrimPrefix(p, "./")
	p = strings.TrimSuffix(p, "/")
	return p
}

// collectInputItems expands files and directories into sorted, validated inputItem entries.
func collectInputItems(inputs []string, preserveBaseDir, followSymlinks bool, archivePrefix string) ([]inputItem, error) {
	if len(inputs) == 0 {
		return nil, fmt.Errorf("%w: at least one input path is required", ErrInvalidArgument)
	}

	var cleanPrefix string
	if archivePrefix != "" {
		norm := strings.Trim(strings.ReplaceAll(archivePrefix, "\\", "/"), "/")
		if norm != "" {
			validated, err := validateArchivePath(norm)
			if err != nil {
				return nil, err
			}
			cleanPrefix = validated
		}
	}

	seen := make(map[string]struct{})
	var items []inputItem

	addItem := func(item inputItem) error {
		if cleanPrefix != "" {
			item.archivePath = cleanPrefix + "/" + item.archivePath
		}
		validated, err := validateArchivePath(item.archivePath)
		if err != nil {
			return err
		}
		item.archivePath = validated
		if _, dup := seen[item.archivePath]; dup {
			return fmt.Errorf("%w: duplicate archive path %q", ErrInvalidArgument, item.archivePath)
		}
		seen[item.archivePath] = struct{}{}
		items = append(items, item)
		return nil
	}

	for _, rawInput := range inputs {
		if rawInput == "" {
			return nil, fmt.Errorf("%w: empty input path", ErrInvalidArgument)
		}
		cleanInput := filepath.Clean(rawInput)
		info, err := statInput(cleanInput, followSymlinks)
		if err != nil {
			return nil, err
		}

		if info.Mode()&os.ModeSymlink != 0 && !followSymlinks {
			target, err := os.Readlink(cleanInput)
			if err != nil {
				return nil, err
			}
			posixTarget := filepath.ToSlash(target)
			base := filepath.Base(cleanInput)
			if base == "." || base == string(filepath.Separator) || base == "" {
				return nil, fmt.Errorf("%w: invalid symlink input %q", ErrInvalidArgument, rawInput)
			}
			item := inputItem{
				localPath:     cleanInput,
				archivePath:   base,
				entryType:     TypeSymlink,
				meta:          readPlatformFileMeta(info),
				symlinkTarget: posixTarget,
			}
			if err := validateSymlinkTarget(item.archivePath, item.symlinkTarget); err != nil {
				return nil, err
			}
			if err := addItem(item); err != nil {
				return nil, err
			}
			continue
		}

		if !info.IsDir() {
			base := filepath.Base(cleanInput)
			item := inputItem{
				localPath:   cleanInput,
				archivePath: base,
				entryType:   TypeFile,
				size:        uint64(info.Size()),
				meta:        readPlatformFileMeta(info),
			}
			if err := addItem(item); err != nil {
				return nil, err
			}
			continue
		}

		baseName := filepath.Base(cleanInput)
		useBase := preserveBaseDir && baseName != "." && baseName != string(filepath.Separator) && baseName != ""
		if useBase {
			// Guard against drive root like "C:\".
			if vol := filepath.VolumeName(cleanInput); vol != "" && cleanInput == vol+string(filepath.Separator) {
				useBase = false
			}
		}

		err = walkDirInput(cleanInput, cleanInput, useBase, followSymlinks, func(relPosix string, d fs.FileInfo, fullPath string) error {
			archPath := relPosix
			if useBase {
				if relPosix == "" {
					archPath = baseName
				} else {
					archPath = baseName + "/" + relPosix
				}
			} else if relPosix == "" {
				return nil
			}

			meta := readPlatformFileMeta(d)
			switch {
			case d.Mode()&os.ModeSymlink != 0:
				target, err := os.Readlink(fullPath)
				if err != nil {
					return err
				}
				posixTarget := filepath.ToSlash(target)
				item := inputItem{
					localPath:     fullPath,
					archivePath:   archPath,
					entryType:     TypeSymlink,
					meta:          meta,
					symlinkTarget: posixTarget,
				}
				// Validate using the final prefixed path.
				checkPath := archPath
				if cleanPrefix != "" {
					checkPath = cleanPrefix + "/" + archPath
				}
				if err := validateSymlinkTarget(checkPath, posixTarget); err != nil {
					return err
				}
				return addItem(item)

			case d.IsDir():
				return addItem(inputItem{
					localPath:   fullPath,
					archivePath: archPath,
					entryType:   TypeDirectory,
					meta:        meta,
				})

			case d.Mode().IsRegular():
				return addItem(inputItem{
					localPath:   fullPath,
					archivePath: archPath,
					entryType:   TypeFile,
					size:        uint64(d.Size()),
					meta:        meta,
				})
			default:
				// Skip special device files, sockets, and FIFOs.
				return nil
			}
		})
		if err != nil {
			return nil, err
		}
	}

	return items, nil
}

func statInput(path string, followSymlinks bool) (os.FileInfo, error) {
	if followSymlinks {
		return os.Stat(path)
	}
	return os.Lstat(path)
}

func walkDirInput(root, current string, includeRootDir, followSymlinks bool, fn func(relPosix string, info fs.FileInfo, fullPath string) error) error {
	if includeRootDir && current == root {
		info, err := statInput(current, followSymlinks)
		if err != nil {
			return err
		}
		if err := fn("", info, current); err != nil {
			return err
		}
	}

	entries, err := os.ReadDir(current)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		full := filepath.Join(current, entry.Name())
		var info fs.FileInfo
		if followSymlinks {
			info, err = os.Stat(full)
		} else {
			info, err = entry.Info()
		}
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, full)
		if err != nil {
			return err
		}
		relPosix := filepath.ToSlash(rel)
		if err := fn(relPosix, info, full); err != nil {
			return err
		}
		if info.IsDir() {
			if err := walkDirInput(root, full, false, followSymlinks, fn); err != nil {
				return err
			}
		}
	}
	return nil
}
