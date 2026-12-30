package assets

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
)

func extractTarGz(archivePath, destDir string) error {
	file, err := os.Open(archivePath)
	if err != nil {
		return fmt.Errorf("open tar.gz: %w", err)
	}
	defer func() { _ = file.Close() }()

	gz, err := gzip.NewReader(file)
	if err != nil {
		return fmt.Errorf("open gzip stream: %w", err)
	}
	defer func() { _ = gz.Close() }()

	root, err := openArchiveRoot(destDir, 0o755)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	tarReader := tar.NewReader(gz)
	for {
		hdr, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar entry: %w", err)
		}

		entryPath, err := archiveEntryPath(hdr.Name)
		if err != nil {
			return err
		}

		mode := hdr.FileInfo().Mode()
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := root.MkdirAll(entryPath, mode.Perm()); err != nil {
				return fmt.Errorf("create dir: %w", err)
			}
		case tar.TypeReg, tar.TypeRegA:
			if err := writeArchiveFile(root, entryPath, mode.Perm(), 0o755, tarReader); err != nil {
				return err
			}
		case tar.TypeSymlink:
			if err := validateArchiveSymlink(hdr.Name, hdr.Linkname); err != nil {
				return err
			}
			if err := root.MkdirAll(filepath.Dir(entryPath), 0o755); err != nil {
				return fmt.Errorf("create parent dir: %w", err)
			}
			if err := root.Symlink(filepath.FromSlash(hdr.Linkname), entryPath); err != nil {
				return fmt.Errorf("create symlink: %w", err)
			}
		default:
			// Skip non-file entries like extended headers.
			continue
		}
	}

	return nil
}

func extractZip(archivePath, destDir string) error {
	reader, err := zip.OpenReader(archivePath)
	if err != nil {
		return fmt.Errorf("open zip: %w", err)
	}
	defer func() { _ = reader.Close() }()

	root, err := openArchiveRoot(destDir, 0o755)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	for _, file := range reader.File {
		entryPath, err := archiveEntryPath(file.Name)
		if err != nil {
			return err
		}
		info := file.FileInfo()
		if info.IsDir() {
			if err := root.MkdirAll(entryPath, info.Mode().Perm()); err != nil {
				return fmt.Errorf("create dir: %w", err)
			}
			continue
		}

		in, err := file.Open()
		if err != nil {
			return fmt.Errorf("open zip entry: %w", err)
		}
		writeErr := writeArchiveFile(root, entryPath, info.Mode().Perm(), 0o755, in)
		closeErr := in.Close()
		if writeErr != nil {
			return writeErr
		}
		if closeErr != nil {
			return fmt.Errorf("close zip entry: %w", closeErr)
		}
	}

	return nil
}

// zipEpoch is the modification time of every entry the packer writes, so that the
// bytes of an archive do not depend on the time the packer ran. It is 1980-01-01,
// the oldest time a zip can store: earlier dates wrap around in its DOS date field.
var zipEpoch = time.Date(1980, time.January, 1, 0, 0, 0, 0, time.UTC)

// zipEntryMode is the mode of an archive entry whatever the file's mode on disk: a
// directory is 0755, a file is 0755 when it is executable and 0644 otherwise. The
// build reads no other bit, and the umask that unpacked a download cannot reach the
// archive through the modes it left behind.
func zipEntryMode(info fs.FileInfo) fs.FileMode {
	switch {
	case info.IsDir():
		return fs.ModeDir | 0o755
	case info.Mode().Perm()&0o111 != 0:
		return 0o755
	default:
		return 0o644
	}
}

// zipDir writes the directory baseDir/relRoot to destZip. The archive is assembled
// beside destZip and renamed over it at the end, so a failed or interrupted walk
// leaves destZip absent or as it was, never half written.
func zipDir(baseDir, relRoot, destZip string) error {
	root := filepath.Join(baseDir, relRoot)

	if err := ensureDir(filepath.Dir(destZip)); err != nil {
		return err
	}
	tmpZip := destZip + ".tmp"
	_ = os.Remove(tmpZip) // a leftover of an interrupted pack
	zipFile, err := os.OpenFile(tmpZip, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o666)
	if err != nil {
		return fmt.Errorf("create zip: %w", err)
	}
	zw := zip.NewWriter(zipFile)

	walkErr := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return addZipEntry(zw, baseDir, path, d)
	})
	closeErr := zw.Close()
	fileErr := zipFile.Close()
	if err := errors.Join(walkErr, closeErr, fileErr); err != nil {
		_ = os.Remove(tmpZip)
		return err
	}
	return os.Rename(tmpZip, destZip)
}

// addZipEntry writes path, a file or directory under baseDir, to zw as one entry.
func addZipEntry(zw *zip.Writer, baseDir, path string, d fs.DirEntry) error {
	rel, err := filepath.Rel(baseDir, path)
	if err != nil {
		return err
	}

	info, err := d.Info()
	if err != nil {
		return err
	}
	if info.Mode()&fs.ModeSymlink != 0 {
		// A symbolic link is packed as a copy of the file it points to, so the
		// archive stands on its own.
		info, err = os.Stat(path)
		if err != nil {
			return fmt.Errorf("pack %s: %w", rel, err)
		}
		if info.IsDir() {
			return fmt.Errorf("pack %s: symbolic link to a directory", rel)
		}
	}

	header, err := zip.FileInfoHeader(info)
	if err != nil {
		return err
	}

	header.Name = filepath.ToSlash(rel)
	header.Modified = zipEpoch
	header.SetMode(zipEntryMode(info))
	if info.IsDir() {
		if !strings.HasSuffix(header.Name, "/") {
			header.Name += "/"
		}
		header.Method = zip.Store
		_, err := zw.CreateHeader(header)
		return err
	}
	if !info.Mode().IsRegular() {
		// Nothing else has bytes to pack, and a pipe would block os.Open below for
		// good.
		return fmt.Errorf("pack %s: not a regular file", rel)
	}

	header.Method = zip.Deflate
	writer, err := zw.CreateHeader(header)
	if err != nil {
		return err
	}

	file, err := os.Open(path)
	if err != nil {
		return err
	}
	if _, err := io.Copy(writer, file); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func openArchiveRoot(destDir string, mode fs.FileMode) (*os.Root, error) {
	if err := os.MkdirAll(destDir, mode); err != nil {
		return nil, fmt.Errorf("create archive destination: %w", err)
	}
	root, err := os.OpenRoot(destDir)
	if err != nil {
		return nil, fmt.Errorf("open archive destination: %w", err)
	}
	return root, nil
}

func archiveEntryPath(name string) (string, error) {
	archiveName := strings.TrimSuffix(name, "/")
	if archiveName == "." || !fs.ValidPath(archiveName) {
		return "", fmt.Errorf("invalid path in archive: %q", name)
	}
	entryPath, err := filepath.Localize(archiveName)
	if err != nil {
		return "", fmt.Errorf("invalid path in archive %q: %w", name, err)
	}
	return entryPath, nil
}

func writeArchiveFile(root *os.Root, name string, mode, parentMode fs.FileMode, src io.Reader) error {
	if err := root.MkdirAll(filepath.Dir(name), parentMode); err != nil {
		return fmt.Errorf("create archive parent directory: %w", err)
	}
	out, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode.Perm())
	if err != nil {
		return fmt.Errorf("create archive file: %w", err)
	}
	_, copyErr := io.Copy(out, src)
	closeErr := out.Close()
	if copyErr != nil {
		return fmt.Errorf("write archive file: %w", copyErr)
	}
	if closeErr != nil {
		return fmt.Errorf("close archive file: %w", closeErr)
	}
	return nil
}

func validateArchiveSymlink(name, target string) error {
	archiveName := strings.TrimSuffix(name, "/")
	target = strings.ReplaceAll(target, `\`, "/")
	nativeTarget := filepath.FromSlash(target)
	if path.IsAbs(target) || filepath.IsAbs(nativeTarget) || filepath.VolumeName(nativeTarget) != "" {
		return fmt.Errorf("absolute symlink target in archive: %q", target)
	}
	resolved := path.Clean(path.Join(path.Dir(archiveName), target))
	if resolved == "." || !fs.ValidPath(resolved) {
		return fmt.Errorf("symlink target escapes archive destination: %q", target)
	}
	return nil
}
