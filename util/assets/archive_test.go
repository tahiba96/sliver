package assets

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"io/fs"
	"maps"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

type archiveTestEntry struct {
	name     string
	body     string
	typeflag byte
	linkname string
}

type archiveTestFormat struct {
	name      string
	extension string
	write     func(*testing.T, string, []archiveTestEntry)
	extract   func(string, string) error
}

func archiveTestFormats() []archiveTestFormat {
	return []archiveTestFormat{
		{name: "zip", extension: ".zip", write: writeTestZip, extract: extractZip},
		{name: "tar.gz", extension: ".tar.gz", write: writeTestTarGz, extract: extractTarGz},
	}
}

func TestExtractArchive(t *testing.T) {
	for _, format := range archiveTestFormats() {
		format := format
		t.Run(format.name, func(t *testing.T) {
			base := t.TempDir()
			archivePath := filepath.Join(base, "archive"+format.extension)
			dest := filepath.Join(base, "dest")
			format.write(t, archivePath, []archiveTestEntry{
				{name: "directory/", typeflag: tar.TypeDir},
				{name: "directory/file.txt", body: "contents"},
			})

			if err := format.extract(archivePath, dest); err != nil {
				t.Fatalf("extract archive: %v", err)
			}
			contents, err := os.ReadFile(filepath.Join(dest, "directory", "file.txt"))
			if err != nil {
				t.Fatalf("read extracted file: %v", err)
			}
			if string(contents) != "contents" {
				t.Fatalf("extracted contents = %q, want %q", contents, "contents")
			}
		})
	}
}

func TestExtractArchiveRejectsUnsafePaths(t *testing.T) {
	for _, format := range archiveTestFormats() {
		format := format
		t.Run(format.name, func(t *testing.T) {
			tests := []struct {
				name      string
				entryName func(string) string
				outside   func(string) string
			}{
				{
					name:      "dot-dot",
					entryName: func(string) string { return "../escaped.txt" },
					outside:   func(base string) string { return filepath.Join(base, "escaped.txt") },
				},
				{
					name: "absolute",
					entryName: func(base string) string {
						return filepath.ToSlash(filepath.Join(base, "absolute.txt"))
					},
					outside: func(base string) string { return filepath.Join(base, "absolute.txt") },
				},
				{
					name:      "sibling-prefix",
					entryName: func(string) string { return "../destination-sibling/escaped.txt" },
					outside: func(base string) string {
						return filepath.Join(base, "destination-sibling", "escaped.txt")
					},
				},
			}

			for _, test := range tests {
				test := test
				t.Run(test.name, func(t *testing.T) {
					base := t.TempDir()
					archivePath := filepath.Join(base, "archive"+format.extension)
					dest := filepath.Join(base, "destination")
					format.write(t, archivePath, []archiveTestEntry{{
						name: test.entryName(base),
						body: "escape",
					}})

					if err := format.extract(archivePath, dest); err == nil {
						t.Fatal("extract archive succeeded with unsafe path")
					}
					assertPathDoesNotExist(t, test.outside(base))
				})
			}
		})
	}
}

func TestExtractArchiveRejectsPreexistingSymlinkEscape(t *testing.T) {
	for _, format := range archiveTestFormats() {
		format := format
		t.Run(format.name, func(t *testing.T) {
			base := t.TempDir()
			archivePath := filepath.Join(base, "archive"+format.extension)
			dest := filepath.Join(base, "destination")
			outside := filepath.Join(base, "outside")
			if err := os.MkdirAll(dest, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(outside, 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(outside, filepath.Join(dest, "link")); err != nil {
				t.Skipf("symlinks are unavailable: %v", err)
			}
			format.write(t, archivePath, []archiveTestEntry{{name: "link/escaped.txt", body: "escape"}})

			if err := format.extract(archivePath, dest); err == nil {
				t.Fatal("extract archive succeeded through symlink outside destination")
			}
			assertPathDoesNotExist(t, filepath.Join(outside, "escaped.txt"))
		})
	}
}

func TestExtractTarGzRejectsArchiveSymlinkEscape(t *testing.T) {
	base := t.TempDir()
	archivePath := filepath.Join(base, "archive.tar.gz")
	dest := filepath.Join(base, "destination")
	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o755); err != nil {
		t.Fatal(err)
	}
	writeTestTarGz(t, archivePath, []archiveTestEntry{
		{name: "link", typeflag: tar.TypeSymlink, linkname: "../outside"},
		{name: "link/escaped.txt", body: "escape"},
	})

	if err := extractTarGz(archivePath, dest); err == nil {
		t.Fatal("extract tar.gz succeeded with escaping symlink target")
	}
	assertPathDoesNotExist(t, filepath.Join(outside, "escaped.txt"))
}

func TestArchiveEntryPathUsesPlatformPaths(t *testing.T) {
	got, err := archiveEntryPath("directory/file.txt")
	if err != nil {
		t.Fatal(err)
	}
	if want := filepath.Join("directory", "file.txt"); got != want {
		t.Fatalf("archiveEntryPath() = %q, want %q", got, want)
	}

	if runtime.GOOS == "windows" {
		for _, name := range []string{"C:/escaped.txt", `directory\escaped.txt`} {
			if _, err := archiveEntryPath(name); err == nil {
				t.Errorf("archiveEntryPath(%q) succeeded on Windows", name)
			}
		}
	}
}

func writeTestZip(t *testing.T, archivePath string, entries []archiveTestEntry) {
	t.Helper()
	archiveFile, err := os.Create(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	writer := zip.NewWriter(archiveFile)
	for _, entry := range entries {
		header := &zip.FileHeader{Name: entry.name, Method: zip.Store}
		if entry.typeflag == tar.TypeDir || strings.HasSuffix(entry.name, "/") {
			header.SetMode(os.ModeDir | 0o755)
		} else {
			header.SetMode(0o600)
		}
		entryWriter, err := writer.CreateHeader(header)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := entryWriter.Write([]byte(entry.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	if err := archiveFile.Close(); err != nil {
		t.Fatal(err)
	}
}

func writeTestTarGz(t *testing.T, archivePath string, entries []archiveTestEntry) {
	t.Helper()
	archiveFile, err := os.Create(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	gzipWriter := gzip.NewWriter(archiveFile)
	tarWriter := tar.NewWriter(gzipWriter)
	for _, entry := range entries {
		typeflag := entry.typeflag
		if typeflag == 0 {
			typeflag = tar.TypeReg
		}
		header := &tar.Header{
			Name:     entry.name,
			Mode:     0o600,
			Size:     int64(len(entry.body)),
			Typeflag: typeflag,
			Linkname: entry.linkname,
		}
		if typeflag == tar.TypeDir {
			header.Mode = 0o755
			header.Size = 0
		}
		if typeflag == tar.TypeSymlink {
			header.Size = 0
		}
		if err := tarWriter.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
		if typeflag == tar.TypeReg {
			if _, err := tarWriter.Write([]byte(entry.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tarWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gzipWriter.Close(); err != nil {
		t.Fatal(err)
	}
	if err := archiveFile.Close(); err != nil {
		t.Fatal(err)
	}
}

func assertPathDoesNotExist(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("path %q exists, want it absent (error: %v)", path, err)
	}
}

type testFile struct {
	body string
	mode fs.FileMode
}

func writeTestTree(t *testing.T, dir string, files map[string]testFile) {
	t.Helper()
	for name, file := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(file.body), file.mode); err != nil {
			t.Fatal(err)
		}
		// open takes the mode only after the umask cut it down.
		if err := os.Chmod(path, file.mode); err != nil {
			t.Fatal(err)
		}
	}
}

func setTreeTimes(t *testing.T, dir string, modTime time.Time) {
	t.Helper()
	err := filepath.WalkDir(dir, func(path string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return os.Chtimes(path, modTime, modTime)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func applyUmask(t *testing.T, dir string, umask fs.FileMode) {
	t.Helper()
	// Strip the umask from every mode, as unpacking the tree under it would have.
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		return os.Chmod(path, info.Mode().Perm()&^umask)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestZipDirWritesTheSameBytesForEquivalentTrees(t *testing.T) {
	files := map[string]testFile{
		"go/bin/go":           {body: "binary", mode: 0o755},
		"go/bin/gofmt":        {body: "binary", mode: 0o755},
		"go/src/fmt/print.go": {body: "package fmt", mode: 0o644},
	}
	for _, tc := range []struct {
		name   string
		mutate func(t *testing.T, dir string)
	}{
		{
			name: "different modification times",
			mutate: func(t *testing.T, dir string) {
				setTreeTimes(t, dir, time.Date(2001, time.February, 3, 4, 5, 6, 0, time.UTC))
			},
		},
		{
			name: "unpacked under umask 077",
			mutate: func(t *testing.T, dir string) {
				applyUmask(t, dir, 0o077)
			},
		},
		{
			name: "a symbolic link where the other tree has a copy",
			mutate: func(t *testing.T, dir string) {
				// The copy stands outside the packed tree, and a link's own mode is
				// 0o777: only the copy's mode, 0o644, tells the trees apart.
				writeTestTree(t, dir, map[string]testFile{"print.go": files["go/src/fmt/print.go"]})
				link := filepath.Join(dir, "go", "src", "fmt", "print.go")
				if err := os.Remove(link); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink("../../../print.go", link); err != nil {
					t.Fatal(err)
				}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			first := filepath.Join(base, "first")
			second := filepath.Join(base, "second")
			writeTestTree(t, first, files)
			writeTestTree(t, second, files)
			tc.mutate(t, second)

			firstZip := filepath.Join(base, "first.zip")
			secondZip := filepath.Join(base, "second.zip")
			if err := zipDir(first, "go", firstZip); err != nil {
				t.Fatalf("zip first tree: %v", err)
			}
			if err := zipDir(second, "go", secondZip); err != nil {
				t.Fatalf("zip second tree: %v", err)
			}

			firstBytes, err := os.ReadFile(firstZip)
			if err != nil {
				t.Fatal(err)
			}
			secondBytes, err := os.ReadFile(secondZip)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(firstBytes, secondBytes) {
				t.Fatal("the archives differ")
			}
		})
	}
}

func TestZipDirWritesCanonicalEntries(t *testing.T) {
	base := t.TempDir()
	writeTestTree(t, base, map[string]testFile{
		"go/bin/go":           {body: "binary", mode: 0o755},
		"go/src/fmt/print.go": {body: "package fmt", mode: 0o644},
	})
	archive := filepath.Join(base, "go.zip")
	if err := zipDir(base, "go", archive); err != nil {
		t.Fatal(err)
	}

	reader, err := zip.OpenReader(archive)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reader.Close() }()

	// 1980-01-01 is the oldest time a zip can store.
	epoch := time.Date(1980, time.January, 1, 0, 0, 0, 0, time.UTC)
	want := map[string]fs.FileMode{
		"go/":                 fs.ModeDir | 0o755,
		"go/bin/":             fs.ModeDir | 0o755,
		"go/bin/go":           0o755,
		"go/src/":             fs.ModeDir | 0o755,
		"go/src/fmt/":         fs.ModeDir | 0o755,
		"go/src/fmt/print.go": 0o644,
	}
	var names []string
	for _, file := range reader.File {
		names = append(names, file.Name)
		if mode, ok := want[file.Name]; !ok || file.Mode() != mode {
			t.Errorf("%s: mode %v, want %v", file.Name, file.Mode(), mode)
		}
		if !file.Modified.Equal(epoch) {
			t.Errorf("%s: modified %s, want %s", file.Name, file.Modified, epoch)
		}
	}
	if want := slices.Sorted(maps.Keys(want)); !slices.Equal(names, want) {
		t.Errorf("entries = %q, want %q", names, want)
	}
}

func TestZipDirRejectsSymbolicLinkToDirectory(t *testing.T) {
	base := t.TempDir()
	tree := filepath.Join(base, "go")
	writeTestTree(t, tree, map[string]testFile{"src/fmt/print.go": {body: "package fmt", mode: 0o644}})
	if err := os.Mkdir(filepath.Join(tree, "lib"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../src", filepath.Join(tree, "lib", "fmt")); err != nil {
		t.Fatal(err)
	}

	err := zipDir(base, "go", filepath.Join(base, "go.zip"))
	want := "go/lib/fmt: symbolic link to a directory"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("zipDir() error = %v, want one naming %q", err, want)
	}
}

func TestZipDirRejectsSpecialFile(t *testing.T) {
	base := t.TempDir()
	writeTestTree(t, base, map[string]testFile{"go/src/fmt/print.go": {body: "package fmt", mode: 0o644}})
	listener, err := net.Listen("unix", filepath.Join(base, "go", "src", "socket"))
	if err != nil {
		t.Skipf("unix sockets are unavailable: %v", err)
	}
	defer func() { _ = listener.Close() }()
	archive := filepath.Join(base, "go.zip")

	err = zipDir(base, "go", archive)
	want := "go/src/socket: not a regular file"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("zipDir() error = %v, want one naming %q", err, want)
	}
	assertPathDoesNotExist(t, archive)
	assertPathDoesNotExist(t, archive+".tmp")
}

func TestZipDirKeepsTheOldArchiveWhenTheTreeIsRejected(t *testing.T) {
	base := t.TempDir()
	writeTestTree(t, base, map[string]testFile{"go/src/fmt/print.go": {body: "package fmt", mode: 0o644}})
	if err := os.Symlink("nowhere", filepath.Join(base, "go", "src", "fmt", "alias.go")); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}
	archive := filepath.Join(base, "go.zip")
	const old = "the archive of the last pack"
	if err := os.WriteFile(archive, []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}

	err := zipDir(base, "go", archive)
	want := "pack go/src/fmt/alias.go: "
	if err == nil || !strings.Contains(err.Error(), want) || !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("zipDir() error = %v, want one naming %q and wrapping fs.ErrNotExist", err, want)
	}
	got, err := os.ReadFile(archive)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != old {
		t.Fatalf("the rejected pack left the archive as %q, want %q", got, old)
	}
	assertPathDoesNotExist(t, archive+".tmp")
}
