package assets

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestOfflineDownloadReadsFileByName(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
	}{
		{name: "zig-x86_64-linux-0.15.2.tar.xz", body: "archive"},
		{name: "zig-x86_64-linux-0.15.2.tar.xz.minisig", body: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, tc.name), []byte(tc.body), 0o644); err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(t.TempDir(), "zig.tar.xz")
			r := testDownloadRunner(offlineTransport{dir: dir})

			for _, url := range []string{
				"https://ziglang.org/download/0.15.2/" + tc.name + "?source=sliver",
				"https://pkg.machengine.org/zig/0.15.2/" + tc.name + "?source=sliver",
			} {
				if err := r.downloadFile(url, dest); err != nil {
					t.Fatalf("download %s: %v", url, err)
				}
				assertFileContents(t, dest, []byte(tc.body))
			}
		})
	}
}

func TestOfflineDownloadFailsFastWhenFileIsMissing(t *testing.T) {
	dir := t.TempDir()
	downloads := t.TempDir()
	calls := 0
	offline := offlineTransport{dir: dir}
	r := testDownloadRunner(downloadRoundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		return offline.RoundTrip(req)
	}))

	_, err := r.downloadToTempWithContext(
		context.Background(),
		"https://dl.google.com/go/go1.27.3.linux-amd64.tar.gz",
		downloads,
	)
	if err == nil {
		t.Fatal("download of a missing offline file succeeded")
	}
	want := filepath.Join(dir, "go1.27.3.linux-amd64.tar.gz")
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error %q does not name %s", err, want)
	}
	if calls != 1 {
		t.Fatalf("attempts = %d, want 1", calls)
	}
	assertNoDownloadTemps(t, downloads)
}

func TestOfflineTransportRejectsURLWithoutFileName(t *testing.T) {
	for _, rawURL := range []string{
		"https://ziglang.org/",
		"https://ziglang.org",
		"https://ziglang.org/..",
		"https://ziglang.org/download/%2e%2e",
		// A backslash is a separator on Windows, and path.Base does not split on it.
		`https://ziglang.org/download/..\..\etc\passwd`,
		"https://ziglang.org/download/..%5C..%5Cetc%5Cpasswd",
	} {
		t.Run(rawURL, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, rawURL, http.NoBody)
			if err != nil {
				t.Fatal(err)
			}

			_, err = offlineTransport{dir: t.TempDir()}.RoundTrip(req)
			if err == nil || !strings.Contains(err.Error(), "no file name") {
				t.Fatalf("RoundTrip() error = %v, want one about a missing file name", err)
			}
		})
	}
}

func TestOfflineTransportRejectsDirectory(t *testing.T) {
	dir := t.TempDir()
	name := "go1.27.3.linux-amd64.tar.gz"
	if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodGet, "https://dl.google.com/go/"+name, http.NoBody)
	if err != nil {
		t.Fatal(err)
	}

	_, err = offlineTransport{dir: dir}.RoundTrip(req)
	want := filepath.Join(dir, name) + " is not a regular file"
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("RoundTrip() error = %v, want one ending in %q", err, want)
	}
}

func TestOfflineModeSkipsTheZigMirrorList(t *testing.T) {
	// The directory holds no mirror list: a fetch would fail out loud and fall back
	// to the built-in list.
	r := testDownloadRunner(offlineTransport{dir: t.TempDir()})
	var log bytes.Buffer
	r.logger.out = &log

	if err := r.loadZigMirrors(); err != nil {
		t.Fatal(err)
	}
	if want := []string{zigOfficialMirror}; !slices.Equal(r.zigMirrors, want) {
		t.Fatalf("offline mirrors = %q, want %q", r.zigMirrors, want)
	}
	if log.String() != "" {
		t.Fatalf("offline mode logged %q, want silence: there is no mirror list to fetch", log.String())
	}
}

func TestZigMirrorsFallBackToTheBuiltInList(t *testing.T) {
	for _, tc := range []struct {
		name    string
		resp    *http.Response
		err     error
		want    []string
		wantLog string
	}{
		{
			name:    "unreachable",
			err:     errors.New("dial: no route to host"),
			want:    defaultZigMirrors,
			wantLog: "no route to host",
		},
		{
			name:    "server error",
			resp:    downloadResponse(nil, http.StatusInternalServerError, []byte("oops"), -1),
			want:    defaultZigMirrors,
			wantLog: "500",
		},
		{
			name:    "no mirror listed",
			resp:    downloadResponse(nil, http.StatusOK, []byte("# nothing here\n"), -1),
			want:    defaultZigMirrors,
			wantLog: "lists no mirror",
		},
		{
			name: "mirrors listed",
			resp: downloadResponse(nil, http.StatusOK, []byte("https://a.example/zig\nhttps://b.example/zig # comment\n"), -1),
			want: []string{"https://a.example/zig", "https://b.example/zig"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := testDownloadRunner(downloadRoundTripFunc(func(req *http.Request) (*http.Response, error) {
				if req.URL.String() != zigMirrorListURL {
					t.Errorf("fetched %s, want %s", req.URL, zigMirrorListURL)
				}
				deadline, ok := req.Context().Deadline()
				if !ok {
					t.Error("the mirror list request has no deadline")
				} else if remaining := time.Until(deadline); remaining <= 0 || remaining > zigMirrorListTimeout {
					t.Errorf("deadline in %s, want at most %s", remaining, zigMirrorListTimeout)
				}
				return tc.resp, tc.err
			}))
			var log bytes.Buffer
			r.logger = newLogger(false, false, true)
			r.logger.out = &log

			if err := r.loadZigMirrors(); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(r.zigMirrors, tc.want) {
				t.Fatalf("mirrors = %q, want %q", r.zigMirrors, tc.want)
			}
			switch got := log.String(); {
			case tc.wantLog == "" && got != "":
				t.Fatalf("logged %q, want silence", got)
			case !strings.Contains(got, tc.wantLog):
				t.Fatalf("log %q does not say %q", got, tc.wantLog)
			}
		})
	}
}
