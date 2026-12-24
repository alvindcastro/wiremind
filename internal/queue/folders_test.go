package queue

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"wiremind/config"
)

// jobFolders makes data, output, and private folders and moves the test beside them.
func jobFolders(t *testing.T) (Folders, string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"data/sub", "data-private", "output", "private"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, file := range []string{"data/a.pcap", "private/secret.pcap"} {
		if err := os.WriteFile(filepath.Join(root, file), nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(root)
	return JobFolders(&config.Config{OutputDir: "./output"}), root
}

func TestJobsMayUseTheirFolders(t *testing.T) {
	folders, root := jobFolders(t)
	for _, tc := range []struct{ input, output, wantInput, wantOutput string }{
		{"data/a.pcap", "", "data/a.pcap", "output"},
		{"./data/sub/../a.pcap", "./output", "data/a.pcap", "output"},
		{root + "/data/a.pcap", root + "/output/case-1/new", "data/a.pcap", "output/case-1/new"},
		// The worker reports a missing capture, as it did before.
		{"data/missing.pcap", "output", "data/missing.pcap", "output"},
	} {
		input, output, err := folders.Resolve(tc.input, tc.output)
		if err != nil {
			t.Errorf("Resolve(%q, %q): %v", tc.input, tc.output, err)
			continue
		}
		if input != filepath.Join(root, tc.wantInput) || output != filepath.Join(root, tc.wantOutput) {
			t.Errorf("Resolve(%q, %q) = %q, %q", tc.input, tc.output, input, output)
		}
	}
}

func TestJobsMayNotLeaveTheirFolders(t *testing.T) {
	folders, root := jobFolders(t)
	for link, target := range map[string]string{
		"data/link.pcap":  root + "/private/secret.pcap",
		"data/linked":     root + "/private",
		"output/linked":   root + "/private",
		"output/dangling": root + "/private/not-yet",
	} {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Skipf("cannot make links here: %v", err)
		}
	}

	for _, input := range []string{
		"", "/etc/passwd", "private/secret.pcap", "data/../private/secret.pcap", "data-private/a.pcap",
		"data/link.pcap", "data/linked/secret.pcap", "data/linked/missing.pcap", "output/a.pcap", "data/a.pcap\x00",
	} {
		if _, _, err := folders.Resolve(input, ""); !errors.Is(err, ErrInputFolder) {
			t.Errorf("input %q: got %v, want %v", input, err, ErrInputFolder)
		}
	}
	for _, output := range []string{
		"/root", "private", "output/../private", "data", ".", "/", "output/linked", "output/linked/new", "output/dangling", "output/dangling/new",
	} {
		if _, _, err := folders.Resolve("data/a.pcap", output); !errors.Is(err, ErrOutputFolder) {
			t.Errorf("output %q: got %v, want %v", output, err, ErrOutputFolder)
		}
	}
}

func TestMoreJobFoldersCanBeAllowed(t *testing.T) {
	_, root := jobFolders(t)
	// A person may keep the folder itself somewhere else and link to it.
	if err := os.Symlink(root+"/private", root+"/captures"); err != nil {
		t.Skipf("cannot make links here: %v", err)
	}
	folders := JobFolders(&config.Config{
		OutputDir: "output", JobInputDirs: []string{"captures", ""}, JobOutputDirs: []string{"private", ""},
	})
	if _, _, err := folders.Resolve("captures/secret.pcap", "private/new"); err != nil {
		t.Errorf("allowed folders were refused: %v", err)
	}
	// The list replaces the default, and an empty entry is not the current folder.
	if _, _, err := folders.Resolve("data/a.pcap", ""); !errors.Is(err, ErrInputFolder) {
		t.Errorf("data is no longer in the list, got %v", err)
	}
	if _, _, err := folders.Resolve("captures/secret.pcap", "data-private"); !errors.Is(err, ErrOutputFolder) {
		t.Errorf("an empty entry allowed the current folder, got %v", err)
	}
}
