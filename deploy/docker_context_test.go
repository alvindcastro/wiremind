package deploy

import (
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"testing"
)

// .dockerignore once left out docs/, which holds a Go package the API imports. The
// image could not be built, and no other test noticed.
func TestDockerContextHoldsWhatTheImageNeeds(t *testing.T) {
	root, err := filepath.Abs("..")
	if err != nil {
		t.Fatal(err)
	}
	const format = `{{if .Module}}{{if .Module.Main}}{{$dir := .Dir}}{{range .GoFiles}}{{$dir}}/{{.}}
{{end}}{{range .CgoFiles}}{{$dir}}/{{.}}
{{end}}{{range .EmbedFiles}}{{$dir}}/{{.}}
{{end}}{{end}}{{end}}`
	list := exec.Command("go", "list", "-deps", "-f", format, "./cmd/forensics")
	list.Dir = root
	out, err := list.Output()
	if err != nil {
		t.Fatalf("list source files: %v", err)
	}
	needed := []string{"go.mod", "go.sum", "config/config.yaml"}
	for _, file := range strings.Fields(string(out)) {
		rel, err := filepath.Rel(root, file)
		if err != nil {
			t.Fatal(err)
		}
		needed = append(needed, filepath.ToSlash(rel))
	}
	if len(needed) < 30 {
		t.Fatalf("found only %d files; the test no longer checks anything", len(needed))
	}

	patterns := strings.Split(string(readFile(t, filepath.Join(root, ".dockerignore"))), "\n")
	for _, file := range needed {
		if dockerIgnores(patterns, file) {
			t.Errorf(".dockerignore leaves out %s, which the image needs", file)
		}
	}
	for _, file := range []string{".env", ".env.local", ".git/config", "data/capture.pcap", "output/report.md", "logs/api.log"} {
		if !dockerIgnores(patterns, file) {
			t.Errorf(".dockerignore must leave out %s", file)
		}
	}
}

// dockerIgnores covers the pattern forms our file uses. The last match wins, and a
// pattern that matches a folder covers everything in it.
func dockerIgnores(patterns []string, file string) bool {
	ignored := false
	for _, pattern := range patterns {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" || strings.HasPrefix(pattern, "#") {
			continue
		}
		pattern, keep := strings.CutPrefix(pattern, "!")
		pattern, anywhere := strings.CutPrefix(strings.TrimSuffix(pattern, "/"), "**/")
		for p := file; p != "."; p = path.Dir(p) {
			name := p
			if anywhere {
				name = path.Base(p)
			}
			if ok, _ := path.Match(pattern, name); ok {
				ignored = !keep
				break
			}
		}
	}
	return ignored
}
