package queue

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	"wiremind/config"
)

var (
	ErrInputFolder  = errors.New("input_path is outside the folders that jobs may read (job_input_dirs)")
	ErrOutputFolder = errors.New("output_path is outside the folders that jobs may write to (output_dir and job_output_dirs)")
)

// Folders lists where queued jobs may read and write. The API checks a job before it
// queues it, and the worker checks again, because anyone who can reach Redis can add one.
type Folders struct {
	Input  []string
	Output []string // a job that names no output folder gets the first one
}

func JobFolders(cfg *config.Config) Folders {
	input := cfg.JobInputDirs
	if len(input) == 0 {
		input = []string{"./data"}
	}
	output := cfg.OutputDir
	if output == "" {
		output = "./output"
	}
	return Folders{Input: input, Output: append([]string{output}, cfg.JobOutputDirs...)}
}

// Resolve returns a job's paths with ".." and links followed, or an error if one is outside
// its folders. Open the returned paths, not the ones that were passed in. The error is the
// same whether or not the file exists, so that it tells a caller nothing about other folders.
func (f Folders) Resolve(inputPath, outputPath string) (input, output string, err error) {
	input, ok := inside(f.Input, inputPath)
	if !ok {
		return "", "", ErrInputFolder
	}
	if outputPath == "" {
		outputPath = f.Output[0]
	}
	output, ok = inside(f.Output, outputPath)
	if !ok {
		return "", "", ErrOutputFolder
	}
	return input, output, nil
}

func inside(folders []string, path string) (string, bool) {
	if path == "" {
		return "", false
	}
	real, err := followLinks(path)
	if err != nil {
		return "", false
	}
	for _, folder := range folders {
		if folder == "" {
			continue // it would mean the current folder
		}
		realFolder, err := followLinks(folder)
		if err != nil {
			continue
		}
		if rel, err := filepath.Rel(realFolder, real); err == nil && filepath.IsLocal(rel) {
			return real, true
		}
	}
	return "", false
}

// followLinks is filepath.EvalSymlinks for a path whose last parts may not exist yet, such
// as a new output folder.
func followLinks(path string) (string, error) {
	existing, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	missing := ""
	for {
		real, err := filepath.EvalSymlinks(existing)
		if err == nil {
			return filepath.Join(real, missing), nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", err
		}
		// A link to something that is missing. Where it leads could be created later.
		if _, linkErr := os.Lstat(existing); linkErr == nil {
			return "", err
		}
		parent := filepath.Dir(existing)
		if parent == existing {
			return "", err
		}
		missing = filepath.Join(filepath.Base(existing), missing)
		existing = parent
	}
}
