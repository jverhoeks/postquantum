// Package save writes one JSON document per run, plus an index line.
package save

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/jverhoeks/postquantum/internal/model"
)

// Dir picks the archive directory.
func Dir(flag string) string {
	if flag != "" {
		return flag
	}
	if v := os.Getenv("PQCHECK_SAVE_DIR"); v != "" {
		return v
	}
	return "pqcheck-data"
}

// Write stores the run. The archive is an inventory of hosts, ports, and
// weaknesses, so the directory is 0700 and the files are 0600.
//
// Write stores the run. It refuses a document that contains a private key.
// noSave leaves the run in memory and returns an empty path.
func Write(run *model.Run, dir string, noSave bool) (string, error) {
	if run.Summary == nil {
		run.Summarize()
	}
	buf, err := json.MarshalIndent(run, "", "  ")
	if err != nil {
		return "", err
	}
	buf = append(buf, '\n')
	if err := privateMaterial(buf); err != nil {
		return "", err
	}
	if noSave {
		return "", nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	name := filename(run)
	path := filepath.Join(dir, name)
	if _, err := os.Stat(path); err == nil {
		path = strings.TrimSuffix(path, ".json") + "-" + fmt.Sprintf("%d", time.Now().UnixNano()%1000) + ".json"
	}
	if err := os.WriteFile(path, buf, 0o600); err != nil {
		return "", err
	}
	run.SavedTo = path
	// The path is part of the saved document. Rewrite once so the file
	// records where it lives. The path itself cannot introduce a private key.
	buf, err = json.MarshalIndent(run, "", "  ")
	if err != nil {
		return path, err
	}
	buf = append(buf, '\n')
	if err := os.WriteFile(path, buf, 0o600); err != nil {
		return path, err
	}
	if err := appendIndex(dir, run, path); err != nil {
		return path, err
	}
	return path, nil
}

func filename(run *model.Run) string {
	t := run.Time
	if t.IsZero() {
		t = time.Now()
	}
	slug := strings.ToLower(run.Command)
	slug = strings.ReplaceAll(slug, " ", "-")
	var b strings.Builder
	for _, r := range slug {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		b.WriteString("run")
	}
	return t.UTC().Format("20060102T150405Z") + "-" + b.String() + ".json"
}

func appendIndex(dir string, run *model.Run, path string) error {
	line := map[string]any{
		"time":    run.Time.UTC().Format(time.RFC3339),
		"command": run.Command,
		"file":    path,
		"summary": run.Summary,
	}
	buf, err := json.Marshal(line)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, "index.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.Write(append(buf, '\n'))
	return err
}

func privateMaterial(buf []byte) error {
	if bytes.Contains(buf, []byte("PRIVATE KEY")) || bytes.Contains(buf, []byte("OPENSSH PRIVATE")) {
		return fmt.Errorf("refusing to save a run that contains a private key")
	}
	return nil
}
