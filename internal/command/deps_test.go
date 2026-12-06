package command

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/jverhoeks/postquantum/internal/report"
)

func depsRun(t *testing.T, req string) (int, int) {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte(req), 0o644); err != nil {
		t.Fatal(err)
	}
	run := Deps(context.Background(), dir)
	run.Summarize()
	return report.ExitCode(run, false), report.ExitCode(run, true)
}

func TestDepsExitCode(t *testing.T) {
	// A library to upgrade is a watch: exit 0, even with --strict.
	if plain, strict := depsRun(t, "cryptography==46.0.3\nparamiko==5.1.0\n"); plain != 0 || strict != 0 {
		t.Fatalf("watch only: exit %d, strict %d", plain, strict)
	}
	// The liboqs-python security floor is a warn: exit 1 only with --strict.
	if plain, strict := depsRun(t, "liboqs-python==0.16.0.1\n"); plain != 0 || strict != 1 {
		t.Fatalf("floor: exit %d, strict %d", plain, strict)
	}
}

func TestDepsTable(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("cryptography==46.0.3\npynacl==1.5.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	run := Deps(context.Background(), dir)
	if len(run.Tables) != 1 || len(run.Tables[0].Rows) != 1 || run.Tables[0].Rows[0][0] != "cryptography" {
		t.Fatalf("tables %+v", run.Tables)
	}
}
