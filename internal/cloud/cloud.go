// Package cloud reads AWS and Azure with their own CLIs.
// It is read-only. It does not print credentials.
package cloud

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/jverhoeks/postquantum/internal/model"
	"github.com/jverhoeks/postquantum/internal/score"
)

const capResources = 30

var secretRE = regexp.MustCompile(`(?i)(AKIA[0-9A-Z]{16}|aws_secret_access_key|SharedAccessKey|AccountKey|password|secret)\s*[:=]\s*\S+`)

// Azure inventories a few TLS settings. A missing CLI is a note.
func Azure(ctx context.Context) ([]model.CloudResource, []string) {
	if _, err := exec.LookPath("az"); err != nil {
		return nil, []string{"Azure CLI (az) is not installed. Install it with: brew install azure-cli. Then run: az login. The capability list does not need the CLI."}
	}
	var notes []string
	if _, err := run(ctx, "az", "account", "show", "-o", "json"); err != nil {
		notes = append(notes, "az account show failed. Run az login. "+clip(err.Error(), 200))
		return nil, notes
	}
	notes = append(notes, "Inventory stops at 30 resources in the current subscription.")
	var out []model.CloudResource
	out = append(out, azQuery(ctx, &notes, "webapp", []string{"webapp", "list", "--query", "[].{name:name,tls:siteConfig.minTlsVersion,https:httpsOnly}", "-o", "json"}, "minTls")...)
	if len(out) < capResources {
		out = append(out, azQuery(ctx, &notes, "storage", []string{"storage", "account", "list", "--query", "[].{name:name,tls:minimumTlsVersion,https:enableHttpsTrafficOnly}", "-o", "json"}, "tls")...)
	}
	if len(out) < capResources {
		out = append(out, azQuery(ctx, &notes, "postgres", []string{"postgres", "flexible-server", "list", "--query", "[].{name:name,version:version}", "-o", "json"}, "")...)
	}
	if len(out) > capResources {
		out = out[:capResources]
	}
	return out, notes
}

func azQuery(ctx context.Context, notes *[]string, kind string, args []string, tlsField string) []model.CloudResource {
	body, err := run(ctx, "az", args...)
	if err != nil {
		*notes = append(*notes, "az "+kind+": "+clip(err.Error(), 180))
		return nil
	}
	var rows []map[string]any
	if err := json.Unmarshal(body, &rows); err != nil {
		*notes = append(*notes, "az "+kind+" json: "+err.Error())
		return nil
	}
	var out []model.CloudResource
	for _, row := range rows {
		name, _ := row["name"].(string)
		attrs := map[string]string{}
		for k, v := range row {
			attrs[k] = fmt.Sprint(v)
		}
		var sc model.Score
		tlsVal := attrs[tlsField]
		if tlsField == "" || tlsVal == "" || tlsVal == "<nil>" {
			sc = score.Finish(name, "azure", kind, "elliptic", 40, false, []string{"elliptic"}, []string{"No minimum TLS version was returned for this " + kind + "."}, []string{"Set the minimum to 1.2 where the resource allows it."})
		} else {
			sc = score.MinTLSScore(name, "azure", kind, tlsVal)
		}
		out = append(out, model.CloudResource{Provider: "azure", Kind: kind, ID: name, Attrs: attrs, Score: sc})
		if len(out) >= capResources {
			break
		}
	}
	return out
}

// runCmd runs a CLI. Tests replace it with canned JSON.
var runCmd = execRun

func run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return runCmd(ctx, name, args...)
}

func execRun(ctx context.Context, name string, args ...string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, name, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		return nil, fmt.Errorf("%s", redact(strings.TrimSpace(stderr.String())))
	}
	return stdout.Bytes(), nil
}

func redact(s string) string {
	s = secretRE.ReplaceAllString(s, "$1=[redacted]")
	return s
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}
