// Package deps reads lockfiles and says which pinned crypto libraries and
// runtimes support post-quantum algorithms. It reads files only: nothing is
// installed, resolved or fetched. A library in a lockfile is not proof the
// code uses it.
package deps

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Result is one graded library or runtime.
type Result struct {
	Level   string // ok, watch, warn, info
	Eco     string // go, npm, pypi, cargo, node
	Name    string
	Version string
	Need    string // version to upgrade to, when Level is watch or warn
	File    string // relative to the scanned root
	Detail  string
	Source  string
}

// Report is everything found under one root.
type Report struct {
	Files   []string // lockfiles read, relative to the root
	Results []Result
	Skipped []string // files that could not be read, with the reason
}

const (
	maxFile  = 32 << 20
	maxFiles = 5000
)

var skipDirs = map[string]bool{
	"node_modules": true, "vendor": true, ".venv": true, "venv": true,
	"target": true, ".git": true, "__pycache__": true, ".tox": true,
}

// Scan walks root and grades every lockfile it finds.
func Scan(ctx context.Context, root string) (Report, error) {
	var rep Report
	home, _ := os.UserHomeDir()
	st, err := os.Stat(root)
	if err != nil {
		return rep, err
	}
	var files []string
	if !st.IsDir() {
		files = []string{root}
		root = filepath.Dir(root)
	} else {
		err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if cerr := ctx.Err(); cerr != nil {
				return cerr
			}
			if err != nil {
				if d != nil && d.IsDir() && p != root {
					return fs.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				if p != root && skipDirs[d.Name()] {
					return fs.SkipDir
				}
				// ~/Library holds other apps' containers; on macOS opening
				// them raises a privacy prompt.
				if home != "" && p == filepath.Join(home, "Library") {
					return fs.SkipDir
				}
				return nil
			}
			if kind(d.Name()) != "" {
				files = append(files, p)
				if len(files) >= maxFiles {
					return errTooMany
				}
			}
			return nil
		})
		if err != nil && !errors.Is(err, errTooMany) {
			return rep, err
		}
		if errors.Is(err, errTooMany) {
			rep.Skipped = append(rep.Skipped, fmt.Sprintf("stopped after %d lockfiles", maxFiles))
		}
	}
	sort.Strings(files)
	var all []Dep
	byFile := map[string][]Dep{}
	var runtimes []Runtime
	for _, p := range files {
		if err := ctx.Err(); err != nil {
			return rep, err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			rel = p
		}
		b, err := readCapped(p)
		if err != nil {
			rep.Skipped = append(rep.Skipped, rel+": "+err.Error())
			continue
		}
		rt, ds := parseFile(filepath.Base(p), b, rel)
		if rt == nil && ds == nil {
			continue
		}
		rep.Files = append(rep.Files, rel)
		if rt != nil {
			runtimes = append(runtimes, *rt)
		}
		all = append(all, ds...)
		byFile[rel] = append(byFile[rel], ds...)
	}
	for _, rt := range runtimes {
		rep.Results = append(rep.Results, gradeRuntime(rt)...)
	}
	rep.Results = append(rep.Results, gradeDeps(all, byFile)...)
	return rep, nil
}

var errTooMany = errors.New("too many lockfiles")

// Patterns are the file names Scan reads, as gitignore-style patterns for
// a sparse checkout.
func Patterns() []string {
	return []string{
		"go.mod", "package-lock.json", "npm-shrinkwrap.json", "package.json",
		".nvmrc", ".node-version", "Cargo.lock", "poetry.lock", "uv.lock",
		"pdm.lock", "Pipfile.lock", "requirements*.txt",
		"composer.lock", "composer.json",
		"packages.lock.json", "*.csproj", "*.fsproj", "*.vbproj",
		"Directory.Packages.props", "Directory.Build.props", "global.json",
		"gradle.lockfile", "pom.xml", "build.gradle", "build.gradle.kts",
		"libs.versions.toml", ".java-version", ".sdkmanrc",
	}
}

// kind names the parser for a file name, or "" to ignore the file.
func kind(name string) string {
	switch name {
	case "go.mod":
		return "gomod"
	case "package-lock.json", "npm-shrinkwrap.json":
		return "npmlock"
	case "package.json":
		return "packagejson"
	case ".nvmrc", ".node-version":
		return "nodeversion"
	case "Cargo.lock":
		return "cargo"
	case "poetry.lock", "uv.lock", "pdm.lock":
		return "pylock"
	case "Pipfile.lock":
		return "pipfile"
	case "composer.lock":
		return "composerlock"
	case "composer.json":
		return "composerjson"
	case "packages.lock.json":
		return "nugetlock"
	case "Directory.Packages.props", "Directory.Build.props":
		return "msbuild"
	case "global.json":
		return "globaljson"
	case "gradle.lockfile":
		return "gradlelock"
	case "pom.xml":
		return "pom"
	case "build.gradle", "build.gradle.kts":
		return "gradle"
	case "libs.versions.toml":
		return "catalog"
	case ".java-version", ".sdkmanrc":
		return "javaversion"
	}
	if strings.HasSuffix(name, ".csproj") || strings.HasSuffix(name, ".fsproj") || strings.HasSuffix(name, ".vbproj") {
		return "msbuild"
	}
	if strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt") {
		return "requirements"
	}
	return ""
}

func parseFile(name string, b []byte, rel string) (*Runtime, []Dep) {
	switch kind(name) {
	case "gomod":
		return parseGoMod(b, rel)
	case "npmlock":
		return nil, parsePackageLock(b, rel)
	case "packagejson":
		return parsePackageJSON(b, rel), nil
	case "nodeversion":
		return parseNodeVersion(b, rel, name), nil
	case "cargo":
		return nil, parseTOMLPackages(b, rel, "cargo")
	case "pylock":
		return nil, parseTOMLPackages(b, rel, "pypi")
	case "pipfile":
		return nil, parsePipfileLock(b, rel)
	case "requirements":
		return nil, parseRequirements(b, rel)
	case "composerlock":
		return parseComposerLock(b, rel)
	case "composerjson":
		return parseComposerJSON(b, rel), nil
	case "nugetlock":
		return parseNuGetLock(b, rel)
	case "msbuild":
		return parseMSBuild(b, rel)
	case "globaljson":
		return parseGlobalJSON(b, rel), nil
	case "gradlelock":
		return nil, parseGradleLock(b, rel)
	case "pom":
		return parsePOM(b, rel)
	case "gradle":
		return parseGradleBuild(b, rel)
	case "catalog":
		return nil, parseVersionCatalog(b, rel)
	case "javaversion":
		return parseJavaVersion(b, rel, name), nil
	}
	return nil, nil
}

func readCapped(p string) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, errors.Unwrap(err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFile {
		return nil, fmt.Errorf("larger than %d MiB", maxFile>>20)
	}
	return b, nil
}

// gradeDeps grades each library the table knows, once per name, version
// and file.
func gradeDeps(all []Dep, byFile map[string][]Dep) []Result {
	seen := map[string]bool{}
	var out []Result
	for _, d := range all {
		r := lookup(d.Eco, d.Name)
		if r == nil {
			continue
		}
		key := d.Eco + " " + r.Name + " " + d.Version + " " + d.File
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, grade(r, d, byFile[d.File]))
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Eco != out[j].Eco {
			return out[i].Eco < out[j].Eco
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].File < out[j].File
	})
	return out
}

func grade(r *rule, d Dep, same []Dep) Result {
	return withP384(gradeRule(r, d, same), r.P384)
}

func withP384(res Result, note string) Result {
	if note == "" {
		return res
	}
	res.Detail = strings.TrimSpace(res.Detail)
	if res.Detail != "" && !strings.HasSuffix(res.Detail, ".") {
		res.Detail += "."
	}
	if res.Detail != "" {
		res.Detail += " "
	}
	res.Detail += "P-384: " + note
	return res
}

func gradeRule(r *rule, d Dep, same []Dep) Result {
	res := Result{Eco: d.Eco, Name: d.Name, Version: d.Version, File: d.File, Source: r.Source}
	switch {
	case r.Wrong != "":
		res.Level, res.Detail = "info", r.Wrong
		return res
	case r.Floor != "" && compareVersions(d.Version, r.Floor) < 0:
		res.Level, res.Need, res.Detail = "warn", r.Floor, r.FloorWhy
		return res
	case r.NoPQ != "" && r.Replace:
		res.Level, res.Need, res.Detail = "watch", "replace", "No PQ. "+r.NoPQ
		return res
	case r.NoPQ != "":
		res.Level, res.Detail = "info", "No PQ. "+r.NoPQ+" It may be pulled in by another package."
		return res
	case r.Need == "":
		res.Level, res.Detail = "info", "Depends on the backend. "+r.Backend
		return res
	}
	has, next := stepsAt(r.Steps, d.Version)
	need := r.Need
	if v, ok := r.Lines[strings.TrimPrefix(strings.SplitN(d.Version, ".", 2)[0], "v")]; ok {
		need = v
	}
	if compareVersions(d.Version, need) < 0 {
		res.Level, res.Need = "watch", need
		res.Detail = "Upgrade to " + need + " or later for " + stepText(r.Steps, need) + "."
		if has != "" {
			res.Detail += " This version has: " + has + "."
		}
		if r.Backend != "" {
			res.Detail += " " + r.Backend
		}
		return res
	}
	res.Level = "ok"
	res.Detail = "Supported: " + has + "."
	if next != "" {
		res.Detail += " Later versions add: " + next + "."
	}
	if r.Backend != "" {
		res.Detail += " " + r.Backend
	}
	if r.Requires != nil {
		res = checkRequires(res, r, same)
	}
	if d.Eco == "cargo" && r.Name == "rustls" {
		res = checkRustlsProvider(res, same)
	}
	return res
}

// stepsAt joins what this version has and what later versions add.
func stepsAt(steps []step, v string) (has, next string) {
	var h, n []string
	for _, s := range steps {
		if compareVersions(v, s.Min) >= 0 {
			h = append(h, s.What+" ("+s.Min+")")
		} else {
			n = append(n, s.What+" ("+s.Min+")")
		}
	}
	return strings.Join(h, "; "), strings.Join(n, "; ")
}

func stepText(steps []step, min string) string {
	for _, s := range steps {
		if s.Min == min {
			return s.What
		}
	}
	return "post-quantum support"
}

// checkRequires downgrades an ok when a library needs another package
// that the same lockfile pins too low, or does not pin at all.
func checkRequires(res Result, r *rule, same []Dep) Result {
	want := normalizePy(r.ReqName)
	best := ""
	for _, d := range same {
		if d.Eco == res.Eco && normalizePy(d.Name) == want {
			if best == "" || compareVersions(d.Version, best) > 0 {
				best = d.Version
			}
		}
	}
	switch {
	case best == "":
		res.Detail += fmt.Sprintf(" Needs %s %s or later (%s); it is not in this file.", r.ReqName, r.Requires.Min, r.Requires.What)
	case compareVersions(best, r.Requires.Min) < 0:
		res.Level, res.Need = "watch", r.ReqName+" "+r.Requires.Min
		res.Detail += fmt.Sprintf(" But %s is %s here; it needs %s or later (%s).", r.ReqName, best, r.Requires.Min, r.Requires.What)
	}
	return res
}

// checkRustlsProvider: rustls PQ comes only from the aws-lc-rs provider.
func checkRustlsProvider(res Result, same []Dep) Result {
	var aws, ring bool
	for _, d := range same {
		if d.Eco != "cargo" {
			continue
		}
		switch d.Name {
		case "aws-lc-rs":
			aws = true
		case "ring":
			ring = true
		}
	}
	if ring && !aws {
		res.Level, res.Need = "watch", "aws-lc-rs provider"
		res.Detail += " This lock has ring and no aws-lc-rs, so rustls runs without PQ key exchange. Use the aws-lc-rs provider (rustls default features)."
	}
	return res
}
