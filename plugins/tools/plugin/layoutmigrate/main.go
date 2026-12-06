// Command layoutmigrate performs the one-time move from the flat official
// plugin source trees (scripts/, catalog/<kind>/, i18n/providers/<kind>/,
// assets/icons/<kind>/) to the per-plugin directory layout:
//
//	plugins/main/plugins/<kind>/<id>/
//	  <id>.lua
//	  plugin.json
//	  i18n.json
//	  icon.<ext>
//
// The default mode is a dry run. Pass -write to apply the migration.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

const (
	kindDNS    = "dns"
	kindDeploy = "deploy"
	kindNotify = "notify"
)

var (
	validIDRe  = regexp.MustCompile(`^[a-z0-9][a-z0-9_]*$`)
	topIDRe    = regexp.MustCompile(`(?m)^\s*id\s*=\s*"([^"]+)"`)
	deployerRe = regexp.MustCompile(`(?s)\bdeployers\s*=\s*\{.*?\bid\s*=\s*"([^"]+)"`)
	iconExts   = []string{"svg", "png", "webp"}
	kinds      = []string{kindDNS, kindDeploy, kindNotify}
)

type changeKind int

const (
	changeMove changeKind = iota
	changeWrite
	changeDelete
)

func (c changeKind) String() string {
	switch c {
	case changeMove:
		return "MOVE"
	case changeWrite:
		return "WRITE"
	case changeDelete:
		return "DELETE"
	default:
		return "UNKNOWN"
	}
}

type change struct {
	kind changeKind
	src  string
	dst  string
	data []byte
}

type i18nDoc map[string]map[string]string

type pluginPlan struct {
	kind       string
	id         string
	deployerID string
	destDir    string

	scriptSrc string
	pluginSrc string
	i18nSrc   string
	iconSrc   string

	iconDst string

	// Legacy deploy metadata folded into this canonical plugin.
	legacyPluginObjs [][]byte
	legacyPluginSrcs []string
	legacyI18nDocs   []i18nDoc
	legacyI18nSrcs   []string
	legacyIDs        []string

	pluginData []byte
	i18nData   []byte
}

type planner struct {
	root    string
	write   bool
	changes []change

	plugins map[string]map[string]*pluginPlan
	// consumed records absolute source paths that must no longer exist.
	consumed map[string]bool

	legacyDeployIDs []string
	legacyDNSIDs    []string
	missingDNS      []string
	missingNotify   []string
	partialDNS      []string

	errors []string
}

func main() {
	write := flag.Bool("write", false, "apply the migration (default is dry-run)")
	rootFlag := flag.String("root", "", "repository root (default: auto-detect from the working directory)")
	flag.Parse()

	root, err := resolveRoot(*rootFlag)
	if err != nil {
		fmt.Fprintln(os.Stderr, "layoutmigrate:", err)
		os.Exit(1)
	}

	p := &planner{
		root:     root,
		write:    *write,
		plugins:  make(map[string]map[string]*pluginPlan),
		consumed: make(map[string]bool),
	}
	for _, kind := range kinds {
		p.plugins[kind] = make(map[string]*pluginPlan)
	}

	p.plan()
	p.printSummary()

	if len(p.errors) > 0 {
		fmt.Fprintln(os.Stderr)
		fmt.Fprintln(os.Stderr, "structural errors:")
		for _, msg := range p.errors {
			fmt.Fprintln(os.Stderr, "  ERROR:", msg)
		}
		os.Exit(1)
	}

	if !p.write {
		fmt.Println()
		fmt.Println("dry-run only; pass -write to apply")
		return
	}

	if err := p.apply(); err != nil {
		fmt.Fprintln(os.Stderr, "layoutmigrate:", err)
		os.Exit(1)
	}
	fmt.Println()
	fmt.Println("migration applied")
}

func resolveRoot(flagValue string) (string, error) {
	if flagValue != "" {
		abs, err := filepath.Abs(flagValue)
		if err != nil {
			return "", err
		}
		if !isDir(filepath.Join(abs, "plugins", "main", "catalog")) {
			return "", fmt.Errorf("%s does not look like the repository root", abs)
		}
		return abs, nil
	}
	dir, err := os.Getwd()
	if err != nil {
		return "", err
	}
	for {
		if isDir(filepath.Join(dir, "plugins", "main", "catalog")) {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", errors.New("could not locate repository root (plugins/main/catalog)")
		}
		dir = parent
	}
}

func (p *planner) plan() {
	for _, kind := range kinds {
		p.planScripts(kind)
	}
	p.planDeployLegacy()
	p.planDNSWithoutLua()
	p.checkLeftovers()
	p.finalizeChanges()
}

func (p *planner) planScripts(kind string) {
	scriptsDir := p.path("plugins", "main", "scripts", kind)
	entries, err := os.ReadDir(scriptsDir)
	if err != nil {
		p.errorf("read scripts dir %s: %v", p.rel(scriptsDir), err)
		return
	}

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".lua") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".lua")
		if err := p.validateID(id); err != nil {
			p.errorf("script %s: %v", p.rel(filepath.Join(scriptsDir, entry.Name())), err)
			continue
		}
		scriptSrc := filepath.Join(scriptsDir, entry.Name())

		manifestID, err := luaManifestID(scriptSrc)
		if err != nil {
			p.errorf("%s: %v", p.rel(scriptSrc), err)
			continue
		}
		if manifestID != id {
			p.errorf("%s: manifest id %q does not match file id %q", p.rel(scriptSrc), manifestID, id)
			continue
		}

		deployerID := id
		if kind == kindDeploy {
			deployerID, err = luaDeployerID(scriptSrc)
			if err != nil {
				p.errorf("%s: %v", p.rel(scriptSrc), err)
				continue
			}
			if deployerID == "" {
				p.errorf("%s: missing deployers[0].id", p.rel(scriptSrc))
				continue
			}
		}

		destDir := p.path("plugins", "main", "plugins", kind, id)
		if _, err := os.Stat(destDir); err == nil {
			p.errorf("destination already exists: %s", p.rel(destDir))
			continue
		} else if !os.IsNotExist(err) {
			p.errorf("stat destination %s: %v", p.rel(destDir), err)
			continue
		}

		plan := &pluginPlan{
			kind:       kind,
			id:         id,
			deployerID: deployerID,
			destDir:    destDir,
			scriptSrc:  scriptSrc,
		}

		plan.pluginSrc = p.firstExisting(
			p.catalogPath(kind, id),
			p.catalogPath(kind, deployerID),
		)
		plan.i18nSrc = p.firstExisting(
			p.i18nProviderPath(kind, id),
			p.i18nProviderPath(kind, deployerID),
		)
		plan.iconSrc = p.findIcon(kind, id, deployerID)

		if plan.pluginSrc == "" || plan.i18nSrc == "" {
			switch kind {
			case kindDNS:
				if plan.pluginSrc == "" {
					p.missingDNS = append(p.missingDNS, id)
				}
				if plan.pluginSrc != "" && plan.i18nSrc == "" {
					p.partialDNS = append(p.partialDNS, id)
				}
			case kindNotify:
				if plan.pluginSrc == "" && plan.i18nSrc == "" {
					p.missingNotify = append(p.missingNotify, id)
				}
			case kindDeploy:
				if plan.pluginSrc == "" {
					p.errorf("deploy plugin %q has no catalog JSON (looked for %s.json)", id, deployerID)
				}
				if plan.i18nSrc == "" {
					p.errorf("deploy plugin %q has no provider i18n JSON (looked for %s.json)", id, deployerID)
				}
			}
		}

		p.markConsumed(plan.scriptSrc)
		p.markConsumed(plan.pluginSrc)
		p.markConsumed(plan.i18nSrc)
		p.markConsumed(plan.iconSrc)

		p.plugins[kind][id] = plan
	}
}

func (p *planner) planDeployLegacy() {
	migPath := p.path("plugins", "main", "catalog", "migrations.json")
	raw, err := os.ReadFile(migPath)
	if err != nil {
		p.errorf("read %s: %v", p.rel(migPath), err)
		return
	}
	var mig struct {
		DeprecatedDeployTypes map[string]string `json:"deprecated_deploy_types"`
	}
	if err := json.Unmarshal(raw, &mig); err != nil {
		p.errorf("parse %s: %v", p.rel(migPath), err)
		return
	}

	legacyIDs := make([]string, 0, len(mig.DeprecatedDeployTypes))
	for id := range mig.DeprecatedDeployTypes {
		legacyIDs = append(legacyIDs, id)
	}
	sort.Strings(legacyIDs)

	for _, legacyID := range legacyIDs {
		canonicalID := mig.DeprecatedDeployTypes[legacyID]
		if err := p.validateID(legacyID); err != nil {
			p.errorf("deprecated deploy id %q: %v", legacyID, err)
			continue
		}
		if err := p.validateID(canonicalID); err != nil {
			p.errorf("canonical deploy id %q: %v", canonicalID, err)
			continue
		}
		plan := p.plugins[kindDeploy][canonicalID]
		if plan == nil {
			p.errorf("legacy deploy %q maps to %q, but no canonical plugin directory was planned", legacyID, canonicalID)
			continue
		}

		catalogSrc := p.catalogPath(kindDeploy, legacyID)
		i18nSrc := p.i18nProviderPath(kindDeploy, legacyID)
		if !isFile(catalogSrc) {
			p.errorf("legacy deploy %q: missing %s", legacyID, p.rel(catalogSrc))
			continue
		}
		if !isFile(i18nSrc) {
			p.errorf("legacy deploy %q: missing %s", legacyID, p.rel(i18nSrc))
			continue
		}

		obj, err := legacyProviderObject(catalogSrc)
		if err != nil {
			p.errorf("%s: %v", p.rel(catalogSrc), err)
			continue
		}
		doc, err := readI18nDoc(i18nSrc)
		if err != nil {
			p.errorf("%s: %v", p.rel(i18nSrc), err)
			continue
		}

		plan.legacyPluginObjs = append(plan.legacyPluginObjs, obj)
		plan.legacyPluginSrcs = append(plan.legacyPluginSrcs, catalogSrc)
		plan.legacyI18nDocs = append(plan.legacyI18nDocs, doc)
		plan.legacyI18nSrcs = append(plan.legacyI18nSrcs, i18nSrc)
		plan.legacyIDs = append(plan.legacyIDs, legacyID)

		p.markConsumed(catalogSrc)
		p.markConsumed(i18nSrc)
		p.legacyDeployIDs = append(p.legacyDeployIDs, legacyID)
	}
}

func (p *planner) planDNSWithoutLua() {
	catalogDir := p.path("plugins", "main", "catalog", kindDNS)
	entries, err := os.ReadDir(catalogDir)
	if err != nil {
		p.errorf("read catalog dir %s: %v", p.rel(catalogDir), err)
		return
	}

	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		id := strings.TrimSuffix(entry.Name(), ".json")
		if err := p.validateID(id); err != nil {
			p.errorf("catalog %s: %v", p.rel(filepath.Join(catalogDir, entry.Name())), err)
			continue
		}
		catalogSrc := filepath.Join(catalogDir, entry.Name())
		if p.consumed[catalogSrc] {
			continue
		}
		if p.plugins[kindDNS][id] != nil {
			p.errorf("catalog %s was not claimed although a DNS plugin plan exists", p.rel(catalogSrc))
			continue
		}
		if isFile(p.path("plugins", "main", "scripts", kindDNS, id+".lua")) {
			p.errorf("catalog %s has a Lua script but was not claimed by the script scan", p.rel(catalogSrc))
			continue
		}

		legacyDir := p.path("plugins", "main", "legacy", kindDNS, id)
		p.changes = append(p.changes, change{
			kind: changeMove,
			src:  catalogSrc,
			dst:  filepath.Join(legacyDir, "plugin.json"),
		})
		p.markConsumed(catalogSrc)

		i18nSrc := p.i18nProviderPath(kindDNS, id)
		if isFile(i18nSrc) {
			p.changes = append(p.changes, change{
				kind: changeMove,
				src:  i18nSrc,
				dst:  filepath.Join(legacyDir, "i18n.json"),
			})
			p.markConsumed(i18nSrc)
		}

		if iconSrc := p.findIcon(kindDNS, id, ""); iconSrc != "" {
			p.changes = append(p.changes, change{
				kind: changeMove,
				src:  iconSrc,
				dst:  filepath.Join(legacyDir, "icon"+filepath.Ext(iconSrc)),
			})
			p.markConsumed(iconSrc)
		}

		p.legacyDNSIDs = append(p.legacyDNSIDs, id)
	}
}

func (p *planner) checkLeftovers() {
	dirs := []string{
		p.path("plugins", "main", "catalog", kindDNS),
		p.path("plugins", "main", "catalog", kindDeploy),
		p.path("plugins", "main", "i18n", "providers", kindDNS),
		p.path("plugins", "main", "i18n", "providers", kindDeploy),
		p.path("plugins", "main", "assets", "icons", kindDNS),
		p.path("plugins", "main", "assets", "icons", kindDeploy),
		p.path("plugins", "main", "scripts", kindDNS),
		p.path("plugins", "main", "scripts", kindDeploy),
		p.path("plugins", "main", "scripts", kindNotify),
	}
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			p.errorf("read %s: %v", p.rel(dir), err)
			continue
		}
		for _, entry := range entries {
			full := filepath.Join(dir, entry.Name())
			if entry.IsDir() {
				p.errorf("unexpected directory left in old source tree: %s", p.rel(full))
				continue
			}
			if !p.consumed[full] {
				p.errorf("unconsumed file left in old source tree: %s", p.rel(full))
			}
		}
	}
}

func (p *planner) finalizeChanges() {
	var plans []*pluginPlan
	for _, kind := range kinds {
		for _, plan := range p.plugins[kind] {
			plans = append(plans, plan)
		}
	}
	sort.Slice(plans, func(i, j int) bool {
		if plans[i].kind != plans[j].kind {
			return plans[i].kind < plans[j].kind
		}
		return plans[i].id < plans[j].id
	})

	for _, plan := range plans {
		p.changes = append(p.changes, change{
			kind: changeMove,
			src:  plan.scriptSrc,
			dst:  filepath.Join(plan.destDir, plan.id+".lua"),
		})

		pluginDst := filepath.Join(plan.destDir, "plugin.json")
		i18nDst := filepath.Join(plan.destDir, "i18n.json")

		if len(plan.legacyPluginObjs) > 0 {
			base, err := os.ReadFile(plan.pluginSrc)
			if err != nil {
				p.errorf("read canonical plugin %s: %v", p.rel(plan.pluginSrc), err)
			} else {
				merged, err := mergeLegacyProvider(base, plan.legacyPluginObjs)
				if err != nil {
					p.errorf("merge legacy providers into %s: %v", p.rel(plan.pluginSrc), err)
				} else {
					plan.pluginData = merged
				}
			}
		}
		if len(plan.legacyI18nDocs) > 0 {
			doc, err := readI18nDoc(plan.i18nSrc)
			if err != nil {
				p.errorf("read canonical i18n %s: %v", p.rel(plan.i18nSrc), err)
			} else {
				for _, legacy := range plan.legacyI18nDocs {
					if err := mergeI18nDoc(doc, legacy); err != nil {
						p.errorf("merge legacy i18n into %s: %v", p.rel(plan.i18nSrc), err)
					}
				}
				encoded, err := marshalJSON(doc)
				if err != nil {
					p.errorf("encode merged i18n for %s: %v", plan.id, err)
				} else {
					plan.i18nData = encoded
				}
			}
		}

		if plan.pluginData != nil {
			p.changes = append(p.changes, change{kind: changeWrite, dst: pluginDst, data: plan.pluginData})
			if plan.pluginSrc != "" {
				p.changes = append(p.changes, change{kind: changeDelete, src: plan.pluginSrc})
			}
			for _, src := range plan.legacyPluginSrcs {
				p.changes = append(p.changes, change{kind: changeDelete, src: src})
			}
		} else if plan.pluginSrc != "" {
			p.changes = append(p.changes, change{kind: changeMove, src: plan.pluginSrc, dst: pluginDst})
		}

		if plan.i18nData != nil {
			p.changes = append(p.changes, change{kind: changeWrite, dst: i18nDst, data: plan.i18nData})
			if plan.i18nSrc != "" {
				p.changes = append(p.changes, change{kind: changeDelete, src: plan.i18nSrc})
			}
			for _, src := range plan.legacyI18nSrcs {
				p.changes = append(p.changes, change{kind: changeDelete, src: src})
			}
		} else if plan.i18nSrc != "" {
			p.changes = append(p.changes, change{kind: changeMove, src: plan.i18nSrc, dst: i18nDst})
		}

		if plan.iconSrc != "" {
			ext := filepath.Ext(plan.iconSrc)
			p.changes = append(p.changes, change{
				kind: changeMove,
				src:  plan.iconSrc,
				dst:  filepath.Join(plan.destDir, "icon"+ext),
			})
		}
	}
}

func (p *planner) apply() error {
	// Moves and writes first; deletes afterwards so a write never races the
	// removal of the source it was derived from.
	for _, c := range p.changes {
		if c.kind == changeDelete {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dstOrSrc(c)), 0o755); err != nil {
			return fmt.Errorf("create directory for %s: %w", p.rel(dstOrSrc(c)), err)
		}
		switch c.kind {
		case changeMove:
			if isFile(c.dst) {
				return fmt.Errorf("refusing to overwrite %s", p.rel(c.dst))
			}
			if !isFile(c.src) {
				return fmt.Errorf("source disappeared: %s", p.rel(c.src))
			}
			if err := os.Rename(c.src, c.dst); err != nil {
				return fmt.Errorf("move %s -> %s: %w", p.rel(c.src), p.rel(c.dst), err)
			}
		case changeWrite:
			if err := os.WriteFile(c.dst, c.data, 0o644); err != nil {
				return fmt.Errorf("write %s: %w", p.rel(c.dst), err)
			}
		default:
			return fmt.Errorf("internal error: unknown change kind %v", c.kind)
		}
	}

	seenDelete := make(map[string]bool)
	for _, c := range p.changes {
		if c.kind != changeDelete || seenDelete[c.src] {
			continue
		}
		seenDelete[c.src] = true
		if !isFile(c.src) {
			return fmt.Errorf("source disappeared before delete: %s", p.rel(c.src))
		}
		if err := os.Remove(c.src); err != nil {
			return fmt.Errorf("delete %s: %w", p.rel(c.src), err)
		}
	}

	var removeErrs []string
	for _, dir := range p.oldDirs() {
		err := os.Remove(dir)
		if err == nil {
			continue
		}
		if os.IsNotExist(err) {
			continue
		}
		removeErrs = append(removeErrs, fmt.Sprintf("remove %s: %v", p.rel(dir), err))
	}
	if len(removeErrs) > 0 {
		return errors.New(strings.Join(removeErrs, "; "))
	}
	return nil
}

func (p *planner) printSummary() {
	total := 0
	var parts []string
	for _, kind := range kinds {
		n := len(p.plugins[kind])
		total += n
		parts = append(parts, fmt.Sprintf("%s=%d", kind, n))
	}

	mode := "DRY-RUN"
	if p.write {
		mode = "WRITE"
	}
	fmt.Printf("layoutmigrate (%s)\n", mode)
	fmt.Printf("  repository: %s\n", p.root)
	fmt.Printf("  plugin dirs: %s (total=%d)\n", strings.Join(parts, " "), total)
	fmt.Printf("  planned changes: %d\n", len(p.changes))
	fmt.Printf("  deploy legacy folded: %d\n", len(p.legacyDeployIDs))
	if len(p.legacyDeployIDs) > 0 {
		fmt.Printf("    %s\n", strings.Join(p.legacyDeployIDs, ", "))
	}
	fmt.Printf("  legacy DNS moved (no Lua): %d\n", len(p.legacyDNSIDs))
	if len(p.legacyDNSIDs) > 0 {
		fmt.Printf("    %s\n", strings.Join(p.legacyDNSIDs, ", "))
	}
	fmt.Printf("  DNS Lua-only (no catalog/i18n): %d\n", len(p.missingDNS))
	if len(p.missingDNS) > 0 {
		fmt.Printf("    %s\n", strings.Join(p.missingDNS, ", "))
	}
	if len(p.partialDNS) > 0 {
		fmt.Printf("  DNS with catalog but no i18n: %d\n", len(p.partialDNS))
		fmt.Printf("    %s\n", strings.Join(p.partialDNS, ", "))
	}
	fmt.Printf("  notify Lua-only (no catalog/i18n): %d\n", len(p.missingNotify))
	if len(p.missingNotify) > 0 {
		fmt.Printf("    %s\n", strings.Join(p.missingNotify, ", "))
	}
	fmt.Println("  changes:")

	ordered := append([]change(nil), p.changes...)
	sort.SliceStable(ordered, func(i, j int) bool {
		if ordered[i].kind != ordered[j].kind {
			return ordered[i].kind < ordered[j].kind
		}
		return changePath(ordered[i]) < changePath(ordered[j])
	})
	for _, c := range ordered {
		switch c.kind {
		case changeMove:
			fmt.Printf("    MOVE   %s -> %s\n", p.rel(c.src), p.rel(c.dst))
		case changeWrite:
			fmt.Printf("    WRITE  %s\n", p.rel(c.dst))
		case changeDelete:
			fmt.Printf("    DELETE %s\n", p.rel(c.src))
		}
	}
	for _, dir := range p.oldDirs() {
		if isDir(dir) {
			fmt.Printf("    RMDIR  %s\n", p.rel(dir))
		}
	}
}

func (p *planner) oldDirs() []string {
	return []string{
		p.path("plugins", "main", "scripts", kindDNS),
		p.path("plugins", "main", "scripts", kindDeploy),
		p.path("plugins", "main", "scripts", kindNotify),
		p.path("plugins", "main", "scripts"),
		p.path("plugins", "main", "catalog", kindDNS),
		p.path("plugins", "main", "catalog", kindDeploy),
		p.path("plugins", "main", "i18n", "providers", kindDNS),
		p.path("plugins", "main", "i18n", "providers", kindDeploy),
		p.path("plugins", "main", "i18n", "providers"),
		p.path("plugins", "main", "assets", "icons", kindDNS),
		p.path("plugins", "main", "assets", "icons", kindDeploy),
	}
}

func (p *planner) path(parts ...string) string {
	all := append([]string{p.root}, parts...)
	return filepath.Join(all...)
}

func (p *planner) rel(path string) string {
	if path == "" {
		return ""
	}
	rel, err := filepath.Rel(p.root, path)
	if err != nil {
		return filepath.ToSlash(path)
	}
	return filepath.ToSlash(rel)
}

func (p *planner) catalogPath(kind, id string) string {
	if id == "" {
		return ""
	}
	return p.path("plugins", "main", "catalog", kind, id+".json")
}

func (p *planner) i18nProviderPath(kind, id string) string {
	if id == "" {
		return ""
	}
	return p.path("plugins", "main", "i18n", "providers", kind, id+".json")
}

func (p *planner) firstExisting(paths ...string) string {
	for _, path := range paths {
		if path != "" && isFile(path) {
			return path
		}
	}
	return ""
}

func (p *planner) findIcon(kind, id, fallbackID string) string {
	candidates := []string{id}
	if fallbackID != "" && fallbackID != id {
		candidates = append(candidates, fallbackID)
	}
	for _, candidate := range candidates {
		var found string
		for _, ext := range iconExts {
			path := p.path("plugins", "main", "assets", "icons", kind, candidate+"."+ext)
			if isFile(path) {
				if found != "" {
					p.errorf("multiple icons for %s/%s: %s and %s", kind, candidate, p.rel(found), p.rel(path))
					return ""
				}
				found = path
			}
		}
		if found != "" {
			return found
		}
	}
	return ""
}

func (p *planner) markConsumed(path string) {
	if path != "" {
		p.consumed[path] = true
	}
}

func (p *planner) validateID(id string) error {
	if id == "" {
		return errors.New("empty id")
	}
	if id != filepath.Base(id) || strings.ContainsAny(id, `/\`) {
		return fmt.Errorf("id %q is not a plain directory name", id)
	}
	if id == "." || id == ".." || strings.Contains(id, "..") {
		return fmt.Errorf("id %q is not safe", id)
	}
	if !validIDRe.MatchString(id) {
		return fmt.Errorf("id %q must match %s", id, validIDRe.String())
	}
	return nil
}

func (p *planner) errorf(format string, args ...any) {
	p.errors = append(p.errors, fmt.Sprintf(format, args...))
}

func luaManifestID(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	m := topIDRe.FindSubmatch(data)
	if m == nil {
		return "", errors.New("missing manifest id")
	}
	return string(m[1]), nil
}

func luaDeployerID(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	m := deployerRe.FindSubmatch(data)
	if m == nil {
		return "", errors.New("missing metadata.deployers[0].id")
	}
	return string(m[1]), nil
}

func legacyProviderObject(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var obj map[string]any
	if err := json.Unmarshal(data, &obj); err != nil {
		return nil, fmt.Errorf("parse json: %w", err)
	}
	obj["deprecated"] = true
	return json.Marshal(obj)
}

func mergeLegacyProvider(base []byte, legacyObjs [][]byte) ([]byte, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(base, &obj); err != nil {
		return nil, fmt.Errorf("parse canonical plugin json: %w", err)
	}
	var legacy []json.RawMessage
	if raw, ok := obj["legacy"]; ok {
		if err := json.Unmarshal(raw, &legacy); err != nil {
			return nil, fmt.Errorf("parse existing legacy array: %w", err)
		}
	}
	for _, obj := range legacyObjs {
		legacy = append(legacy, json.RawMessage(obj))
	}
	encoded, err := json.Marshal(legacy)
	if err != nil {
		return nil, err
	}
	obj["legacy"] = encoded
	return marshalJSON(obj)
}

func readI18nDoc(path string) (i18nDoc, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc i18nDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse i18n json: %w", err)
	}
	if doc == nil {
		doc = i18nDoc{}
	}
	return doc, nil
}

func mergeI18nDoc(dst, src i18nDoc) error {
	for locale, entries := range src {
		if dst[locale] == nil {
			dst[locale] = make(map[string]string, len(entries))
		}
		for key, value := range entries {
			if existing, ok := dst[locale][key]; ok && existing != value {
				return fmt.Errorf("locale %s key %s already has a different value", locale, key)
			}
			dst[locale][key] = value
		}
	}
	return nil
}

func marshalJSON(v any) ([]byte, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

func isFile(path string) bool {
	if path == "" {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

func isDir(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

func dstOrSrc(c change) string {
	if c.kind == changeWrite {
		return c.dst
	}
	if c.kind == changeDelete {
		return c.src
	}
	return c.dst
}

func changePath(c change) string {
	if c.dst != "" {
		return c.dst
	}
	return c.src
}
