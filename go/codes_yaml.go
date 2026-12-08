package fasten

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// Loading audit codes from yaml files:
//
//	fasten.Load("fleet.codes.yaml")
//	fasten.MustLoad("fleet.codes.yaml") // panics on error
//	fasten.Reload()
//
// Reload re-reads every loaded file and swaps the catalog in one step. If
// anything fails, the old catalog stays. Codes removed from the yaml are
// dropped (stored rows that use them are still readable); codes added with
// Register() are kept.

var (
	yamlMu    sync.Mutex
	yamlPaths []string
	// yamlCodes marks codes that came from yaml, so Reload can tell them
	// apart from codes added with Register().
	yamlCodes = map[Code]bool{}
)

type yamlFile struct {
	Domain  string `yaml:"domain"`
	Emitter string `yaml:"emitter"`
	// Nodes, so a field of the wrong type is reported with its code.
	Codes map[string]yaml.Node `yaml:"codes"`
}

type yamlCodeEntry struct {
	Domain         string `yaml:"domain"`
	Category       string `yaml:"category"`
	Action         string `yaml:"action"`
	Severity       string `yaml:"severity"`
	Description    string `yaml:"description"`
	Emitter        string `yaml:"emitter"`
	RetentionClass string `yaml:"retention_class"`
	HighVolume     bool   `yaml:"high_volume"`
	PiiInDetail    bool   `yaml:"pii_in_detail"`
	// Detail keys kept when pii_in_detail is set. Nodes, so a non-string
	// item is an error and not converted.
	DetailPassthroughKeys yaml.Node `yaml:"detail_passthrough_keys"`
}

// Load adds the codes in a yaml file to the registry. Use Reload() to pick
// up later edits without restarting.
func Load(path string) error {
	fresh, err := buildFromYAMLPaths([]string{path})
	if err != nil {
		return err
	}

	yamlMu.Lock()
	defer yamlMu.Unlock()
	regMu.Lock()
	defer regMu.Unlock()

	// A yaml code can't replace one added with Register().
	for code := range fresh {
		if _, exists := _registry[code]; exists && !yamlCodes[code] {
			return fmt.Errorf(
				"fasten.Load: %s:%s: duplicate code (already registered programmatically)",
				path, code,
			)
		}
	}
	for code, meta := range fresh {
		_registry[code] = meta
		yamlCodes[code] = true
	}
	for _, p := range yamlPaths {
		if p == path {
			return nil // already tracked
		}
	}
	yamlPaths = append(yamlPaths, path)
	return nil
}

// MustLoad is like Load but panics on error. Convenient for init().
func MustLoad(path string) {
	if err := Load(path); err != nil {
		panic(err)
	}
}

// Reload re-reads every loaded file and swaps the registry under regMu, so
// Emit sees either the old catalog or the new one. On error the registry is
// left alone. Codes no longer in any file become unknown (Emit returns an
// error); codes added with Register() are kept.
func Reload() error {
	// yamlMu is held from reading the path list to the swap, so a Load
	// meanwhile waits rather than being dropped by a registry built from the
	// old list. The order is yamlMu then regMu, as in Load; the reverse
	// deadlocked against a concurrent Load. Emit takes only regMu.
	yamlMu.Lock()
	defer yamlMu.Unlock()

	if len(yamlPaths) == 0 {
		return nil
	}

	fresh, err := buildFromYAMLPaths(yamlPaths)
	if err != nil {
		return err
	}

	regMu.Lock()
	defer regMu.Unlock()

	programmatic := map[Code]Meta{}
	for code, meta := range _registry {
		if !yamlCodes[code] {
			programmatic[code] = meta
		}
	}

	newRegistry := make(map[Code]Meta, len(programmatic)+len(fresh))
	for code, meta := range programmatic {
		newRegistry[code] = meta
	}
	for code, meta := range fresh {
		newRegistry[code] = meta
	}

	_registry = newRegistry
	yamlCodes = make(map[Code]bool, len(fresh))
	for code := range fresh {
		yamlCodes[code] = true
	}
	return nil
}

// buildFromYAMLPaths parses every file, checks each one's codes with
// fasten_catalog_validate, as Register checks a batch, and returns the
// codes, or the first error. It doesn't touch the live registry.
func buildFromYAMLPaths(paths []string) (map[Code]Meta, error) {
	fresh := map[Code]Meta{}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("fasten: reading %s: %w", path, err)
		}
		// The typed decode is the per-field type check: its errors name the
		// code, field and line, which core's errors for JSON it cannot read
		// would not.
		var f yamlFile
		if err := yaml.Unmarshal(data, &f); err != nil {
			return nil, fmt.Errorf("fasten: parsing %s: %w", path, err)
		}
		if f.Domain == "" {
			return nil, fmt.Errorf("fasten: %s: top-level 'domain' is required", path)
		}
		batch := make(map[string]rustMeta, len(f.Codes))
		for _, codeStr := range slices.Sorted(maps.Keys(f.Codes)) {
			if _, ok := fresh[Code(codeStr)]; ok {
				return nil, fmt.Errorf("fasten: %s:%s: duplicate code in yaml", path, codeStr)
			}
			node := f.Codes[codeStr]
			var raw yamlCodeEntry
			if err := decodeNamingField(&node, &raw); err != nil {
				return nil, fmt.Errorf("fasten: parsing %s:%s: %w", path, codeStr, err)
			}
			passthrough, err := yamlStrings(&raw.DetailPassthroughKeys)
			if err != nil {
				return nil, fmt.Errorf("fasten: %s:%s: detail_passthrough_keys %w", path, codeStr, err)
			}
			batch[codeStr] = toRustMeta(Meta{
				Domain:                Domain(firstNonEmpty(raw.Domain, f.Domain)),
				Category:              raw.Category,
				Action:                raw.Action,
				Severity:              Severity(raw.Severity),
				Description:           raw.Description,
				Emitter:               firstNonEmpty(raw.Emitter, f.Emitter),
				RetentionClass:        RetentionClass(raw.RetentionClass),
				HighVolume:            raw.HighVolume,
				PiiInDetail:           raw.PiiInDetail,
				DetailPassthroughKeys: passthrough,
			})
		}
		codesJSON, err := json.Marshal(batch)
		if err != nil {
			return nil, fmt.Errorf("fasten: %s: %w", path, err)
		}
		checked, err := coreCatalogValidate(f.Domain, string(codesJSON))
		if err != nil {
			msg := strings.TrimPrefix(err.Error(), "fasten: ")
			if coreDuplicateCode(err) {
				msg += " (already registered with Register)"
			}
			return nil, fmt.Errorf("fasten: %s: %s", path, strings.TrimPrefix(msg, "register: "))
		}
		var metas map[string]json.RawMessage
		if err := json.Unmarshal([]byte(checked), &metas); err != nil {
			return nil, fmt.Errorf("fasten: %s: %w", path, err)
		}
		for codeStr, raw := range metas {
			m, ok := unmarshalMetaJSON(string(raw))
			if !ok {
				return nil, fmt.Errorf("fasten: %s:%s: fasten-core returned a Meta Go cannot read", path, codeStr)
			}
			fresh[Code(codeStr)] = m
		}
	}
	return fresh, nil
}

// decodeNamingField decodes node into out, a pointer to a struct. On a
// type error it decodes each field of the mapping on its own, so the error
// names the field as well as the line.
func decodeNamingField(node *yaml.Node, out any) error {
	err := node.Decode(out)
	if err == nil {
		return nil
	}
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		node = node.Alias
	}
	if node.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(node.Content); i += 2 {
			one := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: node.Content[i : i+2]}
			fresh := reflect.New(reflect.TypeOf(out).Elem()).Interface()
			if ferr := one.Decode(fresh); ferr != nil {
				return fmt.Errorf("%s: %w", node.Content[i].Value, ferr)
			}
		}
	}
	return err
}

// yamlStrings reads a yaml list of strings; a missing node is none. Nodes,
// so a non-string item is an error and not converted.
func yamlStrings(node *yaml.Node) ([]string, error) {
	if node.Kind == yaml.AliasNode && node.Alias != nil {
		node = node.Alias
	}
	if node.Kind == 0 {
		return nil, nil
	}
	if node.Kind != yaml.SequenceNode {
		return nil, errors.New("must be a list of strings")
	}
	var out []string
	for _, n := range node.Content {
		if n.Kind == yaml.AliasNode && n.Alias != nil {
			n = n.Alias
		}
		if n.Kind != yaml.ScalarNode || n.Tag != "!!str" {
			return nil, errors.New("must be a list of strings")
		}
		out = append(out, n.Value)
	}
	return out, nil
}
