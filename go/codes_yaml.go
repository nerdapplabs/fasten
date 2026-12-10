package fasten

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"sync"

	"gopkg.in/yaml.v3"
)

// Loading audit codes from yaml files:
//
//	fasten.Load("fleet.codes.yaml")
//	fasten.MustLoad("fleet.codes.yaml") // panics on error
//	fasten.Reload()
//
// fasten-core applies the file format: defaults, checks, and one source per
// code, so a code in two files, or in a file and a Register call, is an
// error. Reload re-reads every loaded file and swaps the catalog in one
// step. If anything fails, the old catalog stays. Codes removed from the
// yaml are dropped (stored rows that use them are still readable); codes
// added with Register() are kept.

var (
	// yamlMu is held from reading a file to core's update, so a Reload
	// never re-reads a list a Load is changing.
	yamlMu    sync.Mutex
	yamlPaths []string
)

// Load adds the codes in a yaml file to the registry. Loading a file again
// replaces its codes. Use Reload() to pick up later edits without
// restarting.
func Load(path string) error {
	yamlMu.Lock()
	defer yamlMu.Unlock()
	doc, err := readCatalogDoc(path)
	if err != nil {
		return err
	}
	res, err := coreCatalogLoadDoc(path, string(doc))
	if err != nil {
		return err
	}
	res.logWarnings()
	if !slices.Contains(yamlPaths, path) {
		yamlPaths = append(yamlPaths, path)
	}
	return nil
}

// MustLoad is like Load but panics on error. Convenient for init().
func MustLoad(path string) {
	if err := Load(path); err != nil {
		panic(err)
	}
}

// Reload re-reads every loaded file and swaps the catalog in one step, so
// Emit sees either the old catalog or the new one. On error the catalog is
// left alone. Codes no longer in any file become unknown (Emit returns an
// error); codes added with Register() are kept.
func Reload() error {
	yamlMu.Lock()
	defer yamlMu.Unlock()
	if len(yamlPaths) == 0 {
		return nil
	}
	type sourceDoc struct {
		Source string          `json:"source"`
		Doc    json.RawMessage `json:"doc"`
	}
	docs := make([]sourceDoc, 0, len(yamlPaths))
	for _, path := range yamlPaths {
		doc, err := readCatalogDoc(path)
		if err != nil {
			return err
		}
		docs = append(docs, sourceDoc{path, doc})
	}
	b, err := json.Marshal(docs)
	if err != nil {
		return fmt.Errorf("fasten: %w", err)
	}
	res, err := coreCatalogReload(string(b))
	if err != nil {
		return err
	}
	res.logWarnings()
	return nil
}

// readCatalogDoc reads a yaml catalog file as the JSON document fasten-core
// loads. Values are sent as written, so core names the code and field of
// one of the wrong type.
func readCatalogDoc(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("fasten: reading %s: %w", path, err)
	}
	var doc any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("fasten: parsing %s: %w", path, err)
	}
	b, err := json.Marshal(jsonValue(doc))
	if err != nil {
		return nil, fmt.Errorf("fasten: parsing %s: %w", path, err)
	}
	return b, nil
}

// jsonValue is v, decoded from yaml, in a form encoding/json can write: a
// mapping with keys that are not strings gets them as text.
func jsonValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			x[k] = jsonValue(e)
		}
		return x
	case map[any]any:
		m := make(map[string]any, len(x))
		for k, e := range x {
			m[fmt.Sprint(k)] = jsonValue(e)
		}
		return m
	case []any:
		for i, e := range x {
			x[i] = jsonValue(e)
		}
		return x
	}
	return v
}
