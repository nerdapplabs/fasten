package fasten

/*
#cgo CFLAGS: -I${SRCDIR}/../fasten-core/include
#cgo LDFLAGS: -L${SRCDIR}/../fasten-core/target/release -lfasten_core
#include "fasten_core.h"
#include <stdlib.h>
*/
import "C"
import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"unsafe"
)

// coreRedactOpts redacts inJSON with fasten_redact_opts and optsJSON, the
// options object; "" is the defaults.
func coreRedactOpts(inJSON, optsJSON string) (string, error) {
	var cs cstrings
	defer cs.free()
	var out, cerr *C.char
	rc := C.fasten_redact_opts(cs.of(inJSON), cs.orNil(optsJSON), &out, &cerr)
	s := takeString(out)
	if err := coreResult(rc, cerr); err != nil {
		return "", err
	}
	return s, nil
}

// coreRowBuild is fasten_row_build: the unsealed row JSON for an emit.
func coreRowBuild(inputJSON string) (string, error) {
	var cs cstrings
	defer cs.free()
	var out, cerr *C.char
	rc := C.fasten_row_build(cs.of(inputJSON), &out, &cerr)
	s := takeString(out)
	if err := coreResult(rc, cerr); err != nil {
		return "", err
	}
	return s, nil
}

// coreMintID is fasten_mint_id: an event id for kind "event", else a
// sentinel request id.
func coreMintID(kind, serviceID string) (string, error) {
	if err := noNUL("the service id", serviceID); err != nil {
		return "", err
	}
	var cs cstrings
	defer cs.free()
	var out, cerr *C.char
	rc := C.fasten_mint_id(cs.of(kind), cs.orNil(serviceID), &out, &cerr)
	s := takeString(out)
	if err := coreResult(rc, cerr); err != nil {
		return "", err
	}
	return s, nil
}

// coreRedactConfig is fasten_redact_config: the fasten_redact_opts
// options for these explicit settings over the redaction environment.
func coreRedactConfig(overridesJSON string) (string, error) {
	var cs cstrings
	defer cs.free()
	var out, cerr *C.char
	rc := C.fasten_redact_config(cs.of(overridesJSON), &out, &cerr)
	s := takeString(out)
	if err := coreResult(rc, cerr); err != nil {
		return "", err
	}
	return s, nil
}

// coreRedactMarker is fasten_redact_marker: the JSON of a marker kind.
func coreRedactMarker(kind string) (string, error) {
	var cs cstrings
	defer cs.free()
	var out, cerr *C.char
	rc := C.fasten_redact_marker(cs.of(kind), &out, &cerr)
	s := takeString(out)
	if err := coreResult(rc, cerr); err != nil {
		return "", err
	}
	return s, nil
}

// coreRingMaxBytes is fasten_ring_max_bytes: the rings' byte cap.
func coreRingMaxBytes() uint64 { return uint64(C.fasten_ring_max_bytes()) }

// catalogResult is what fasten-core's catalog calls return.
type catalogResult struct {
	Warnings []struct {
		Message string `json:"message"`
	} `json:"warnings"`
}

// logWarnings writes the catalog's warnings to stderr; core words them.
func (r catalogResult) logWarnings() {
	for _, w := range r.Warnings {
		fmt.Fprintln(os.Stderr, w.Message)
	}
}

func catalogCall(call func(out, cerr **C.char) C.FastenErrorCode) (catalogResult, error) {
	text, err := jsonOut(call)
	if err != nil {
		return catalogResult{}, err
	}
	var r catalogResult
	if err := json.Unmarshal([]byte(text), &r); err != nil {
		return catalogResult{}, fmt.Errorf("fasten: %w", err)
	}
	return r, nil
}

// coreRegisterCodesEx is fasten_register_codes_ex with source "register".
func coreRegisterCodesEx(domain, codesJSON string) (catalogResult, error) {
	if err := noNUL("the domain", domain); err != nil {
		return catalogResult{}, err
	}
	var cs cstrings
	defer cs.free()
	d, c := cs.of(domain), cs.of(codesJSON)
	return catalogCall(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_register_codes_ex(d, c, nil, out, cerr)
	})
}

// coreCatalogLoadDoc is fasten_catalog_load_doc.
func coreCatalogLoadDoc(source, docJSON string) (catalogResult, error) {
	if err := noNUL("the catalog path", source); err != nil {
		return catalogResult{}, err
	}
	var cs cstrings
	defer cs.free()
	src, doc := cs.of(source), cs.of(docJSON)
	return catalogCall(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_catalog_load_doc(src, doc, out, cerr)
	})
}

// coreCatalogReload is fasten_catalog_reload.
func coreCatalogReload(docsJSON string) (catalogResult, error) {
	var cs cstrings
	defer cs.free()
	docs := cs.of(docsJSON)
	return catalogCall(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_catalog_reload(docs, out, cerr)
	})
}

// coreRegistryPiiCodes is fasten_registry_pii_codes.
func coreRegistryPiiCodes() ([]Code, error) {
	text, err := jsonOut(func(out, cerr **C.char) C.FastenErrorCode {
		return C.fasten_registry_pii_codes(out, cerr)
	})
	if err != nil {
		return nil, err
	}
	var codes []Code
	err = json.Unmarshal([]byte(text), &codes)
	return codes, err
}

// coreMetaOfJSON returns the code's metadata as JSON, or "{}" if unknown.
func coreMetaOfJSON(code string) (string, error) {
	if strings.IndexByte(code, 0) >= 0 {
		return "{}", nil
	}
	cs := C.CString(code)
	defer C.free(unsafe.Pointer(cs))
	var outJSON, outErr *C.char
	rc := C.fasten_meta_of(cs, &outJSON, &outErr)
	if outErr != nil {
		defer C.fasten_store_free_str(outErr)
	}
	if outJSON != nil {
		defer C.fasten_store_free_str(outJSON)
	}
	if rc != C.FASTEN_OK {
		return "{}", nil
	}
	if outJSON == nil {
		return "{}", nil
	}
	return C.GoString(outJSON), nil
}

// coreRegistryClear empties fasten-core's catalog. Used by tests.
func coreRegistryClear() {
	C.fasten_registry_clear()
}
