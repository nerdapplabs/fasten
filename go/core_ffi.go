package fasten

/*
#cgo CFLAGS: -I${SRCDIR}/../fasten-core/include
#cgo LDFLAGS: -L${SRCDIR}/../fasten-core/target/release -lfasten_core
#include "fasten_core.h"
#include <stdlib.h>
*/
import "C"
import (
	"errors"
	"fmt"
	"strings"
	"unsafe"
)

// coreRedactOpts redacts inJSON with fasten_redact_opts and optsJSON, the
// options object.
func coreRedactOpts(inJSON, optsJSON string) (string, error) {
	var cs cstrings
	defer cs.free()
	var out, cerr *C.char
	rc := C.fasten_redact_opts(cs.of(inJSON), cs.of(optsJSON), &out, &cerr)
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

// coreCatalogValidate is fasten_catalog_validate: the codes as
// fasten_meta_of would return them once registered, keyed by code, or the
// error fasten_register_codes would return. Nothing is registered.
func coreCatalogValidate(domain, codesJSON string) (string, error) {
	if err := noNUL("the domain", domain); err != nil {
		return "", err
	}
	var cs cstrings
	defer cs.free()
	var out, cerr *C.char
	rc := C.fasten_catalog_validate(cs.of(domain), cs.of(codesJSON), &out, &cerr)
	s := takeString(out)
	if err := coreResult(rc, cerr); err != nil {
		return "", err
	}
	return s, nil
}

// coreDuplicateCode reports whether err is fasten-core refusing a code
// already registered (FASTEN_ERR_DUPLICATE_CODE).
func coreDuplicateCode(err error) bool {
	var ce *coreError
	return errors.As(err, &ce) && ce.code == C.FASTEN_ERR_DUPLICATE_CODE
}

// coreRegisterCodes registers codes in fasten-core's catalog. Validation
// errors from the core are returned as Go errors.
func coreRegisterCodes(domain, codesJSON string) error {
	if err := noNUL("the domain", domain); err != nil {
		return fmt.Errorf("fasten.Register: %s", strings.TrimPrefix(err.Error(), "fasten: "))
	}
	cDomain := C.CString(domain)
	defer C.free(unsafe.Pointer(cDomain))
	cCodes := C.CString(codesJSON)
	defer C.free(unsafe.Pointer(cCodes))
	var outErr *C.char
	rc := C.fasten_register_codes(cDomain, cCodes, &outErr)
	if outErr != nil {
		defer C.fasten_store_free_str(outErr)
	}
	if rc != C.FASTEN_OK {
		msg := "register failed"
		if outErr != nil {
			msg = C.GoString(outErr)
		}
		return fmt.Errorf("fasten.Register: %s", msg)
	}
	return nil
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
