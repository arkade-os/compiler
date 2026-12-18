// Package main exports the Arkade VM through a C ABI, built with -buildmode=c-archive.
package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"unsafe"

	"github.com/arkade-os/compiler/engine/go/vm"
)

// arkade_execute returns a NUL-terminated JSON response the caller frees with arkade_free.
//
//export arkade_execute
func arkade_execute(input *C.char, length C.size_t) *C.char {
	return C.CString(string(vm.Execute(C.GoBytes(unsafe.Pointer(input), C.int(length)))))
}

// arkade_run_test runs one test of a test artifact; the response is freed as arkade_execute's.
//
//export arkade_run_test
func arkade_run_test(input *C.char, length C.size_t) *C.char {
	return C.CString(string(vm.RunTest(C.GoBytes(unsafe.Pointer(input), C.int(length)))))
}

//export arkade_free
func arkade_free(pointer *C.char) {
	C.free(unsafe.Pointer(pointer))
}

func main() {}
