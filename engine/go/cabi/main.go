// Package main exports the Arkade VM through a C ABI, built with -buildmode=c-archive.
package main

/*
#include <stdint.h>
#include <stdlib.h>
*/
import "C"

import (
	"unsafe"

	"github.com/arkade-os/compiler/engine/go/vm"
)

// arkade_load instantiates a script and returns a NUL-terminated JSON response the caller frees
// with arkade_free.
//
//export arkade_load
func arkade_load(input *C.char, length C.size_t) *C.char {
	return C.CString(string(vm.Load(C.GoBytes(unsafe.Pointer(input), C.int(length)))))
}

// arkade_run runs a loaded script with a witness; the response is freed as arkade_load's.
//
//export arkade_run
func arkade_run(handle C.uint64_t, input *C.char, length C.size_t) *C.char {
	return C.CString(string(vm.Run(uint64(handle), C.GoBytes(unsafe.Pointer(input), C.int(length)))))
}

//export arkade_unload
func arkade_unload(handle C.uint64_t) {
	vm.Unload(uint64(handle))
}

//export arkade_free
func arkade_free(pointer *C.char) {
	C.free(unsafe.Pointer(pointer))
}

func main() {}
