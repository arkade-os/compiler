//go:build wasip1

// Package main exports the Arkade VM to a WASI host, built with GOOS=wasip1 -buildmode=c-shared.
// The host writes a request into a buffer from arkade_alloc, calls arkade_execute, and reads the
// response at the returned pointer (high 32 bits) and length (low 32 bits).
package main

import (
	"unsafe"

	"github.com/arkade-os/compiler/engine/go/vm"
)

// buffers keeps allocations reachable until the host frees them.
var buffers = map[uintptr][]byte{}

func keep(buffer []byte) uint32 {
	if len(buffer) == 0 {
		buffer = make([]byte, 1)
	}
	pointer := uintptr(unsafe.Pointer(&buffer[0]))
	buffers[pointer] = buffer
	return uint32(pointer)
}

//go:wasmexport arkade_alloc
func arkade_alloc(size uint32) uint32 {
	return keep(make([]byte, size))
}

//go:wasmexport arkade_free
func arkade_free(pointer uint32) {
	delete(buffers, uintptr(pointer))
}

//go:wasmexport arkade_execute
func arkade_execute(pointer, length uint32) uint64 {
	output := vm.Execute(buffers[uintptr(pointer)][:length])
	return uint64(keep(output))<<32 | uint64(len(output))
}

//go:wasmexport arkade_load
func arkade_load(pointer, length uint32) uint64 {
	output := vm.Load(buffers[uintptr(pointer)][:length])
	return uint64(keep(output))<<32 | uint64(len(output))
}

//go:wasmexport arkade_run
func arkade_run(handle uint64, pointer, length uint32) uint64 {
	output := vm.Run(handle, buffers[uintptr(pointer)][:length])
	return uint64(keep(output))<<32 | uint64(len(output))
}

//go:wasmexport arkade_unload
func arkade_unload(handle uint64) {
	vm.Unload(handle)
}

func main() {}
