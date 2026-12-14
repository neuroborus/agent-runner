// Linux scratch retirement transport. The Node owner holds source and
// destination directory descriptors and verifies the inode after each move.
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

const (
	attemptParent   = 3
	attemptRoot     = 4
	retirement      = 5
	renameNoReplace = 1
)

type request struct {
	Root   bool
	Parent []string
	Name   string
	Device string
	Inode  string
}

func component(name string) bool {
	return name != "" && name != "." && name != ".." && !strings.ContainsAny(name, "/\x00")
}

func move(req request) syscall.Errno {
	if !component(req.Name) || (req.Root && (len(req.Parent) != 0 || req.Name != os.Args[1])) {
		return syscall.EINVAL
	}
	parent := attemptRoot
	if req.Root {
		parent = attemptParent
	}
	start := parent
	defer func() {
		if parent != start {
			syscall.Close(parent)
		}
	}()
	for _, name := range req.Parent {
		if !component(name) {
			return syscall.EINVAL
		}
		next, err := syscall.Openat(parent, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
		if err != nil {
			return syscall.EINVAL
		}
		if parent != start {
			syscall.Close(parent)
		}
		parent = next
	}
	var stat syscall.Stat_t
	if syscall.Fstat(parent, &stat) != nil ||
		strconv.FormatUint(uint64(stat.Dev), 10) != req.Device ||
		strconv.FormatUint(uint64(stat.Ino), 10) != req.Inode {
		return syscall.ESTALE
	}
	// Linux system call numbers for the Codex CLI's Linux architectures.
	var renameat2 uintptr
	switch runtime.GOARCH {
	case "amd64":
		renameat2 = 316
	case "arm64":
		renameat2 = 276
	default:
		return syscall.ENOSYS
	}
	source, _ := syscall.BytePtrFromString(req.Name)
	destination, _ := syscall.BytePtrFromString("entry")
	_, _, errno := syscall.Syscall6(renameat2, uintptr(parent),
		uintptr(unsafe.Pointer(source)), retirement,
		uintptr(unsafe.Pointer(destination)), renameNoReplace, 0)
	return errno
}

func main() {
	if len(os.Args) != 2 || !component(os.Args[1]) {
		os.Exit(2)
	}
	input := bufio.NewScanner(os.Stdin)
	for input.Scan() {
		var req request
		if json.Unmarshal(input.Bytes(), &req) != nil {
			os.Exit(2)
		}
		if _, err := fmt.Println(int(move(req))); err != nil {
			os.Exit(2)
		}
	}
	if input.Err() != nil {
		os.Exit(2)
	}
}
