//go:build linux && (amd64 || arm64 || (arm && arm.7))

package chrometls

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"syscall"
	"unsafe"
)

const (
	mfdCLOEXEC            = 0x0001
	mfdAllowSealing       = 0x0002
	mfdExec               = 0x0010
	fAddSeals             = 0x0409
	fSealSeal             = 0x0001
	fSealShrink           = 0x0002
	fSealGrow             = 0x0004
	fSealWrite            = 0x0008
	bsslEmbeddedMemfdName = "chrometls"
)

var bsslCreateMemfd = bsslSyscallMemfdCreate

func bsslEmbeddedLibraryCandidates() []bsslLibraryCandidate {
	candidates := []bsslLibraryCandidate{
		{
			key:     "embedded:memfd",
			prepare: bsslPrepareEmbeddedMemfd,
		},
	}
	return append(candidates, bsslEmbeddedLibraryFileCandidates()...)
}

func bsslPrepareEmbeddedMemfd() (bsslPreparedLibrary, error) {
	library, _, err := bsslEmbeddedLibraryData()
	if err != nil {
		return bsslPreparedLibrary{}, err
	}
	if len(library) == 0 {
		return bsslPreparedLibrary{}, errors.New("embedded library is empty")
	}

	flags := mfdCLOEXEC | mfdAllowSealing | mfdExec
	fd, err := bsslCreateMemfd(bsslEmbeddedMemfdName, flags)
	if errors.Is(err, syscall.EINVAL) {
		// Kernels before 6.3 reject MFD_EXEC as an unknown flag.
		fd, err = bsslCreateMemfd(bsslEmbeddedMemfdName, mfdCLOEXEC|mfdAllowSealing)
	}
	if err != nil {
		return bsslPreparedLibrary{}, fmt.Errorf("memfd_create: %w", err)
	}

	file := os.NewFile(uintptr(fd), bsslEmbeddedMemfdName)
	if file == nil {
		_ = syscall.Close(fd)
		return bsslPreparedLibrary{}, fmt.Errorf("memfd_create returned invalid fd %d", fd)
	}
	ok := false
	defer func() {
		if !ok {
			_ = file.Close()
		}
	}()

	if err := file.Truncate(int64(len(library))); err != nil {
		return bsslPreparedLibrary{}, fmt.Errorf("size memfd: %w", err)
	}
	n, err := file.Write(library)
	if err != nil {
		return bsslPreparedLibrary{}, fmt.Errorf("write memfd: %w", err)
	}
	if n != len(library) {
		return bsslPreparedLibrary{}, fmt.Errorf("write memfd: short write (%d of %d bytes)", n, len(library))
	}
	if err := bsslSealMemfd(fd); err != nil {
		return bsslPreparedLibrary{}, fmt.Errorf("seal memfd: %w", err)
	}

	ok = true
	path := "/proc/self/fd/" + strconv.Itoa(fd)
	prepared := bsslPreparedLibraryPath(path)
	return bsslPreparedLibrary{
		path: path,
		open: prepared.open,
		close: func() {
			_ = file.Close()
		},
	}, nil
}

func bsslSyscallMemfdCreate(name string, flags int) (int, error) {
	namePtr, err := syscall.BytePtrFromString(name)
	if err != nil {
		return -1, err
	}
	fd, _, errno := syscall.Syscall(
		bsslLinuxMemfdCreateSyscall,
		uintptr(unsafe.Pointer(namePtr)),
		uintptr(flags),
		0,
	)
	runtime.KeepAlive(namePtr)
	if errno != 0 {
		return -1, errno
	}
	return int(fd), nil
}

func bsslSealMemfd(fd int) error {
	seals := uintptr(fSealSeal | fSealShrink | fSealGrow | fSealWrite)
	_, _, errno := syscall.Syscall(
		syscall.SYS_FCNTL,
		uintptr(fd),
		fAddSeals,
		seals,
	)
	if errno != 0 {
		return errno
	}
	return nil
}
