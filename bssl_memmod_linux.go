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

const bsslMemoryModuleSupported = true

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

var (
	bsslCreateMemfd = bsslSyscallMemfdCreate
	bsslSealMemfd   = bsslSyscallSealMemfd
)

// bsslMemfdModule is a shared object loaded through a sealed memfd. The
// descriptor is closed as soon as dlopen has mapped the image.
type bsslMemfdModule struct {
	handle uintptr
}

// bsslLoadMemoryModule creates a sealed memfd, loads the shared object from
// /proc/self/fd, and retains the dlopen handle without extracting a file.
func bsslLoadMemoryModule(data []byte) (*bsslMemfdModule, error) {
	if len(data) == 0 {
		return nil, errors.New("empty shared library image")
	}

	flags := mfdCLOEXEC | mfdAllowSealing | mfdExec
	fd, err := bsslCreateMemfd(bsslEmbeddedMemfdName, flags)
	if errors.Is(err, syscall.EINVAL) {
		// Kernels before 6.3 reject MFD_EXEC as an unknown flag.
		fd, err = bsslCreateMemfd(bsslEmbeddedMemfdName, mfdCLOEXEC|mfdAllowSealing)
	}
	if err != nil {
		return nil, fmt.Errorf("memfd_create: %w", err)
	}

	file := os.NewFile(uintptr(fd), bsslEmbeddedMemfdName)
	if file == nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("memfd_create returned invalid fd %d", fd)
	}
	closed := false
	defer func() {
		if !closed {
			_ = file.Close()
		}
	}()

	if err := file.Truncate(int64(len(data))); err != nil {
		return nil, fmt.Errorf("size memfd: %w", err)
	}
	n, err := file.Write(data)
	if err != nil {
		return nil, fmt.Errorf("write memfd: %w", err)
	}
	if n != len(data) {
		return nil, fmt.Errorf("write memfd: short write (%d of %d bytes)", n, len(data))
	}
	if err := bsslSealMemfd(fd); err != nil {
		return nil, fmt.Errorf("seal memfd: %w", err)
	}

	path := "/proc/self/fd/" + strconv.Itoa(fd)
	handle, err := bsslOpenLibrary(path)
	if err != nil {
		return nil, fmt.Errorf("open memfd %q: %w", path, err)
	}
	if err := file.Close(); err != nil {
		bsslCloseLibrary(handle)
		return nil, fmt.Errorf("close memfd: %w", err)
	}
	closed = true
	return &bsslMemfdModule{handle: handle}, nil
}

func (m *bsslMemfdModule) bsslGetProcAddress(name string) (uintptr, error) {
	if m == nil || m.handle == 0 || name == "" {
		return 0, errors.New("invalid memfd module or empty symbol name")
	}
	return bsslLoadSymbol(m.handle, name)
}

func (m *bsslMemfdModule) bsslHandle() uintptr {
	if m == nil {
		return 0
	}
	return m.handle
}

func (m *bsslMemfdModule) bsslFree() {
	if m == nil || m.handle == 0 {
		return
	}
	bsslCloseLibrary(m.handle)
	m.handle = 0
}

func bsslSyscallMemfdCreate(name string, flags int) (int, error) {
	number, err := bsslMemfdCreateSyscall()
	if err != nil {
		return -1, err
	}
	namePtr, err := syscall.BytePtrFromString(name)
	if err != nil {
		return -1, err
	}
	fd, _, errno := syscall.Syscall(
		number,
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

func bsslMemfdCreateSyscall() (uintptr, error) {
	switch runtime.GOARCH {
	case "amd64":
		return 319, nil
	case "arm":
		return 385, nil
	case "arm64":
		return 279, nil
	default:
		return 0, fmt.Errorf("memfd_create is unsupported on Linux/%s", runtime.GOARCH)
	}
}

func bsslSyscallSealMemfd(fd int) error {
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
