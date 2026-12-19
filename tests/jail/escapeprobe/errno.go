package main

import "strconv"

// The Linux errno values the probe expects or names, written out so the
// report code and its tests build on the Mac too, where the syscall
// package has other values.
const (
	ePERM      = 1
	eNOENT     = 2
	eBADF      = 9
	eAGAIN     = 11
	eACCES     = 13
	eBUSY      = 16
	eINVAL     = 22
	eNOTTY     = 25
	eTXTBSY    = 26
	eFBIG      = 27
	eNOSPC     = 28
	eNOSYS     = 38
	eOPNOTSUPP = 95
	eDQUOT     = 122
)

var errnoNames = map[uintptr]string{
	ePERM:      "EPERM",
	eNOENT:     "ENOENT",
	3:          "ESRCH",
	4:          "EINTR",
	5:          "EIO",
	6:          "ENXIO",
	7:          "E2BIG",
	eBADF:      "EBADF",
	10:         "ECHILD",
	eAGAIN:     "EAGAIN",
	12:         "ENOMEM",
	eACCES:     "EACCES",
	14:         "EFAULT",
	eBUSY:      "EBUSY",
	17:         "EEXIST",
	18:         "EXDEV",
	19:         "ENODEV",
	20:         "ENOTDIR",
	21:         "EISDIR",
	eINVAL:     "EINVAL",
	23:         "ENFILE",
	24:         "EMFILE",
	eNOTTY:     "ENOTTY",
	eTXTBSY:    "ETXTBSY",
	eFBIG:      "EFBIG",
	eNOSPC:     "ENOSPC",
	30:         "EROFS",
	32:         "EPIPE",
	34:         "ERANGE",
	eNOSYS:     "ENOSYS",
	39:         "ENOTEMPTY",
	40:         "ELOOP",
	61:         "ENODATA",
	75:         "EOVERFLOW",
	eOPNOTSUPP: "EOPNOTSUPP",
	eDQUOT:     "EDQUOT",
	126:        "ENOKEY",
}

// errName names a Linux errno, "works" for 0, and "errno N" for one not in
// the table.
func errName(e uintptr) string {
	if e == 0 {
		return "works"
	}
	if n, ok := errnoNames[e]; ok {
		return n
	}
	return "errno " + strconv.FormatUint(uint64(e), 10)
}
