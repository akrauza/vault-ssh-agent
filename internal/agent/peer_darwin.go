package agent

import (
	"net"

	"golang.org/x/sys/unix"
)

// peerProcess identifies the local program on the other end of conn, or
// returns 0 if it can't.
func peerProcess(conn net.Conn) (pid int, name string) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, ""
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, ""
	}
	raw.Control(func(fd uintptr) {
		pid, _ = unix.GetsockoptInt(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERPID)
	})
	if pid == 0 {
		return 0, ""
	}
	if info, err := unix.SysctlKinfoProc("kern.proc.pid", pid); err == nil {
		name = unix.ByteSliceToString(info.Proc.P_comm[:])
	}
	return pid, name
}
