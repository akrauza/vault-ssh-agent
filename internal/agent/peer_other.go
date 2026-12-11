//go:build !darwin && !linux

package agent

import "net"

func peerProcess(net.Conn) (int, string) { return 0, "" }
