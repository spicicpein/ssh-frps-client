package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

func parseForwardSpec(spec string) (int, string, error) {
	left, target, ok := strings.Cut(spec, "=")
	if !ok || target == "" {
		return 0, "", fmt.Errorf("forward must be local-port=server-host:server-port: %q", spec)
	}
	local, err := strconv.Atoi(left)
	if err != nil || local < 1 || local > 65535 {
		return 0, "", fmt.Errorf("invalid local port in forward %q", spec)
	}
	host, portText, err := net.SplitHostPort(target)
	if err != nil || host == "" {
		return 0, "", fmt.Errorf("invalid server target in forward %q (use host:port; bracket IPv6 addresses)", spec)
	}
	remote, err := strconv.Atoi(portText)
	if err != nil || remote < 1 || remote > 65535 {
		return 0, "", fmt.Errorf("invalid server port in forward %q", spec)
	}
	return local, net.JoinHostPort(host, portText), nil
}

func validateLoopbackListen(addr string) error {
	host, portText, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		return errors.New("SOCKS5 must bind to a loopback IP address (127.0.0.1 or ::1)")
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("invalid SOCKS5 port %q", portText)
	}
	return nil
}

func serveForward(listener net.Listener, sshClient *ssh.Client, target string) {
	defer listener.Close()
	for {
		local, err := listener.Accept()
		if err != nil {
			return
		}
		go proxyConn(local, sshClient, target)
	}
}

func proxyConn(local net.Conn, sshClient *ssh.Client, target string) {
	defer local.Close()
	remote, err := sshClient.Dial("tcp", target)
	if err != nil {
		return
	}
	defer remote.Close()
	copyBoth(local, remote)
}

func copyBoth(a, b net.Conn) {
	finished := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(b, a); halfCloseWrite(b); finished <- struct{}{} }()
	go func() { _, _ = io.Copy(a, b); halfCloseWrite(a); finished <- struct{}{} }()
	<-finished
	<-finished
}

func halfCloseWrite(conn net.Conn) {
	if c, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = c.CloseWrite()
	}
}

func serveSOCKS(listener net.Listener, sshClient *ssh.Client) {
	defer listener.Close()
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go handleSOCKS(conn, sshClient)
	}
}

func handleSOCKS(client net.Conn, sshClient *ssh.Client) {
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(30 * time.Second))
	var greeting [2]byte
	if _, err := io.ReadFull(client, greeting[:]); err != nil || greeting[0] != 5 || greeting[1] == 0 {
		return
	}
	methods := make([]byte, int(greeting[1]))
	if _, err := io.ReadFull(client, methods); err != nil {
		return
	}
	noAuth := false
	for _, method := range methods {
		if method == 0 {
			noAuth = true
		}
	}
	if !noAuth {
		_, _ = client.Write([]byte{5, 0xff})
		return
	}
	if _, err := client.Write([]byte{5, 0}); err != nil {
		return
	}

	var head [4]byte
	if _, err := io.ReadFull(client, head[:]); err != nil {
		return
	}
	if head[0] != 5 {
		return
	}
	if head[1] != 1 {
		socksReply(client, 7)
		return
	}
	if head[2] != 0 {
		socksReply(client, 1)
		return
	}
	var host string
	switch head[3] {
	case 1:
		var addr [4]byte
		if _, err := io.ReadFull(client, addr[:]); err != nil {
			return
		}
		host = net.IP(addr[:]).String()
	case 4:
		var addr [16]byte
		if _, err := io.ReadFull(client, addr[:]); err != nil {
			return
		}
		host = net.IP(addr[:]).String()
	case 3:
		var length [1]byte
		if _, err := io.ReadFull(client, length[:]); err != nil || length[0] == 0 {
			socksReply(client, 8)
			return
		}
		name := make([]byte, int(length[0]))
		if _, err := io.ReadFull(client, name); err != nil {
			return
		}
		host = string(name)
	default:
		socksReply(client, 8)
		return
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(client, portBytes[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBytes[:])
	if port == 0 {
		socksReply(client, 1)
		return
	}
	_ = client.SetDeadline(time.Time{})
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	remote, err := sshClient.Dial("tcp", target)
	if err != nil {
		socksReply(client, classifySOCKSError(err))
		return
	}
	defer remote.Close()
	if _, err := client.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	copyBoth(client, remote)
}

func classifySOCKSError(err error) byte {
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return 4
	}
	return 5
}

func socksReply(w io.Writer, code byte) {
	_, _ = w.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
}
