package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/ssh"
)

const (
	controlSalt      = "winssh-tunnel-control-v1"
	controlInfo      = "ed25519-ssh-client-key"
	controlUser      = "winssh-control"
	controlSubsystem = "winssh-control"
	maxProtocolLine  = 1 << 20
)

type request struct {
	ID     uint64         `json:"id"`
	Op     string         `json:"op"`
	Params map[string]any `json:"params"`
}

type response struct {
	ID     uint64          `json:"id"`
	OK     bool            `json:"ok"`
	Result json.RawMessage `json:"result"`
	Error  *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return usageError()
	}
	if args[0] == "keygen" {
		fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
		tokenFile := fs.String("token-file", "", "path to a file containing the control token (bytes are used as-is)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if *tokenFile == "" {
			return errors.New("keygen requires --token-file")
		}
		token, err := os.ReadFile(*tokenFile)
		if err != nil {
			return err
		}
		signer, err := deriveSigner(token)
		if err != nil {
			return err
		}
		pub := signer.PublicKey()
		fmt.Printf("Public key: %s", ssh.MarshalAuthorizedKey(pub))
		fmt.Printf("Fingerprint: %s\n", ssh.FingerprintSHA256(pub))
		return nil
	}
	if args[0] == "serve" {
		return runServe(args[1:])
	}
	if args[0] == "rpc" {
		return runRPC(args[1:])
	}

	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	address := fs.String("address", "", "server Yggdrasil IPv6 address (system Yggdrasil routing)")
	port := fs.Int("port", 22, "control SSH port")
	tokenFile := fs.String("token-file", "", "path to a file containing the control token")
	timeout := fs.Duration("timeout", 15*time.Second, "connection timeout")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *address == "" || *tokenFile == "" {
		return fmt.Errorf("%s requires --address and --token-file", args[0])
	}
	if *port < 1 || *port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	if *timeout <= 0 || *timeout > 2*time.Minute {
		return errors.New("timeout must be greater than 0 and at most 2m")
	}
	if err := validateYggAddress(*address); err != nil {
		return err
	}
	op := args[0]
	if op != "hello" && op != "status" && op != "ports" {
		return usageError()
	}
	token, err := os.ReadFile(*tokenFile)
	if err != nil {
		return err
	}
	signer, err := deriveSigner(token)
	if err != nil {
		return err
	}
	client, err := connect(*address, *port, *timeout, signer)
	if err != nil {
		return err
	}
	defer client.Close()

	params := map[string]any{}
	if op == "hello" {
		params = map[string]any{"client": "winssh-tunnel-CLIENT/0.1", "protocol": 1}
	}
	remoteOp := op
	if op == "ports" {
		remoteOp = "ports.list"
	}
	result, err := client.call(remoteOp, params)
	if err != nil {
		return err
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, result, "", "  "); err != nil {
		return fmt.Errorf("invalid JSON response: %w", err)
	}
	fmt.Println(pretty.String())
	return nil
}

func runServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	address := fs.String("address", "", "server Yggdrasil IPv6 address (system Yggdrasil routing)")
	port := fs.Int("port", 22, "control SSH port")
	tokenFile := fs.String("token-file", "", "path to a file containing the control token")
	timeout := fs.Duration("timeout", 15*time.Second, "connection timeout")
	socks := fs.String("socks", "", "local SOCKS5 listen address (loopback only, e.g. 127.0.0.1:1080)")
	autoPorts := fs.Bool("auto-ports", false, "open all configured server ports from ports.list")
	var forwards stringList
	fs.Var(&forwards, "forward", "local-port=server-host:server-port (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *address == "" || *tokenFile == "" {
		return errors.New("serve requires --address and --token-file")
	}
	if *port < 1 || *port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	if *timeout <= 0 || *timeout > 2*time.Minute {
		return errors.New("timeout must be greater than 0 and at most 2m")
	}
	if err := validateYggAddress(*address); err != nil {
		return err
	}
	if *socks == "" && len(forwards) == 0 && !*autoPorts {
		return errors.New("serve requires at least one --forward or --socks listener")
	}
	token, err := os.ReadFile(*tokenFile)
	if err != nil {
		return err
	}
	signer, err := deriveSigner(token)
	if err != nil {
		return err
	}
	client, err := connect(*address, *port, *timeout, signer)
	if err != nil {
		return err
	}
	defer client.Close()
	if *autoPorts {
		result, err := client.call("ports.list", map[string]any{})
		if err != nil {
			return fmt.Errorf("list server ports: %w", err)
		}
		var listing struct {
			Proxies []struct {
				Name      string `json:"name"`
				LocalPort int    `json:"local_port"`
			} `json:"proxies"`
		}
		if err := json.Unmarshal(result, &listing); err != nil {
			return fmt.Errorf("decode ports.list: %w", err)
		}
		for _, proxy := range listing.Proxies {
			if proxy.LocalPort < 1 || proxy.LocalPort > 65535 {
				continue
			}
			listener, chosen, err := listenForwardPort(proxy.LocalPort)
			if err != nil {
				fmt.Fprintf(os.Stderr, "Skipping %s (port %d): %v\n", proxy.Name, proxy.LocalPort, err)
				continue
			}
			target := net.JoinHostPort("127.0.0.1", fmt.Sprint(proxy.LocalPort))
			fmt.Fprintf(os.Stderr, "Forwarding %s: 127.0.0.1:%d -> %s\n", proxy.Name, chosen, target)
			go serveForward(listener, client.client, target)
		}
	}
	for _, spec := range forwards {
		localPort, target, err := parseForwardSpec(spec)
		if err != nil {
			return err
		}
		listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(localPort)))
		if err != nil {
			return fmt.Errorf("listen for %s: %w", spec, err)
		}
		fmt.Fprintf(os.Stderr, "Forwarding 127.0.0.1:%d -> %s\n", localPort, target)
		go serveForward(listener, client.client, target)
	}
	if *socks != "" {
		if err := validateLoopbackListen(*socks); err != nil {
			return err
		}
		listener, err := net.Listen("tcp", *socks)
		if err != nil {
			return fmt.Errorf("listen for SOCKS5: %w", err)
		}
		fmt.Fprintf(os.Stderr, "SOCKS5 listening on %s (no authentication; loopback only)\n", listener.Addr())
		go serveSOCKS(listener, client.client)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintln(os.Stderr, "Connected. Press Ctrl+C to stop. Automatic reconnect is not implemented yet.")
	<-ctx.Done()
	return nil
}

type stringList []string

func (s *stringList) String() string         { return strings.Join(*s, ",") }
func (s *stringList) Set(value string) error { *s = append(*s, value); return nil }

func runRPC(args []string) error {
	if len(args) == 0 {
		return errors.New("rpc requires an operation, e.g. config.get")
	}
	op := args[0]
	if len(op) > 64 {
		return errors.New("operation name is too long")
	}
	for _, r := range op {
		if !(r >= 'a' && r <= 'z') && r != '.' {
			return errors.New("operation name may contain only lowercase letters and dots")
		}
	}
	fs := flag.NewFlagSet("rpc", flag.ContinueOnError)
	address := fs.String("address", "", "server Yggdrasil IPv6 address (system Yggdrasil routing)")
	port := fs.Int("port", 22, "control SSH port")
	tokenFile := fs.String("token-file", "", "path to a file containing the control token")
	paramsFile := fs.String("params-file", "", "file containing JSON params object")
	timeout := fs.Duration("timeout", 15*time.Second, "connection timeout")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *address == "" || *tokenFile == "" {
		return errors.New("rpc requires --address and --token-file")
	}
	if *port < 1 || *port > 65535 {
		return errors.New("port must be between 1 and 65535")
	}
	if *timeout <= 0 || *timeout > 2*time.Minute {
		return errors.New("timeout must be greater than 0 and at most 2m")
	}
	if err := validateYggAddress(*address); err != nil {
		return err
	}
	params := map[string]any{}
	if *paramsFile != "" {
		data, err := os.ReadFile(*paramsFile)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(data, &params); err != nil {
			return fmt.Errorf("parse params JSON: %w", err)
		}
		if params == nil {
			return errors.New("params JSON must be an object, not null")
		}
	}
	token, err := os.ReadFile(*tokenFile)
	if err != nil {
		return err
	}
	signer, err := deriveSigner(token)
	if err != nil {
		return err
	}
	client, err := connect(*address, *port, *timeout, signer)
	if err != nil {
		return err
	}
	defer client.Close()
	result, err := client.call(op, params)
	if err != nil {
		return err
	}
	var pretty bytes.Buffer
	if err := json.Indent(&pretty, result, "", "  "); err != nil {
		return fmt.Errorf("invalid JSON response: %w", err)
	}
	fmt.Println(pretty.String())
	return nil
}

func listenForwardPort(preferred int) (net.Listener, int, error) {
	addresses := []int{preferred}
	for port := 20000; port <= 60000; port++ {
		if port != preferred {
			addresses = append(addresses, port)
		}
	}
	var lastErr error
	for _, port := range addresses {
		listener, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprint(port)))
		if err == nil {
			return listener, port, nil
		}
		lastErr = err
	}
	return nil, 0, fmt.Errorf("no free port available: %w", lastErr)
}

func usageError() error {
	return errors.New("usage: ssh-frps-client keygen --token-file FILE | (hello|status|ports) --address YGG_IPV6 --token-file FILE [--port 22] [--timeout 15s] | serve --address YGG_IPV6 --token-file FILE [--auto-ports] [--forward LOCAL=HOST:PORT] [--socks 127.0.0.1:1080] | rpc OP --address YGG_IPV6 --token-file FILE [--params-file JSON]")
}

func deriveSigner(token []byte) (ssh.Signer, error) {
	seed := make([]byte, ed25519.SeedSize)
	if _, err := io.ReadFull(hkdf.New(sha256.New, token, []byte(controlSalt), []byte(controlInfo)), seed); err != nil {
		return nil, fmt.Errorf("derive control key: %w", err)
	}
	privateKey := ed25519.NewKeyFromSeed(seed)
	return ssh.NewSignerFromKey(privateKey)
}

func validateYggAddress(value string) error {
	ip := net.ParseIP(strings.Trim(value, "[]"))
	if ip == nil || ip.To4() != nil {
		return fmt.Errorf("%q is not an IPv6 address", value)
	}
	ip = ip.To16()
	if ip[0]&0xfe != 0x02 {
		return fmt.Errorf("%q is outside the Yggdrasil 0200::/7 range", value)
	}
	return nil
}

func connect(address string, port int, timeout time.Duration, signer ssh.Signer) (*controlClient, error) {
	knownHosts, err := knownHostsPath()
	if err != nil {
		return nil, err
	}
	callback := tofuHostKeyCallback(knownHosts)
	cfg := &ssh.ClientConfig{
		User:            controlUser,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: callback,
		Timeout:         timeout,
	}
	target := net.JoinHostPort(strings.Trim(address, "[]"), fmt.Sprint(port))
	netConn, err := net.DialTimeout("tcp", target, timeout)
	if err != nil {
		return nil, fmt.Errorf("connect to %s: %w", target, err)
	}
	_ = netConn.SetDeadline(time.Now().Add(timeout))
	conn, chans, reqs, err := ssh.NewClientConn(netConn, target, cfg)
	if err != nil {
		_ = netConn.Close()
		return nil, fmt.Errorf("SSH handshake: %w", err)
	}
	_ = netConn.SetDeadline(time.Time{})
	return &controlClient{client: ssh.NewClient(conn, chans, reqs), timeout: timeout}, nil
}

type controlClient struct {
	client  *ssh.Client
	timeout time.Duration
}

func (c *controlClient) Close() error { return c.client.Close() }

func (c *controlClient) call(op string, params map[string]any) (json.RawMessage, error) {
	timer := time.AfterFunc(c.timeout, func() { _ = c.client.Close() })
	defer timer.Stop()
	session, err := c.client.NewSession()
	if err != nil {
		return nil, fmt.Errorf("open SSH session: %w", err)
	}
	defer session.Close()
	stdin, err := session.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := session.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := session.RequestSubsystem(controlSubsystem); err != nil {
		return nil, fmt.Errorf("request %q subsystem: %w", controlSubsystem, err)
	}
	const id = 1
	if err := json.NewEncoder(stdin).Encode(request{ID: id, Op: op, Params: params}); err != nil {
		return nil, fmt.Errorf("send %s request: %w", op, err)
	}
	line, err := readLimitedLine(bufio.NewReader(stdout), maxProtocolLine)
	if err != nil {
		return nil, fmt.Errorf("read %s response: %w", op, err)
	}
	var reply response
	if err := json.Unmarshal(line, &reply); err != nil {
		return nil, fmt.Errorf("decode %s response: %w", op, err)
	}
	if reply.ID != id {
		return nil, fmt.Errorf("protocol response id %d does not match request id %d", reply.ID, id)
	}
	if !reply.OK {
		if reply.Error == nil {
			return nil, errors.New("server returned an unspecified control error")
		}
		return nil, fmt.Errorf("server %s: %s", reply.Error.Code, reply.Error.Message)
	}
	if len(reply.Result) == 0 {
		return json.RawMessage("{}"), nil
	}
	return reply.Result, nil
}

func readLimitedLine(r *bufio.Reader, limit int) ([]byte, error) {
	var result []byte
	for {
		part, err := r.ReadSlice('\n')
		if len(result)+len(part) > limit {
			return nil, fmt.Errorf("JSON line exceeds %d bytes", limit)
		}
		result = append(result, part...)
		if err == nil {
			return bytes.TrimSuffix(result, []byte{'\n'}), nil
		}
		if err != bufio.ErrBufferFull {
			return nil, err
		}
	}
}

func knownHostsPath() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "ssh-frps-client")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", fmt.Errorf("create config directory: %w", err)
	}
	return filepath.Join(dir, "known_hosts"), nil
}

func tofuHostKeyCallback(file string) ssh.HostKeyCallback {
	return func(hostname string, _ net.Addr, key ssh.PublicKey) error {
		data, err := os.ReadFile(file)
		if err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				fields := strings.Fields(line)
				if len(fields) != 2 || fields[0] != hostname {
					continue
				}
				oldKey, _, _, _, parseErr := ssh.ParseAuthorizedKey([]byte(key.Type() + " " + fields[1]))
				if parseErr == nil && bytes.Equal(oldKey.Marshal(), key.Marshal()) {
					return nil
				}
				return fmt.Errorf("SSH host key changed for %s; refusing connection (new fingerprint %s)", hostname, ssh.FingerprintSHA256(key))
			}
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("read known hosts: %w", err)
		}
		info, statErr := os.Stdin.Stat()
		if statErr != nil || info.Mode()&os.ModeCharDevice == 0 {
			return fmt.Errorf("no pinned SSH host key for %s; connect interactively once to trust fingerprint %s", hostname, ssh.FingerprintSHA256(key))
		}
		fmt.Fprintf(os.Stderr, "First connection to %s. SSH host key fingerprint: %s\nTrust this key? Type 'yes': ", hostname, ssh.FingerprintSHA256(key))
		answer, readErr := bufio.NewReader(os.Stdin).ReadString('\n')
		if readErr != nil || strings.TrimSpace(answer) != "yes" {
			return fmt.Errorf("SSH host key for %s was not trusted", hostname)
		}
		if err := os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			return err
		}
		f, err := os.OpenFile(file, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = fmt.Fprintf(f, "%s %s\n", hostname, base64.StdEncoding.EncodeToString(key.Marshal()))
		if err != nil {
			return err
		}
		return nil
	}
}

func deriveRawSeed(token []byte) [ed25519.SeedSize]byte {
	// Exposed internally for tests without ever formatting or logging token data.
	var seed [ed25519.SeedSize]byte
	_, _ = io.ReadFull(hkdf.New(sha256.New, token, []byte(controlSalt), []byte(controlInfo)), seed[:])
	return seed
}

func seedHex(token []byte) string { seed := deriveRawSeed(token); return hex.EncodeToString(seed[:]) }
