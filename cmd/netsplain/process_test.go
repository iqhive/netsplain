package main

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/server"
)

// mainArgsEnv makes this test binary the netsplain command, run with the
// arguments the variable holds, one per line.
const mainArgsEnv = "NETSPLAIN_TEST_MAIN_ARGS"

func TestMain(m *testing.M) {
	if args := os.Getenv(mainArgsEnv); args != "" {
		os.Args = append([]string{"netsplain"}, strings.Split(args, "\n")...)
		main()
		os.Exit(0)
	}
	os.Exit(m.Run())
}

// process is a running netsplain command.
type process struct {
	*exec.Cmd
	out    syncBuffer
	exited chan error
}

func startNetsplain(t *testing.T, args ...string) *process {
	t.Helper()
	return startNetsplainTo(t, nil, args...)
}

// startNetsplainTo is startNetsplain with the standard output going to
// stdout instead of the process's out, unless it is nil.
func startNetsplainTo(t *testing.T, stdout *os.File, args ...string) *process {
	t.Helper()
	p := &process{Cmd: exec.Command(os.Args[0]), exited: make(chan error, 1)}
	p.Env = append(os.Environ(), mainArgsEnv+"="+strings.Join(args, "\n"))
	p.Stdout, p.Stderr = &p.out, &p.out
	if stdout != nil {
		p.Stdout = stdout
	}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { p.exited <- p.Wait() }()
	t.Cleanup(func() { _ = p.Process.Kill() })
	return p
}

// exitStatus waits for the command to end. It returns -1 if it is still
// running after within.
func (p *process) exitStatus(t *testing.T, within time.Duration) int {
	t.Helper()
	select {
	case err := <-p.exited:
		if err == nil {
			return 0
		}
		exit, ok := errors.AsType[*exec.ExitError](err)
		if !ok {
			t.Fatal(err)
		}
		return exit.ExitCode()
	case <-time.After(within):
	}
	return -1
}

type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// freePorts are n ports that nothing listens on.
func freePorts(t *testing.T, n int) []string {
	t.Helper()
	var ports []string
	for range n {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		ports = append(ports, strconv.Itoa(l.Addr().(*net.TCPAddr).Port))
	}
	return ports
}

// A server asked for an API it cannot serve must not run on without it, as
// if all were well.
func TestServerEndsWhenTheAPIAddressIsTaken(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	ports := freePorts(t, 3)
	p := startNetsplain(t, "--server", "--server-address", "127.0.0.1", "--tcp-port", ports[0], "--udp-port", ports[1], "--quic-port", ports[2],
		"--tls-listener=false", "--pcap-auto=false", "--api-key", "test-key", "--api-address", taken.Addr().String())
	if got := p.exitStatus(t, 10*time.Second); got != 1 {
		t.Errorf("exit status %d (-1: still running), want 1\n%s", got, &p.out)
	}
	if out := p.out.String(); !strings.Contains(out, "Failed to start API server") || !strings.Contains(out, taken.Addr().String()) {
		t.Errorf("the output does not say that %s is taken:\n%s", taken.Addr(), out)
	}
}

// Results that could not be exported must show in the exit status, for the
// script that goes on to read them.
func TestFailedExportChangesTheExitStatus(t *testing.T) {
	s := server.NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Stop() }()
	dir := t.TempDir()
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name, path string
		want       int
	}{
		{"exported", filepath.Join(dir, "results.json"), 0},
		{"below a file", filepath.Join(file, "results.json"), 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := startNetsplain(t, "--client", net.JoinHostPort("127.0.0.1", strconv.Itoa(s.GetTCPPort())), "--tcp", "--duration", "1", "--one-way",
				"--use-tcp-fast-open=false", "--pcap-auto=false", "--export-results", tt.path)
			if got := p.exitStatus(t, 30*time.Second); got != tt.want {
				t.Errorf("exit status %d, want %d\n%s", got, tt.want, &p.out)
			}
			_, err := os.Stat(tt.path)
			if (err == nil) != (tt.want == 0) {
				t.Errorf("export file: %v", err)
			}
		})
	}
}

// Nor may --json pass for delivered when the disk its output goes to is
// full.
func TestLostJSONOutputChangesTheExitStatus(t *testing.T) {
	full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Skipf("nothing here behaves like a full disk: %v", err)
	}
	defer full.Close()
	s := server.NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Stop() }()
	p := startNetsplainTo(t, full, "--client", net.JoinHostPort("127.0.0.1", strconv.Itoa(s.GetTCPPort())), "--tcp", "--duration", "1", "--one-way",
		"--use-tcp-fast-open=false", "--pcap-auto=false", "--json")
	if got := p.exitStatus(t, 30*time.Second); got != 1 {
		t.Errorf("exit status %d, want 1\n%s", got, &p.out)
	}
	if out := p.out.String(); !strings.Contains(out, "Failed to write the JSON output") {
		t.Errorf("the log does not say what went wrong:\n%s", out)
	}
}
