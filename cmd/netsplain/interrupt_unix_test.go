//go:build !windows

package main

import (
	"bufio"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/iqhive/netsplain/pkg/server"
)

// Pressing Ctrl-C again, or a SIGTERM, has to end a run whose server has
// gone silent. The second signal used to be swallowed, and only SIGKILL
// ended the process.
func TestSignalsEndARunThatHangs(t *testing.T) {
	for _, tt := range []struct {
		name    string
		signals []os.Signal
		output  []string
	}{
		{"Ctrl-C twice", []os.Signal{os.Interrupt, os.Interrupt}, []string{"Press Ctrl-C again to stop it now", "Stopping the current test"}},
		{"SIGTERM", []os.Signal{syscall.SIGTERM}, []string{"Stopping the current test"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			port, began := startSilentTCPServer(t)
			p := startNetsplain(t, "--client", "127.0.0.1:"+strconv.Itoa(port),
				"--tcp", "--duration", "60", "--one-way", "--use-tcp-fast-open=false", "--pcap-auto=false")

			select {
			case <-began:
			case err := <-p.exited:
				t.Fatalf("netsplain ended before its test began: %v\n%s", err, &p.out)
			case <-time.After(20 * time.Second):
				t.Fatalf("the test never began\n%s", &p.out)
			}
			for i, s := range tt.signals {
				if i > 0 {
					select {
					case err := <-p.exited:
						t.Fatalf("the first signal ended the run (%v); it lets the test finish\n%s", err, &p.out)
					case <-time.After(500 * time.Millisecond):
					}
				}
				if err := p.Process.Signal(s); err != nil {
					t.Fatal(err)
				}
			}
			if got := p.exitStatus(t, 5*time.Second); got != 130 {
				t.Errorf("exit status %d 5s after %v (-1: still running), want 130", got, tt.signals)
			}
			for _, want := range tt.output {
				if !strings.Contains(p.out.String(), want) {
					t.Errorf("no %q in the output", want)
				}
			}
			if t.Failed() {
				t.Logf("output:\n%s", &p.out)
			}
		})
	}
}

// The first Ctrl-C lets the running test finish and starts no other, which
// goes for the sizes of --all-test-sizes as well: at a duration of an hour,
// the two left are hours more.
func TestFirstCtrlCStartsNoFurtherSize(t *testing.T) {
	s := server.NewServer("127.0.0.1", 0, 0, 0, 0, false, true, "", "")
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Stop() })
	ports := []string{"--client", "127.0.0.1", "--tcp-port", strconv.Itoa(s.GetTCPPort()), "--tls-port", strconv.Itoa(s.GetTLSPort()),
		"--udp-port", strconv.Itoa(s.GetUDPPort()), "--quic-port", strconv.Itoa(s.GetQUICPort())}
	for flag, name := range map[string]string{
		"--tcp":          "TCP",
		"--tcp-fastopen": "TCP Fast Open",
		"--tls-fastopen": "TLS Fast Open",
		"--udp":          "UDP",
		"--quic":         "QUIC",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := startNetsplain(t, append(ports, flag, "--all-test-sizes", "--duration", "2", "--one-way", "--udp-bandwidth", "10", "--pcap-auto=false")...)
			for deadline := time.Now().Add(20 * time.Second); !strings.Contains(p.out.String(), "Running "+name+" tests"); time.Sleep(20 * time.Millisecond) {
				if time.Now().After(deadline) {
					t.Fatalf("the %s tests never began\n%s", name, &p.out)
				}
			}
			time.Sleep(300 * time.Millisecond)
			if err := p.Process.Signal(os.Interrupt); err != nil {
				t.Fatal(err)
			}
			if got := p.exitStatus(t, 20*time.Second); got != 130 {
				t.Errorf("exit status %d (-1: still running), want 130", got)
			}
			out := p.out.String()
			if !strings.Contains(out, "Small "+name+" test completed") {
				t.Errorf("the running test did not get to finish")
			}
			for _, size := range []string{"Medium", "Large"} {
				if strings.Contains(out, size+" "+name+" test") {
					t.Errorf("the %s test was started after Ctrl-C", size)
				}
			}
			if t.Failed() {
				t.Logf("output:\n%s", out)
			}
		})
	}
}

// startSilentTCPServer accepts tests, reads what they send and never
// answers. The channel is closed once a test sends data.
func startSilentTCPServer(t *testing.T) (port int, began <-chan struct{}) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	data, ended := make(chan struct{}), make(chan struct{})
	t.Cleanup(func() { l.Close(); close(ended) })
	var once sync.Once
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				r := bufio.NewReader(conn)
				if _, err := r.ReadBytes('\n'); err != nil {
					return
				}
				_, _ = io.WriteString(conn, `{"status":"ready"}`+"\n")
				if _, err := io.CopyN(io.Discard, r, 1<<20); err == nil {
					once.Do(func() { close(data) })
				}
				_, _ = io.Copy(io.Discard, r)
				<-ended // no result, and no end of the connection either
			}()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port, data
}
