//go:build windows

package pcap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGenerateAutoFilter(t *testing.T) {
	tests := []struct {
		name         string
		tcpPort      int
		udpPort      int
		quicPort     int
		serverAddr   string
		enabledTests []string
		expected     string
	}{
		{
			name:         "TCP only",
			tcpPort:      5001,
			udpPort:      0,
			quicPort:     0,
			serverAddr:   "",
			enabledTests: []string{"tcp"},
			expected:     "tcp port 5001",
		},
		{
			name:         "UDP only",
			tcpPort:      0,
			udpPort:      5002,
			quicPort:     0,
			serverAddr:   "",
			enabledTests: []string{"udp"},
			expected:     "udp port 5002",
		},
		{
			name:         "QUIC only",
			tcpPort:      0,
			udpPort:      0,
			quicPort:     5003,
			serverAddr:   "",
			enabledTests: []string{"quic"},
			expected:     "udp port 5003",
		},
		{
			name:         "TCP and UDP",
			tcpPort:      5001,
			udpPort:      5002,
			quicPort:     0,
			serverAddr:   "",
			enabledTests: []string{"tcp", "udp"},
			expected:     "tcp port 5001 or udp port 5002",
		},
		{
			name:         "With server address",
			tcpPort:      5001,
			udpPort:      0,
			quicPort:     0,
			serverAddr:   "192.168.1.1",
			enabledTests: []string{"tcp"},
			expected:     "(tcp port 5001) and (host 192.168.1.1)",
		},
		{
			name:         "No enabled tests",
			tcpPort:      0,
			udpPort:      0,
			quicPort:     0,
			serverAddr:   "",
			enabledTests: []string{},
			expected:     "tcp or udp",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := GenerateAutoFilter(tt.tcpPort, tt.udpPort, tt.quicPort, tt.serverAddr, tt.enabledTests)
			if result != tt.expected {
				t.Errorf("GenerateAutoFilter() = %v, expected %v", result, tt.expected)
			}
		})
	}
}

func TestDefaultConfig(t *testing.T) {
	config := CaptureConfig{
		OutputFile: "C:\\temp\\test_default.pcap",
	}

	pc, err := NewPacketCapture(config)
	if err != nil {
		t.Fatalf("Failed to create PacketCapture: %v", err)
	}

	if pc.config.RingBufferSize != 10000 {
		t.Errorf("Expected default RingBufferSize 10000, got %d", pc.config.RingBufferSize)
	}

	expectedMaxSize := int64(100 * 1024 * 1024)
	if pc.config.MaxFileSize != expectedMaxSize {
		t.Errorf("Expected default MaxFileSize %d, got %d", expectedMaxSize, pc.config.MaxFileSize)
	}
}

func TestVolumeRoom(t *testing.T) {
	dir := t.TempDir()
	for _, path := range []string{dir, dir + `\`, filepath.VolumeName(dir)} {
		if free, usable, known := volumeRoom(path); !known || usable[inBytes] <= 0 || usable[inBytes] > free || usable[inFiles] != anyFiles {
			t.Errorf("%s: %d bytes are free, and %d of them and %d files are for us (known %v)", path, free, usable[inBytes], usable[inFiles], known)
		}
	}
	if _, _, known := volumeRoom(dir + `\none`); known {
		t.Error("there is room where nothing is")
	}
}

// A capture is on a network drive when its file is, whatever the path to it says.
func TestNetworkDrive(t *testing.T) {
	check := func(dir string, want bool) {
		t.Helper()
		f, err := os.Create(filepath.Join(dir, "segment"))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if got := isRemote(f); got != want {
			t.Errorf("%s is on a network drive: %v, want %v", f.Name(), got, want)
		}
	}
	dir := t.TempDir()
	check(dir, false)
	link := filepath.Join(t.TempDir(), "link")
	err := os.Symlink(dir, link) // only some users can make one
	if err == nil {
		_, err = os.Stat(link) // and Wine does not follow it
	}
	if err != nil {
		t.Skipf("no links here: %v", err)
	}
	check(link, false)
	share := `\\localhost\` + strings.Replace(dir, ":", "$", 1)
	if _, err := os.Stat(share); err != nil {
		t.Skipf("only an administrator can use the share: %v", err)
	}
	if _, _, known := volumeRoom(share); !known {
		t.Errorf("%s: the room is not known", share)
	}
	check(share, true)
	remote := filepath.Join(t.TempDir(), "remote")
	if err := os.Symlink(share, remote); err != nil {
		t.Fatal(err)
	}
	check(remote, true)
}
