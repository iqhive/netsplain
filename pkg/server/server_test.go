package server

import (
	"testing"
)

func TestServerStartStop(t *testing.T) {
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("Failed to start server: %v", err)
	}
	if err := s.Stop(); err != nil {
		t.Fatalf("Failed to stop server: %v", err)
	}
}

func TestServerDoubleStart(t *testing.T) {
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Start(); err != nil {
		t.Fatalf("Failed to start server: %v", err)
	}
	defer func() {
		if err := s.Stop(); err != nil {
			t.Errorf("Failed to stop server: %v", err)
		}
	}()
	if err := s.Start(); err == nil {
		t.Error("Expected error on double start")
	}
}

func TestServerStopWithoutStart(t *testing.T) {
	s := NewServer("127.0.0.1", 0, 0, 0, 0, false, false, "", "")
	if err := s.Stop(); err != nil {
		t.Fatalf("Stop should not error if server not running: %v", err)
	}
}
