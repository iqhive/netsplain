package api

import (
	"context"
	"testing"
)

func TestStartStopServer(t *testing.T) {
	a := NewAPI()
	err := a.StartServer(context.Background(), "127.0.0.1", 0, false, false, "", "")
	if err != nil {
		t.Fatalf("Failed to start API server: %v", err)
	}
	err = a.StopServer()
	if err != nil {
		t.Fatalf("Failed to stop API server: %v", err)
	}
}

func TestDoubleStartServer(t *testing.T) {
	a := NewAPI()
	err := a.StartServer(context.Background(), "127.0.0.1", 0, false, false, "", "")
	if err != nil {
		t.Fatalf("Failed to start API server: %v", err)
	}
	defer func() {
		if err := a.StopServer(); err != nil {
			t.Errorf("Failed to stop API server: %v", err)
		}
	}()
	if err := a.StartServer(context.Background(), "127.0.0.1", 0, false, false, "", ""); err == nil {
		t.Error("Expected error on double start")
	}
}

func TestStopServerWithoutStart(t *testing.T) {
	a := NewAPI()
	if err := a.StopServer(); err == nil {
		t.Error("Expected error when stopping server that was never started")
	}
}
