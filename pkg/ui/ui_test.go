package ui

import (
	"testing"

	"github.com/iqhive/netsplain/pkg/config"
)

func TestRunInteractiveUI(t *testing.T) {
	cfg, err := config.NewConfig()
	if err != nil {
		t.Fatalf("Failed to create config: %v", err)
	}

	model := NewModel(cfg)

	if model.currentScreen != connectionModeScreen {
		t.Errorf("Expected initial screen to be connectionModeScreen, got %v", model.currentScreen)
	}

	if model.cfg == nil {
		t.Error("Model config should not be nil")
	}
}

func TestModelInit(t *testing.T) {
	cfg, err := config.NewConfig()
	if err != nil {
		t.Fatalf("Failed to create config: %v", err)
	}

	model := NewModel(cfg)
	cmd := model.Init()

	_ = cmd
}
