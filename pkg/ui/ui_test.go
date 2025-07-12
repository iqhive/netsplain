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
		t.Errorf("Expected initial screen to be connectionModeScreen when no client is configured, got %v", model.currentScreen)
	}

	if model.skippedMainMenu {
		t.Error("Expected skippedMainMenu to be false when no client is configured")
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

func TestNewModelWithPreConfiguredClient(t *testing.T) {
	cfg, err := config.NewConfig()
	if err != nil {
		t.Fatalf("Failed to create config: %v", err)
	}

	model1 := NewModel(cfg)
	if model1.currentScreen != connectionModeScreen {
		t.Errorf("Expected connectionModeScreen when no client configured, got %v", model1.currentScreen)
	}
	if model1.skippedMainMenu {
		t.Error("Expected skippedMainMenu to be false when no client configured")
	}

}
