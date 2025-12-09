package utils

import "testing"

func TestToUpper(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"lowercase", "hello", "HELLO"},
		{"mixed", "HeLLo", "HELLO"},
		{"empty", "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := ToUpper(tt.input)
			if result != tt.expected {
				t.Errorf("ToUpper(%q) = %q, want %q", tt.input, result, tt.expected)
			}
		})
	}
}
