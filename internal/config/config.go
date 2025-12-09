package config

// Config holds application configuration
type Config struct {
	Port     int
	LogLevel string
}

// NewConfig creates a new configuration with default values
func NewConfig() *Config {
	return &Config{
		Port:     8080,
		LogLevel: "info",
	}
}
