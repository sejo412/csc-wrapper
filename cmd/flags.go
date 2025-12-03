package cmd

import (
	"os"
	"path/filepath"
)

const (
	defaultConfigFileName string = "csc-wrapper.yml"
)

var (
	configFile string
)

func defaultConfigFile() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "./" + defaultConfigFileName
	}
	return filepath.Join(home, ".config", defaultConfigFileName)
}
