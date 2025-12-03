package cmd

import (
	"os"
	"path/filepath"
)

const (
	defaultConfigFileName string = "csc-wrapper.yml"
	defaultReportFileName string = "csc-report.json"
)

var (
	configFile string
	out        string
)

func defaultConfigFile() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "./" + defaultConfigFileName
	}
	return filepath.Join(home, ".config", defaultConfigFileName)
}

func defaultReportFile() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "./" + defaultReportFileName
	}
	return filepath.Join(home, ".cache", defaultReportFileName)
}
