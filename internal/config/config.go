package config

import (
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

/*
bin: /opt/cisco/secureclient/bin/
server: <server>
user: <login>
password: <password>
totpSecret: <secret>
iptables:
	clearCiscoRules: true
	addMasqFor:
		- 192.168.0.2/32
exportRoutesViaHttp:
	enabled: true
	port: 8080
*/

const (
	defaultBin                        string = "/opt/cisco/secureclient/bin"
	defaultServer                     string = "vpn.example.com"
	defaultUser                       string = ""
	defaultPassword                   string = ""
	defaultTotpSecret                 string = ""
	defaultIptablesClearCiscoRules    bool   = false
	defaultExportRoutesViaHttpEnabled bool   = false
	defaultExportRoutesViaHttpPort    int    = 8080
)

var (
	defaultIptablesAddMasqFor []string = nil
)

type Config struct {
	Bin                 string              `json:"bin" yaml:"bin"`
	Server              string              `json:"server" yaml:"server"`
	User                string              `json:"user" yaml:"user"`
	Password            string              `json:"password" yaml:"password"`
	TOTPSecret          string              `json:"totpSecret" yaml:"totpSecret"`
	Iptables            Iptables            `json:"iptables" yaml:"iptables"`
	ExportRoutesViaHttp ExportRoutesViaHttp `json:"exportRoutesViaHttp" yaml:"exportRoutesViaHttp"`
}

type Iptables struct {
	ClearCiscoRules bool     `json:"clearCiscoRules" yaml:"clearCiscoRules"`
	AddMasqFor      []string `json:"addMasqFor" yaml:"addMasqFor"`
}
type ExportRoutesViaHttp struct {
	Enabled bool `json:"enabled" yaml:"enabled"`
	Port    int  `json:"port" yaml:"port"`
}

func NewConfig() *Config {
	return &Config{}
}

func NewConfigWithDefaults() *Config {
	return &Config{
		Bin:        defaultBin,
		Server:     defaultServer,
		User:       defaultUser,
		Password:   defaultPassword,
		TOTPSecret: defaultTotpSecret,
		Iptables: Iptables{
			ClearCiscoRules: defaultIptablesClearCiscoRules,
			AddMasqFor:      defaultIptablesAddMasqFor,
		},
		ExportRoutesViaHttp: ExportRoutesViaHttp{
			Enabled: defaultExportRoutesViaHttpEnabled,
			Port:    defaultExportRoutesViaHttpPort,
		},
	}
}

func (c *Config) Load(cfg string) error {
	f, err := os.ReadFile(cfg)
	if err != nil {
		return fmt.Errorf("error read config: %w", err)
	}
	if err = yaml.Unmarshal(f, c); err != nil {
		return fmt.Errorf("error parsing config: %w", err)
	}
	return nil
}

func (c *Config) VPNCommand() string {
	return filepath.Join(c.Bin, "vpn")
}
