package app

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/sejo412/csc-wrapper/internal/config"
	"github.com/sejo412/csc-wrapper/pkg/iptables"
	"github.com/sejo412/csc-wrapper/pkg/totp"
)

var ciscoChains = []iptables.ChainName{
	iptables.ChainName("ciscovpn"),
	iptables.ChainName("ciscovpnfw"),
	iptables.ChainName("ciscovpnfinal"),
}

type App struct {
	Config *config.Config
}

func NewApp() *App {
	return &App{}
}

func NewAppWithConfig(cfg string) (*App, error) {
	app := NewApp()
	c := config.NewConfigWithDefaults()
	if err := c.Load(cfg); err != nil {
		return nil, err
	}
	app.Config = c
	return app, nil
}

func (a *App) Connect() error {
	cfg := a.Config
	token, err := totp.GenerateTOTP(cfg.TOTPSecret)
	if err != nil {
		return fmt.Errorf("error generating TOTP: %v", err)
	}
	content := fmt.Sprintf("connect %s\n%s\n%s\n%s", cfg.Server, cfg.User, cfg.Password, token)
	command := exec.Command(cfg.VPNCommand(), "-s")
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	command.Stdin = strings.NewReader(content)
	if err = command.Run(); err != nil {
		return err
	}
	if err = flushIptables(cfg.Iptables.ClearCiscoRules); err != nil {
		return err
	}
	if err = masquerade(cfg.Iptables.AddMasqFor); err != nil {
		return err
	}

	return nil
}

func (a *App) Disconnect() error {
	command := exec.Command(a.Config.VPNCommand(), "disconnect")
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("error disconnecting: %w", err)
	}
	if err := clearMasquerade(a.Config.Iptables.AddMasqFor); err != nil {
		return fmt.Errorf("error clear: %w", err)
	}
	return nil
}

func flushIptables(clear bool) error {
	if !clear {
		return nil
	}
	filter := iptables.NewFilter(
		iptables.Options{
			Sudo: true,
		},
	)
	for _, chain := range ciscoChains {
		if err := filter.FlushChain(iptables.TableFilter, chain); err != nil {
			return err
		}
	}
	return nil
}

func masquerade(addr []string) error {
	filter := iptables.NewFilter(iptables.Options{Sudo: true})
	return filter.AddMasquerade(addr)
}

func clearMasquerade(addr []string) error {
	filter := iptables.NewFilter(iptables.Options{Sudo: true})
	return filter.ClearMasquerade(addr)
}
