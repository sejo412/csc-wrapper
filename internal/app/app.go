package app

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"

	"github.com/sejo412/csc-wrapper/internal/config"
	"github.com/sejo412/csc-wrapper/pkg/iptables"
	"github.com/sejo412/csc-wrapper/pkg/route"
	"github.com/sejo412/csc-wrapper/pkg/totp"
)

type Report struct {
	Destinations Destinations `json:"destination" yaml:"destination"`
	Cidrs        Cidrs        `json:"cidrs" yaml:"cidrs"`
	Nameservers  Nameservers  `json:"nameservers" yaml:"nameservers"`
}

type (
	Destinations []string
	Nameservers  []string
	Cidrs        []string
)

func NewReport() *Report {
	return &Report{Destinations: make(Destinations, 0), Cidrs: make(Cidrs, 0), Nameservers: make(Nameservers, 0)}
}

func (r *Report) SetDestinations(dest Destinations) {
	r.Destinations = dest
}

func (r *Report) AddDestination(dest string) {
	r.Destinations = append(r.Destinations, dest)
}
func (r *Report) SetCidrs(cidrs Cidrs) {
	r.Cidrs = cidrs
}

func (r *Report) AddCidr(cidr string) {
	r.Cidrs = append(r.Cidrs, cidr)
}

func (r *Report) SetNameservers(ns Nameservers) {
	r.Nameservers = ns
}

func (r *Report) AddNameserver(ns string) {
	r.Nameservers = append(r.Nameservers, ns)
}

var ciscoChains = []iptables.ChainName{
	iptables.ChainName("ciscovpn"),
	iptables.ChainName("ciscovpnfw"),
	iptables.ChainName("ciscovpnfinal"),
}

const (
	dev               = iptables.TunInterface
	resolvConf string = "/etc/resolv.conf"
)

type App struct {
	Config *config.Config
	Out    string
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
	if a.Out == "" {
		return nil
	}
	out, err := os.Create(a.Out)
	if err != nil {
		return fmt.Errorf("error creating report %q: %w", a.Out, err)
	}
	defer out.Close()
	report := NewReport()
	if dst, cidr, err := getRoutes(); err == nil {
		report.SetDestinations(dst)
		report.SetCidrs(cidr)
	} else {
		return err
	}
	if ns, err := parseResolvConf(); err == nil {
		report.SetNameservers(ns)
	} else {
		return err
	}
	return writeReport(out, report)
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

func writeReport(out io.Writer, report *Report) error {
	data, err := json.Marshal(report)
	if err != nil {
		return fmt.Errorf("error marrshal routes: %w", err)
	}
	_, err = out.Write(data)
	if err != nil {
		return fmt.Errorf("error writing routes: %w", err)
	}
	return nil
}

func getRoutes() (Destinations, Cidrs, error) {
	routes, err := route.ParseProcNetRoute()
	if err != nil {
		return nil, nil, err
	}
	devRoutes := route.FilterRoutes(routes, route.InterfaceFilter(dev))
	var dests, cidrs []string
	for _, entry := range devRoutes {
		dests = append(dests, route.DestinationWithMask(entry))
		cidrs = append(cidrs, route.DestinationWithBits(entry))
	}
	return dests, cidrs, nil
}

func parseResolvConf() (Nameservers, error) {
	resolv, err := os.Open(resolvConf)
	if err != nil {
		return nil, fmt.Errorf("error reading %q: %w", resolvConf, err)
	}
	defer resolv.Close()
	var res []string
	scanner := bufio.NewScanner(resolv)
	for scanner.Scan() {
		line := scanner.Text()
		addr, ok := strings.CutPrefix(line, "nameserver ")
		if ok {
			if !strings.HasPrefix(addr, "127.") {
				res = append(res, addr)
			}
		}
	}
	return res, nil
}

func (a *App) Debug() error {
	r, c, err := getRoutes()
	if err != nil {
		return err
	}
	fmt.Printf("%s | %s", r, c)
	return nil
}
