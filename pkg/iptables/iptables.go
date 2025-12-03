package iptables

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

type TableName string
type ChainName string

const (
	TableMangle TableName = "mangle"
	TableNat    TableName = "nat"
	TableFilter TableName = "filter"
)

const (
	ChainTun         ChainName = "tunfwd"
	ChainForward     ChainName = "FORWARD"
	ChainPostrouting ChainName = "POSTROUTING"
)

const (
	IptablesCommand string = "/usr/sbin/iptables"
	SudoCommand     string = "sudo"
)

const tunInterface string = "cscotun0"

type Options struct {
	Sudo bool
}

type Filter struct {
	command rootCommand
	Tables  []Table
}

type Table struct {
	Name   TableName
	Chains []Chain
}

type Chain struct {
	Name  ChainName
	Rules []Rule
}

type Rule string

func NewFilter(options Options) *Filter {
	return &Filter{
		command: newRootCommand(options.Sudo),
		Tables:  []Table{},
	}
}

type rootCommand struct {
	cmd  string
	args []string
}

func newRootCommand(sudo bool) rootCommand {
	if sudo {
		return rootCommand{
			cmd:  SudoCommand,
			args: []string{IptablesCommand},
		}
	}
	return rootCommand{
		cmd:  IptablesCommand,
		args: []string{},
	}
}

func command(root rootCommand, args ...string) *exec.Cmd {
	cmd := root.cmd
	arg := root.args
	arg = append(arg, args...)
	res := exec.Command(cmd, arg...)
	res.Stdout = os.Stdout
	res.Stderr = os.Stderr
	return res
}

func (t TableName) String() string {
	return string(t)
}

func (c ChainName) String() string {
	return string(c)
}

func (f *Filter) RulesList(table TableName, chain ChainName) ([]Rule, error) {
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd := command(f.command, "-t", table.String(), "-S", chain.String())
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("error listing rules: %w", err)
	}
	var output []string
	scanner := bufio.NewScanner(&stdout)
	for scanner.Scan() {
		output = append(output, scanner.Text())
	}
	var rules []Rule
	for _, r := range output {
		if strings.HasPrefix(r, "-A") {
			out := strings.TrimPrefix(r, "-A "+chain.String())
			rules = append(rules, Rule(out))
		}
	}
	return rules, nil
}

func (f *Filter) FlushChain(table TableName, chain ChainName) error {
	escapedTarget := regexp.QuoteMeta(chain.String())
	pattern := fmt.Sprintf(
		`^%s%s%s$`,
		`-A\s+\S+\s+-j\s+`, // -A <chain> -j
		escapedTarget,      // целевая цепочка
		`(?:\s+.*)?`,       // возможные дополнительные параметры
	)

	re, err := regexp.Compile(pattern)
	if err != nil {
		return fmt.Errorf("error compile regexp: %w", err)
	}
	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd := command(f.command, "-t", table.String(), "-S")
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err = cmd.Run(); err != nil {
		return fmt.Errorf("error listing rules: %w", err)
	}
	var output []string
	scanner := bufio.NewScanner(&stdout)
	for scanner.Scan() {
		output = append(output, scanner.Text())
	}

	rules := make([]string, 0)
	for _, r := range output {
		if re.MatchString(r) {
			out := strings.TrimPrefix(r, "-A ")
			rules = append(rules, "-D "+out)
		}
	}
	for _, r := range rules {
		argsRule := strings.Split(r, " ")
		args := []string{
			"-t",
			table.String(),
		}
		args = append(args, argsRule...)
		cmd = command(f.command, args...)
		if err = cmd.Run(); err != nil {
			return fmt.Errorf("error delete redirects: %w", err)
		}
	}
	cmd = command(f.command, "-t", table.String(), "-F", chain.String())
	if err = cmd.Run(); err != nil {
		return fmt.Errorf("error flushing chain: %w", err)
	}
	cmd = command(f.command, "-t", table.String(), "-X", chain.String())
	if err = cmd.Run(); err != nil {
		return fmt.Errorf("error delete chain: %w", err)
	}
	return nil
}

func (f *Filter) AddMasquerade(src []string) error {
	if len(src) == 0 {
		return nil
	}
	commands := []*exec.Cmd{
		command(f.command, "-t", TableFilter.String(), "-N", ChainTun.String()),
		command(f.command, "-t", TableFilter.String(), "-I", ChainForward.String(), "1", "-j", ChainTun.String()),
		command(f.command, "-t", TableNat.String(), "-N", ChainTun.String()),
		command(f.command, "-t", TableNat.String(), "-I", ChainPostrouting.String(), "1", "-j", ChainTun.String()),
	}
	for _, addr := range src {
		commands = append(
			commands,
			command(
				f.command, "-t", TableFilter.String(), "-A", ChainTun.String(), "-s", addr, "-o", tunInterface, "-j",
				"ACCEPT",
			),
			command(
				f.command, "-t", TableFilter.String(), "-A", ChainTun.String(), "-d", addr, "-m", "conntrack",
				"--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT",
			),
			command(
				f.command, "-t", TableNat.String(), "-A", ChainTun.String(), "-s", addr, "-o", tunInterface, "-j",
				"MASQUERADE",
			),
		)
	}
	for _, cmd := range commands {
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("error iptables command %q: %w", cmd.String(), err)
		}
	}
	return nil
}

func (f *Filter) ClearMasquerade(src []string) error {
	if len(src) == 0 {
		return nil
	}
	if err := f.FlushChain(TableFilter, ChainTun); err != nil {
		return err
	}
	if err := f.FlushChain(TableNat, ChainTun); err != nil {
		return err
	}
	return nil
}
