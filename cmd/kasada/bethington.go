package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// Runs the pinned external Java server. The bridge remains an installed vendor
// tool; no Python or JavaScript is introduced into the production VM.
func serveBethingtonGhidra(project, out string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	project, err = filepath.Abs(project)
	if err != nil {
		return err
	}
	if _, err = os.Stat(project); err != nil {
		return fmt.Errorf("Ghidra project: %w", err)
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	probe, err := net.Listen("tcp", "127.0.0.1:8091")
	if err != nil {
		return fmt.Errorf("bethington port unavailable: %w", err)
	}
	_ = probe.Close()
	root := filepath.Join(home, ".local/share/reverse-tools")
	jar := filepath.Join(root, "bethington-release-6.0.0/GhidraMCP/lib/GhidraMCP-6.0.0.jar")
	jarBytes, err := os.ReadFile(jar)
	if err != nil {
		return err
	}
	install := filepath.Join(home, "Applications/ghidra_12.1.4_PUBLIC")
	classpath := []string{jar}
	for _, group := range []string{"Framework", "Features", "Processors"} {
		files, e := filepath.Glob(filepath.Join(install, "Ghidra", group, "*", "lib", "*.jar"))
		if e != nil {
			return e
		}
		classpath = append(classpath, files...)
	}
	args := []string{"-Xmx4g", "-Djava.awt.headless=true", "-Dghidra.home=" + install, "-Dapplication.name=GhidraMCP", "-classpath", strings.Join(classpath, string(os.PathListSeparator)), "com.xebyte.headless.GhidraMCPHeadlessServer", "--bind", "127.0.0.1", "--port", "8091", "--project", project, "--program", "/vm-effects.test"}
	command := append([]string{filepath.Join(root, "java-home/bin/java")}, args...)
	if err = writeJSON(filepath.Join(out, "server-command.json"), map[string]any{"command": command, "repository": "https://github.com/bethington/ghidra-mcp", "release": "v6.0.0", "source_commit": "8cd2078e10b9ba28b188cb84ce5b9051a904b995", "release_jar_sha256": digest(jarBytes), "project": project, "scope": "Native Go implementation only; not original custom bytecode", "compatibility": "Release extension metadata targets 12.1.2; headless Java server is being exercised on installed 12.1.4. No GUI extension installed."}); err != nil {
		return err
	}
	log, err := os.OpenFile(filepath.Join(out, "server.log"), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}
	defer log.Close()
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	cmd := exec.CommandContext(ctx, command[0], args...)
	cmd.Stdout, cmd.Stderr = log, log
	cmd.Env = append(os.Environ(), "GHIDRA_MCP_ALLOW_SCRIPTS=0")
	return cmd.Run()
}

func callBethingtonGhidra(tool, input, out string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	if err = os.MkdirAll(out, 0700); err != nil {
		return err
	}
	b, err := os.ReadFile(input)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 65*time.Second)
	defer cancel()
	bridge := filepath.Join(home, ".local/share/reverse-tools/bethington-ghidra-venv/bin/bridge-mcp-ghidra")
	r := execute(ctx, filepath.Join(out, "protocol.log"), "env", "GHIDRA_MCP_URL=http://127.0.0.1:8091", "GHIDRA_MCP_REQUIRE_PROGRAM_SELECTORS=1", filepath.Join(home, ".local/bin/reverse-mcp-client"), "-command", bridge, "-args", `["--no-lazy"]`, "-tool", tool, "-input", input, "-out", filepath.Join(out, "result.json"))
	r.InputSHA256 = digest(b)
	if err = writeJSON(filepath.Join(out, "command.json"), r); err != nil {
		return err
	}
	if r.Error != "" {
		return fmt.Errorf("bethington MCP %s: %s", tool, r.Error)
	}
	result, err := os.ReadFile(filepath.Join(out, "result.json"))
	if err != nil {
		return err
	}
	err = validateBethingtonResult(result)
	_ = writeJSON(filepath.Join(out, "verification.json"), map[string]any{"protocol_and_result_valid": err == nil, "result_sha256": digest(result), "limitation": "Successful tool execution alone does not establish target identity, semantic correctness or application completion."})
	return err
}

// Some vendor endpoints serialize an error object inside text content without
// setting the MCP isError flag. Preserve their output but never report success.
func validateBethingtonResult(data []byte) error {
	var result struct {
		IsError bool `json:"isError"`
		Content []struct{ Type, Text string }
	}
	if err := json.Unmarshal(data, &result); err != nil {
		return err
	}
	if result.IsError || len(result.Content) == 0 {
		return fmt.Errorf("bethington MCP returned an error or empty result")
	}
	for _, item := range result.Content {
		if item.Type != "text" {
			continue
		}
		var payload map[string]any
		if json.Unmarshal([]byte(item.Text), &payload) == nil {
			if reason, ok := payload["error"]; ok && reason != nil && reason != "" {
				return fmt.Errorf("bethington endpoint error: %v", reason)
			}
			if success, ok := payload["success"].(bool); ok && !success {
				return fmt.Errorf("bethington endpoint reports success=false")
			}
		}
	}
	return nil
}

func verifyBethingtonIdentity(out, reference string) error {
	var identity struct{ Path, SHA256 string }
	if reference == "" {
		reference = filepath.Join(out, "native-audit/binary-identity.json")
	}
	b, err := os.ReadFile(reference)
	if err != nil {
		return err
	}
	if err = json.Unmarshal(b, &identity); err != nil {
		return err
	}
	b, err = os.ReadFile(identity.Path)
	if err != nil {
		return err
	}
	if digest(b) != identity.SHA256 {
		return fmt.Errorf("native binary changed since import")
	}
	var protocol struct{ Content []struct{ Text string } }
	b, err = os.ReadFile(filepath.Join(out, "options/result.json"))
	if err != nil {
		return err
	}
	if err = validateBethingtonResult(b); err != nil {
		return err
	}
	if err = json.Unmarshal(b, &protocol); err != nil || len(protocol.Content) != 1 {
		return fmt.Errorf("MCP program options content missing")
	}
	var options struct {
		Program string
		Options []struct{ Name, Value string }
	}
	if err = json.Unmarshal([]byte(protocol.Content[0].Text), &options); err != nil {
		return err
	}
	got := map[string]string{}
	for _, option := range options.Options {
		got[option.Name] = option.Value
	}
	if options.Program != "vm-effects.test" || got["Executable SHA256"] != identity.SHA256 || got["Executable Location"] != identity.Path {
		return fmt.Errorf("MCP stored executable identity differs from the audited native binary")
	}
	return writeJSON(filepath.Join(out, "identity-verification.json"), map[string]any{"verified": true, "binary_sha256": identity.SHA256, "binary_path": identity.Path, "options_result_sha256": digest(b), "program": options.Program, "limitation": "Native Go implementation only; does not identify or validate original custom bytecode."})
}
