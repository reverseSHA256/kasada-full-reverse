package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func run(args []string, out io.Writer) (resultErr error) {
	if len(args) == 0 {
		return fmt.Errorf("usage: vmtool <extract|extract-live|analyze|disasm|xref|handlers|serve|decompile|flow> [flags]; reference probes: go run ./cmd/reference")
	}
	command := args[0]
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	source := fs.String("source", "source", "directory containing VM artifacts")
	program := fs.String("program", "", "replacement bytecode JSON (ints array or object)")
	start := fs.Int("start", 0, "first word address (must be an instruction boundary)")
	end := fs.Int("end", 0, "exclusive end address; 0 means program length")
	query := fs.String("query", "", "exact string for reference lookup")
	output := fs.String("out", "", "output file; default stdout")
	script := fs.String("script", "", "extract-live: captured ips.js path")
	at := fs.String("at", "", "extract-live: RFC3339 capture time; default current time")
	key := fs.Uint("handler-key", 147, "extract-live: delayed handler key from original-code evidence")
	listen := fs.String("listen", "127.0.0.1:8787", "analysis API listen address")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	if *output != "" {
		var buffer bytes.Buffer
		out = &buffer
		defer func() {
			if resultErr == nil {
				resultErr = os.WriteFile(*output, buffer.Bytes(), 0600)
			}
		}()
	}
	if command == "extract-live" {
		if *script == "" || *key > 65535 {
			return fmt.Errorf("extract-live requires -script and a UTF-16 handler key")
		}
		when := time.Now()
		if *at != "" {
			var err error
			when, err = time.Parse(time.RFC3339Nano, *at)
			if err != nil {
				return err
			}
		}
		data, err := os.ReadFile(*script)
		if err != nil {
			return err
		}
		ex, err := vm.ExtractLiveAnyScript(string(data), when, uint16(*key))
		if err != nil {
			return err
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(ex)
	}
	image, err := vm.Load(*source)
	if err != nil {
		return err
	}
	if *program != "" {
		data, err := os.ReadFile(*program)
		if err != nil {
			return err
		}
		p, err := vm.ParseProgram(data)
		if err != nil {
			return err
		}
		image = image.WithProgram(p)
	}
	pipeline := vm.NewPipeline(image)
	if command == "serve" {
		server := &http.Server{Addr: *listen, Handler: pipeline.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
		fmt.Fprintf(os.Stderr, "VM analysis API: http://%s/analyze\n", *listen)
		return server.ListenAndServe()
	}
	if command != "extract" && command != "analyze" && command != "disasm" && command != "xref" && command != "handlers" && command != "decompile" && command != "flow" {
		return fmt.Errorf("unknown command %q", command)
	}
	if command == "handlers" {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(image.Handlers)
	}
	if command == "extract" {
		s, err := os.ReadFile(*source + "/p.js")
		if err != nil {
			return err
		}
		ex, err := vm.ExtractScript(string(s))
		if err != nil {
			return err
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(ex)
	}
	r, err := pipeline.Analyze(context.Background(), vm.Request{Start: *start, End: *end, Query: *query})
	if err != nil {
		return err
	}
	switch command {
	case "flow":
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(r.DataFlow)
	case "analyze":
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(r)
	case "decompile":
		_, err := io.WriteString(out, vm.Decompile(r.Instructions, r.Functions))
		return err
	case "xref":
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(r.References)
	case "disasm":
		for _, in := range r.Instructions {
			args := []string{}
			for _, op := range in.Operands {
				args = append(args, op.Text)
			}
			dest := ""
			if in.Dest != nil {
				dest = fmt.Sprintf(" -> R%d", *in.Dest)
			}
			if _, err := fmt.Fprintf(out, "%6d  %-20s %-40s%s ; %s\n", in.PC, in.Name, strings.Join(args, ", "), dest, in.Pseudo); err != nil {
				return err
			}
		}
	}
	return nil
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
