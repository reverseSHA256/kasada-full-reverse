// vmreference runs original-code probes separately from the production CLI.
package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/reverseSHA256/kasada-full-reverse/vm"
)

func run(args []string, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("usage: vmreference <probe|frames|bootstrap> [-source source] [-out path] [-run]")
	}
	fs := flag.NewFlagSet(args[0], flag.ContinueOnError)
	source := fs.String("source", "source", "original artifact directory")
	output := fs.String("out", "", "private output file")
	runIt := fs.Bool("run", false, "execute frame probes in reference goja runtime")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected arguments: %v", fs.Args())
	}
	image, err := vm.Load(*source)
	if err != nil {
		return err
	}
	var buffer bytes.Buffer
	switch args[0] {
	case "probe":
		err = probe(image, *source, &buffer)
	case "bootstrap":
		err = bootstrapProbe(*source, &buffer)
	case "frames":
		err = frames(image, *source, &buffer)
		if err == nil && *runIt {
			var result string
			result, err = runGoja(buffer.String())
			if err == nil {
				buffer.Reset()
				buffer.WriteString(result)
			}
		}
	default:
		return fmt.Errorf("unknown reference command %q", args[0])
	}
	if err != nil {
		return err
	}
	if *output != "" {
		return os.WriteFile(*output, buffer.Bytes(), 0600)
	}
	_, err = out.Write(buffer.Bytes())
	return err
}

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
