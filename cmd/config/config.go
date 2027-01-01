// Package config is the `hanzo-ingress config` command: validated reads and
// writes of the shared routing configuration the store provider serves.
package config

import (
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/hanzoai/ingress-parser/cli"
	"hanzo.ai/ingress/pkg/provider/store"
	"hanzo.ai/ingress/pkg/types"
)

// NewCmd builds the config command.
func NewCmd() *cli.Command {
	return &cli.Command{
		Name: "config",
		Description: `Reads and writes the shared routing configuration.
  config [-endpoints a,b] [-prefix /hanzo/ingress/v1/] <ls|get|put|rm|import|export|check|nodes> ...
  ls                 list fragments
  get <name>         print a fragment
  put <name> <file>  validate and write a fragment ("-" reads stdin)
  rm <name>          validate the remaining set and remove a fragment
  import <dir>       validate a directory of fragments and write all of them
  export <dir>       write every fragment to a directory
  check <dir>        validate a directory of fragments without touching the store
  nodes              show the hash each node last applied`,
		Run:      run,
		AllowArg: true,
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("config", flag.ContinueOnError)
	endpoints := fs.String("endpoints", "127.0.0.1:9999", "comma-separated Quasar store endpoints")
	prefix := fs.String("prefix", "/hanzo/ingress/v1/", "store key prefix")
	ca := fs.String("ca", "", "TLS CA file (enables TLS)")
	cert := fs.String("cert", "", "TLS client certificate file")
	key := fs.String("key", "", "TLS client key file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	rest := fs.Args()
	if len(rest) == 0 {
		return errors.New("config: missing subcommand (ls|get|put|rm|import|export|check|nodes)")
	}
	if rest[0] == "check" {
		if len(rest) != 2 {
			return errors.New("usage: config check <dir>")
		}
		entries, err := readDir(rest[1])
		if err != nil {
			return err
		}
		return report(entries)
	}

	var tlsCfg *tls.Config
	if *ca != "" || *cert != "" || *key != "" {
		c, err := (&types.ClientTLS{CA: *ca, Cert: *cert, Key: *key}).CreateTLSConfig(context.Background())
		if err != nil {
			return err
		}
		tlsCfg = c
	}
	b, err := store.Dial(strings.Split(*endpoints, ","), *prefix, 5*time.Second, tlsCfg)
	if err != nil {
		return err
	}
	defer b.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	return dispatch(ctx, b, rest, os.Stdout, os.Stdin)
}

func dispatch(ctx context.Context, b store.Backend, a []string, out io.Writer, in io.Reader) error {
	cur, _, err := b.List(ctx)
	if err != nil {
		return err
	}
	byName := map[string]store.Entry{}
	for _, e := range cur {
		byName[e.Name] = e
	}
	switch a[0] {
	case "ls":
		names := sortedNames(byName)
		for _, n := range names {
			fmt.Fprintf(out, "%-32s %8d bytes\n", n, len(byName[n].Content))
		}
		fmt.Fprintf(out, "%d fragments, hash %s\n", len(names), store.Digest(cur)[:12])
	case "get":
		if len(a) != 2 {
			return errors.New("usage: config get <name>")
		}
		e, ok := byName[a[1]]
		if !ok {
			return fmt.Errorf("no fragment %q", a[1])
		}
		_, err = out.Write(e.Content)
		return err
	case "put":
		if len(a) != 3 {
			return errors.New("usage: config put <name> <file|->")
		}
		var content []byte
		if a[2] == "-" {
			content, err = io.ReadAll(in)
		} else {
			content, err = os.ReadFile(a[2])
		}
		if err != nil {
			return err
		}
		byName[a[1]] = store.Entry{Name: a[1], Content: content}
		if _, err := store.Assemble(values(byName)); err != nil {
			return fmt.Errorf("rejected, nothing written: %w", err)
		}
		return b.Put(ctx, a[1], content)
	case "rm":
		if len(a) != 2 {
			return errors.New("usage: config rm <name>")
		}
		if _, ok := byName[a[1]]; !ok {
			return fmt.Errorf("no fragment %q", a[1])
		}
		delete(byName, a[1])
		if _, err := store.Assemble(values(byName)); err != nil {
			return fmt.Errorf("rejected, nothing removed: %w", err)
		}
		return b.Delete(ctx, a[1])
	case "import":
		if len(a) != 2 {
			return errors.New("usage: config import <dir>")
		}
		entries, err := readDir(a[1])
		if err != nil {
			return err
		}
		for _, e := range entries {
			byName[e.Name] = e
		}
		// Validate the whole resulting set before the first write.
		if _, err := store.Assemble(values(byName)); err != nil {
			return fmt.Errorf("rejected, nothing written: %w", err)
		}
		for _, e := range entries {
			if old, ok := indexed(cur)[e.Name]; ok && string(old.Content) == string(e.Content) {
				continue
			}
			if err := b.Put(ctx, e.Name, e.Content); err != nil {
				return fmt.Errorf("writing %q: %w", e.Name, err)
			}
			fmt.Fprintf(out, "wrote %s (%d bytes)\n", e.Name, len(e.Content))
		}
	case "export":
		if len(a) != 2 {
			return errors.New("usage: config export <dir>")
		}
		if err := os.MkdirAll(a[1], 0o755); err != nil {
			return err
		}
		for _, e := range cur {
			if err := os.WriteFile(filepath.Join(a[1], e.Name+".yaml"), e.Content, 0o644); err != nil {
				return err
			}
		}
		fmt.Fprintf(out, "exported %d fragments\n", len(cur))
	case "nodes":
		nodes, err := b.Nodes(ctx)
		if err != nil {
			return err
		}
		ids := make([]string, 0, len(nodes))
		for id := range nodes {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		fmt.Fprintf(out, "store hash %s\n", store.Digest(cur)[:12])
		for _, id := range ids {
			fmt.Fprintf(out, "%-12s %s\n", id, nodes[id])
		}
	default:
		return fmt.Errorf("unknown subcommand %q", a[0])
	}
	return nil
}

func readDir(dir string) ([]store.Entry, error) {
	files, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []store.Entry
	for _, f := range files {
		ext := filepath.Ext(f.Name())
		if f.IsDir() || (ext != ".yaml" && ext != ".yml" && ext != ".json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, f.Name()))
		if err != nil {
			return nil, err
		}
		out = append(out, store.Entry{Name: strings.TrimSuffix(f.Name(), ext), Content: b})
	}
	return out, nil
}

func report(entries []store.Entry) error {
	c, err := store.Assemble(entries)
	if err != nil {
		return err
	}
	fmt.Printf("ok: %d fragments, %d routers, %d services, %d middlewares\n",
		len(entries), len(c.HTTP.Routers), len(c.HTTP.Services), len(c.HTTP.Middlewares))
	return nil
}

func sortedNames(m map[string]store.Entry) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func values(m map[string]store.Entry) []store.Entry {
	out := make([]store.Entry, 0, len(m))
	for _, k := range sortedNames(m) {
		out = append(out, m[k])
	}
	return out
}

func indexed(es []store.Entry) map[string]store.Entry {
	m := make(map[string]store.Entry, len(es))
	for _, e := range es {
		m[e.Name] = e
	}
	return m
}
