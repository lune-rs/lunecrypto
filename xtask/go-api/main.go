// Command goapi prints the exported API of the Go packages under a directory, one fact per
// line, for `cargo xtask api` (D108). It uses only the standard library (go/parser, go/ast,
// go/printer): the source is parsed, never built, so cgo files read like any other.
//
// Usage: goapi <module directory> <module path>
//
// The packages are the directories under the module directory that hold Go files, except
// `internal` directories and `_test.go` files. Each line starts with the package's import
// path. A fact is an exported function, an exported method of an exported type, an exported
// type (struct fields that are exported, every method of an interface, the full interface so
// that adding a method is visible), an exported constant with its value, or an exported
// variable with its type.
package main

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: goapi <module directory> <module path>")
		os.Exit(2)
	}
	lines, err := run(os.Args[1], os.Args[2])
	if err != nil {
		fmt.Fprintln(os.Stderr, "goapi:", err)
		os.Exit(1)
	}
	if len(lines) == 0 {
		fmt.Fprintln(os.Stderr, "goapi: no exported fact found")
		os.Exit(1)
	}
	sort.Strings(lines)
	for i, line := range lines {
		if i > 0 && lines[i-1] == line {
			fmt.Fprintln(os.Stderr, "goapi: duplicate line:", line)
			os.Exit(1)
		}
	}
	for _, line := range lines {
		fmt.Println(line)
	}
}

func run(root, module string) ([]string, error) {
	dirs := map[string][]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "internal" || (strings.HasPrefix(d.Name(), ".") && path != root) {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(path, ".go") && !strings.HasSuffix(path, "_test.go") {
			dir := filepath.Dir(path)
			dirs[dir] = append(dirs[dir], path)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	var lines []string
	for dir, files := range dirs {
		rel, err := filepath.Rel(root, dir)
		if err != nil {
			return nil, err
		}
		pkg := module
		if rel != "." {
			pkg = module + "/" + filepath.ToSlash(rel)
		}
		sort.Strings(files)
		fset := token.NewFileSet()
		for _, file := range files {
			f, err := parser.ParseFile(fset, file, nil, parser.SkipObjectResolution)
			if err != nil {
				return nil, err
			}
			l, err := facts(fset, pkg, f)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", file, err)
			}
			lines = append(lines, l...)
		}
	}
	return lines, nil
}

// text prints a node on one line.
func text(fset *token.FileSet, node any) (string, error) {
	var buf bytes.Buffer
	cfg := printer.Config{Mode: printer.RawFormat}
	if err := cfg.Fprint(&buf, fset, node); err != nil {
		return "", err
	}
	return strings.Join(strings.Fields(buf.String()), " "), nil
}

// recvName is the base type name of a receiver and whether it is a pointer.
func recvName(expr ast.Expr) (string, bool) {
	switch t := expr.(type) {
	case *ast.StarExpr:
		name, _ := recvName(t.X)
		return name, true
	case *ast.Ident:
		return t.Name, false
	case *ast.IndexExpr:
		return recvName(t.X)
	case *ast.IndexListExpr:
		return recvName(t.X)
	case *ast.ParenExpr:
		return recvName(t.X)
	}
	return "", false
}

func facts(fset *token.FileSet, pkg string, f *ast.File) ([]string, error) {
	var lines []string
	add := func(format string, args ...any) {
		lines = append(lines, pkg+" "+fmt.Sprintf(format, args...))
	}
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if !d.Name.IsExported() {
				continue
			}
			sig, err := text(fset, d.Type)
			if err != nil {
				return nil, err
			}
			sig = strings.TrimPrefix(sig, "func")
			if d.Recv == nil || len(d.Recv.List) == 0 {
				add("func %s%s", d.Name.Name, sig)
				continue
			}
			recv, pointer := recvName(d.Recv.List[0].Type)
			if !ast.IsExported(recv) {
				continue
			}
			star := ""
			if pointer {
				star = "*"
			}
			add("method (%s%s) %s%s", star, recv, d.Name.Name, sig)
		case *ast.GenDecl:
			var err error
			lines, err = genDecl(fset, pkg, d, lines)
			if err != nil {
				return nil, err
			}
		}
	}
	return lines, nil
}

func genDecl(fset *token.FileSet, pkg string, d *ast.GenDecl, lines []string) ([]string, error) {
	add := func(format string, args ...any) {
		lines = append(lines, pkg+" "+fmt.Sprintf(format, args...))
	}
	// A const group repeats the previous type and values when a spec has none.
	var prevType string
	var prevValues []string
	iota := 0
	for _, spec := range d.Specs {
		switch s := spec.(type) {
		case *ast.TypeSpec:
			if !s.Name.IsExported() {
				continue
			}
			params := ""
			if s.TypeParams != nil {
				p, err := text(fset, s.TypeParams)
				if err != nil {
					return nil, err
				}
				params = p
			}
			alias := ""
			if s.Assign.IsValid() {
				alias = "= "
			}
			switch t := s.Type.(type) {
			case *ast.StructType:
				add("type %s%s %sstruct", s.Name.Name, params, alias)
				for _, field := range t.Fields.List {
					ft, err := text(fset, field.Type)
					if err != nil {
						return nil, err
					}
					if len(field.Names) == 0 {
						// An embedded field: exported when its type name is.
						if ast.IsExported(strings.TrimLeft(ft, "*")) || strings.Contains(ft, ".") {
							add("type %s struct embeds %s", s.Name.Name, ft)
						}
						continue
					}
					for _, name := range field.Names {
						if name.IsExported() {
							add("type %s struct field %s %s", s.Name.Name, name.Name, ft)
						}
					}
				}
			case *ast.InterfaceType:
				add("type %s%s %sinterface", s.Name.Name, params, alias)
				var all []string
				for _, method := range t.Methods.List {
					mt, err := text(fset, method.Type)
					if err != nil {
						return nil, err
					}
					if len(method.Names) == 0 {
						all = append(all, mt)
						add("type %s interface embeds %s", s.Name.Name, mt)
						continue
					}
					for _, name := range method.Names {
						entry := name.Name + strings.TrimPrefix(mt, "func")
						all = append(all, entry)
						add("type %s interface method %s", s.Name.Name, entry)
					}
				}
				sort.Strings(all)
				add("type %s interface exhaustive {%s}", s.Name.Name, strings.Join(all, "; "))
			default:
				ut, err := text(fset, s.Type)
				if err != nil {
					return nil, err
				}
				add("type %s%s %s%s", s.Name.Name, params, alias, ut)
			}
		case *ast.ValueSpec:
			isConst := d.Tok == token.CONST
			typ := ""
			if s.Type != nil {
				t, err := text(fset, s.Type)
				if err != nil {
					return nil, err
				}
				typ = t
			}
			var values []string
			for _, v := range s.Values {
				vt, err := text(fset, v)
				if err != nil {
					return nil, err
				}
				values = append(values, vt)
			}
			if isConst {
				if s.Type == nil && len(s.Values) == 0 {
					typ, values = prevType, prevValues
				} else {
					prevType, prevValues = typ, values
				}
			}
			for i, name := range s.Names {
				if !name.IsExported() {
					continue
				}
				if isConst {
					value := ""
					if i < len(values) {
						value = values[i]
					}
					t := ""
					if typ != "" {
						t = " " + typ
					}
					note := ""
					if len(s.Values) == 0 || strings.Contains(value, "iota") {
						note = fmt.Sprintf(" (iota %d)", iota)
					}
					add("const %s%s = %s%s", name.Name, t, value, note)
				} else {
					value := ""
					if i < len(values) {
						value = " = " + values[i]
					}
					t := ""
					if typ != "" {
						t = " " + typ
					}
					add("var %s%s%s", name.Name, t, value)
				}
			}
			if isConst {
				iota++
			}
		}
	}
	return lines, nil
}
