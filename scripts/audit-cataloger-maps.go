//go:build ignore

// audit-cataloger-maps statically inspects every non-test Go source file under
// ./syft/pkg/cataloger/... using full Go type information (go/packages + go/types)
// to report every `for ... range <map>` loop and classify whether it is order-sensitive.
//
// Usage:
//   go run ./scripts/audit-cataloger-maps.go [-out test/package-identity/cataloger-audit.json] [--fail-on-unverified]
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"go/ast"
	"go/token"
	"go/types"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/tools/go/packages"
)

type Finding struct {
	Ecosystem      string   `json:"ecosystem"`
	Package        string   `json:"package"`
	File           string   `json:"file"`
	Line           int      `json:"line"`
	Function       string   `json:"function"`
	MapExpr        string   `json:"map_expr"`
	MapType        string   `json:"map_type"`
	Signals        []string `json:"signals"`
	Classification string   `json:"classification"` // "order_sensitive" | "annotated_safe" | "order_independent"
	Annotation     string   `json:"annotation,omitempty"`
}

type EcosystemSummary struct {
	Ecosystem        string `json:"ecosystem"`
	TotalMapRanges   int    `json:"total_map_ranges"`
	OrderSensitive   int    `json:"order_sensitive"`
	AnnotatedSafe    int    `json:"annotated_safe"`
	OrderIndependent int    `json:"order_independent"`
}

type AuditReport struct {
	Pattern           string             `json:"pattern"`
	PackagesScanned   int                `json:"packages_scanned"`
	TotalMapRanges    int                `json:"total_map_ranges"`
	OrderSensitive    int                `json:"order_sensitive"`
	AnnotatedSafe     int                `json:"annotated_safe"`
	OrderIndependent  int                `json:"order_independent"`
	Ecosystems        []EcosystemSummary `json:"ecosystems"`
	Findings          []Finding          `json:"findings"`
}

var canonicalEcosystems = []string{
	"cpp", "conda", "dart", "dotnet", "elixir", "erlang", "golang",
	"haskell", "java", "javascript", "lua", "nix", "ocaml", "perl",
	"php", "prolog", "python", "r", "ruby", "rust", "swift",
}

func ecosystemForPkg(pkgPath string) string {
	const prefix = "github.com/anchore/syft/syft/pkg/cataloger/"
	rel := strings.TrimPrefix(pkgPath, prefix)
	parts := strings.Split(rel, "/")
	if len(parts) == 0 {
		return "unknown"
	}
	if parts[0] == "swipl" {
		return "prolog"
	}
	return parts[0]
}

func exprString(fset *token.FileSet, src []byte, node ast.Node) string {
	start := fset.Position(node.Pos()).Offset
	end := fset.Position(node.End()).Offset
	if start >= 0 && end >= start && end <= len(src) {
		s := strings.TrimSpace(string(src[start:end]))
		s = strings.Join(strings.Fields(s), " ")
		if len(s) > 80 {
			return s[:77] + "..."
		}
		return s
	}
	return "<expr>"
}

func annotationForLine(cmap ast.CommentMap, fset *token.FileSet, file *ast.File, line int) string {
	for _, cg := range file.Comments {
		for _, c := range cg.List {
			pos := fset.Position(c.Pos())
			if pos.Line == line || pos.Line == line-1 {
				if idx := strings.Index(c.Text, "deterministic-map-iter:"); idx >= 0 {
					return strings.TrimSpace(c.Text[idx+len("deterministic-map-iter:"):])
				}
			}
		}
	}
	_ = cmap
	return ""
}

func analyzeBody(body *ast.BlockStmt) []string {
	sigSet := map[string]struct{}{}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.ReturnStmt:
			sigSet["early_return"] = struct{}{}
		case *ast.CallExpr:
			if id, ok := x.Fun.(*ast.Ident); ok && id.Name == "append" {
				sigSet["slice_append"] = struct{}{}
			}
			if sel, ok := x.Fun.(*ast.SelectorExpr); ok {
				name := sel.Sel.Name
				switch {
				case strings.Contains(name, "Write"), strings.Contains(name, "Print"), strings.Contains(name, "Sprintf"):
					sigSet["string_or_io_emit"] = struct{}{}
				case name == "Add" || name == "Append":
					sigSet["collection_add"] = struct{}{}
				}
			}
		case *ast.BranchStmt:
			if x.Tok == token.BREAK {
				sigSet["early_break"] = struct{}{}
			}
		case *ast.AssignStmt:
			// Check for conditional overwrite or map mutation inside loop
			for _, lhs := range x.Lhs {
				if _, ok := lhs.(*ast.IndexExpr); ok {
					sigSet["index_write"] = struct{}{}
				}
			}
		}
		return true
	})

	signals := make([]string, 0, len(sigSet))
	for s := range sigSet {
		signals = append(signals, s)
	}
	sort.Strings(signals)
	return signals
}

func isOrderSensitive(signals []string) bool {
	for _, s := range signals {
		switch s {
		case "early_return", "early_break", "slice_append", "string_or_io_emit", "collection_add":
			return true
		}
	}
	return false
}

func main() {
	outPath := flag.String("out", "", "optional path to write JSON audit report")
	failOnUnverified := flag.Bool("fail-on-unverified", false, "exit non-zero if any order_sensitive map range exists")
	pattern := flag.String("pattern", "./syft/pkg/cataloger/...", "Go package pattern to audit")
	flag.Parse()

	cfg := &packages.Config{
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedSyntax | packages.NeedTypes | packages.NeedTypesInfo,
		BuildFlags: []string{
			"-tags=containers_image_openpgp,exclude_graphdriver_btrfs",
		},
	}

	pkgs, err := packages.Load(cfg, *pattern)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load packages: %v\n", err)
		os.Exit(2)
	}
	if packages.PrintErrors(pkgs) > 0 {
		os.Exit(2)
	}

	cwd, _ := os.Getwd()
	var findings []Finding
	ecoMap := map[string]*EcosystemSummary{}
	for _, eco := range canonicalEcosystems {
		ecoMap[eco] = &EcosystemSummary{Ecosystem: eco}
	}

	for _, p := range pkgs {
		if strings.HasSuffix(p.PkgPath, "_test") || strings.Contains(p.PkgPath, "/pkgtest") {
			continue
		}
		eco := ecosystemForPkg(p.PkgPath)
		if _, ok := ecoMap[eco]; !ok {
			ecoMap[eco] = &EcosystemSummary{Ecosystem: eco}
		}

		for _, file := range p.Syntax {
			fname := p.Fset.Position(file.Pos()).Filename
			if strings.HasSuffix(fname, "_test.go") {
				continue
			}
			relFile, err := filepath.Rel(cwd, fname)
			if err != nil {
				relFile = fname
			}
			src, _ := os.ReadFile(fname)
			cmap := ast.NewCommentMap(p.Fset, file, file.Comments)

			var funcStack []string
			ast.Inspect(file, func(n ast.Node) bool {
				if n == nil {
					return false
				}
				switch node := n.(type) {
				case *ast.FuncDecl:
					name := node.Name.Name
					if node.Recv != nil && len(node.Recv.List) > 0 {
						name = exprString(p.Fset, src, node.Recv.List[0].Type) + "." + name
					}
					funcStack = append(funcStack, name)
					ast.Inspect(node.Body, func(inner ast.Node) bool {
						rs, ok := inner.(*ast.RangeStmt)
						if !ok {
							return true
						}
						t := p.TypesInfo.TypeOf(rs.X)
						if t == nil {
							return true
						}
						if _, isMap := t.Underlying().(*types.Map); !isMap {
							return true
						}
						pos := p.Fset.Position(rs.Pos())
						signals := analyzeBody(rs.Body)
						ann := annotationForLine(cmap, p.Fset, file, pos.Line)

						cls := "order_independent"
						if ann != "" {
							cls = "annotated_safe"
						} else if isOrderSensitive(signals) {
							cls = "order_sensitive"
						}

						f := Finding{
							Ecosystem:      eco,
							Package:        p.PkgPath,
							File:           relFile,
							Line:           pos.Line,
							Function:       funcStack[len(funcStack)-1],
							MapExpr:        exprString(p.Fset, src, rs.X),
							MapType:        t.String(),
							Signals:        signals,
							Classification: cls,
							Annotation:     ann,
						}
						findings = append(findings, f)
						sum := ecoMap[eco]
						sum.TotalMapRanges++
						switch cls {
						case "order_sensitive":
							sum.OrderSensitive++
						case "annotated_safe":
							sum.AnnotatedSafe++
						default:
							sum.OrderIndependent++
						}
						return true
					})
					funcStack = funcStack[:len(funcStack)-1]
					return false
				}
				return true
			})
		}
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Ecosystem != findings[j].Ecosystem {
			return findings[i].Ecosystem < findings[j].Ecosystem
		}
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		return findings[i].Line < findings[j].Line
	})

	ecosystems := make([]EcosystemSummary, 0, len(ecoMap))
	report := AuditReport{
		Pattern:         *pattern,
		PackagesScanned: len(pkgs),
		Findings:        findings,
	}
	for _, s := range ecoMap {
		ecosystems = append(ecosystems, *s)
		report.TotalMapRanges += s.TotalMapRanges
		report.OrderSensitive += s.OrderSensitive
		report.AnnotatedSafe += s.AnnotatedSafe
		report.OrderIndependent += s.OrderIndependent
	}
	sort.Slice(ecosystems, func(i, j int) bool {
		return ecosystems[i].Ecosystem < ecosystems[j].Ecosystem
	})
	report.Ecosystems = ecosystems

	if *outPath != "" {
		if err := os.MkdirAll(filepath.Dir(*outPath), 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "mkdir failed: %v\n", err)
			os.Exit(2)
		}
		data, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "marshal failed: %v\n", err)
			os.Exit(2)
		}
		if err := os.WriteFile(*outPath, append(data, '\n'), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "write failed: %v\n", err)
			os.Exit(2)
		}
	}

	fmt.Printf("Scanned %d packages: %d map ranges (%d order_sensitive, %d annotated_safe, %d order_independent)\n",
		report.PackagesScanned, report.TotalMapRanges, report.OrderSensitive, report.AnnotatedSafe, report.OrderIndependent)
	for _, f := range findings {
		if f.Classification == "order_sensitive" {
			fmt.Printf("  [ORDER_SENSITIVE] %s:%d (%s) range %s [%s] signals=%v\n",
				f.File, f.Line, f.Function, f.MapExpr, f.MapType, f.Signals)
		}
	}

	if *failOnUnverified && report.OrderSensitive > 0 {
		fmt.Fprintf(os.Stderr, "FAIL: %d unverified order_sensitive map range(s) found under %s\n", report.OrderSensitive, *pattern)
		os.Exit(1)
	}
}
