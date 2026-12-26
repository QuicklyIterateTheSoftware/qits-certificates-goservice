package publiccert

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"qits.wohlben.eu/qits-eventstream-golib"
)

// Every Event... constant of this package has a Keep: a new event cannot be added without one.
func TestEveryPublishedEventHasAKeep(t *testing.T) {
	for name, keep := range eventKeep {
		if keep == (eventstream.Keep{}) {
			t.Errorf("%s: Keep is not declared", name)
		}
	}
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, path := range files {
		if strings.HasSuffix(path, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			spec, ok := n.(*ast.ValueSpec)
			if !ok {
				return true
			}
			for i, id := range spec.Names {
				if !strings.HasPrefix(id.Name, "Event") || i >= len(spec.Values) {
					continue
				}
				if lit, ok := spec.Values[i].(*ast.BasicLit); ok && lit.Kind == token.STRING {
					found++
					name, _ := strconv.Unquote(lit.Value)
					if _, ok := eventKeep[name]; !ok {
						t.Errorf("%s: %s has no entry in eventKeep", path, name)
					}
				}
			}
			return true
		})
	}
	if found != len(eventKeep) {
		t.Errorf("%d event constants, %d entries in eventKeep", found, len(eventKeep))
	}
}

func TestPublishRefusesAnEventWithoutKeep(t *testing.T) {
	// The nil bus is never reached.
	if err := publish(context.Background(), nil, eventstream.Event{Name: "Undeclared"}); err == nil {
		t.Fatal("an event without a Keep must fail")
	}
}
