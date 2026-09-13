package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"regexp"
	"strings"
	"testing"
)

// throughputRun matches the client calls that run a throughput test, with
// or without a progress callback.
var throughputRun = regexp.MustCompile(`^Run(TCP|UDP|QUIC)Test(WithProgress)?$`)

// Every throughput call in runClient must receive a progress callback
// and be followed by common.ClearProgress before printing its result.
// This source check covers the wiring without requiring a server.
func TestThroughputRunsDrawProgress(t *testing.T) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "main.go", nil, 0)
	if err != nil {
		t.Fatalf("parse main.go: %v", err)
	}
	var runClient *ast.FuncDecl
	for _, decl := range file.Decls {
		if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == "runClient" {
			runClient = fn
		}
	}
	if runClient == nil {
		t.Fatal("runClient not found in main.go")
	}

	runs := 0
	ast.Inspect(runClient.Body, func(n ast.Node) bool {
		block, ok := n.(*ast.BlockStmt)
		if !ok {
			return true
		}
		for i, stmt := range block.List {
			call, name := throughputCall(stmt)
			if call == nil {
				continue
			}
			runs++
			at := fset.Position(call.Pos())
			if !strings.HasSuffix(name, "WithProgress") {
				t.Errorf("%s: %s runs without a progress callback; use %sWithProgress", at, name, name)
				continue
			}
			if len(call.Args) < 2 || isNilIdent(call.Args[1]) {
				t.Errorf("%s: %s is not handed a progress callback", at, name)
			}
			if i+1 >= len(block.List) || !isClearProgress(block.List[i+1]) {
				t.Errorf("%s: %s is not followed by common.ClearProgress()", at, name)
			}
		}
		return true
	})
	if runs == 0 {
		t.Fatal("found no throughput runs in runClient; the test no longer matches the code")
	}
}

// throughputCall returns the client call in `result, err := c.RunXTest...(...)`
// (or `=`) and its method name, or nil when stmt is not one.
func throughputCall(stmt ast.Stmt) (*ast.CallExpr, string) {
	assign, ok := stmt.(*ast.AssignStmt)
	if !ok || len(assign.Rhs) != 1 {
		return nil, ""
	}
	call, ok := assign.Rhs[0].(*ast.CallExpr)
	if !ok {
		return nil, ""
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || !throughputRun.MatchString(sel.Sel.Name) {
		return nil, ""
	}
	return call, sel.Sel.Name
}

func isNilIdent(e ast.Expr) bool {
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "nil"
}

// isClearProgress reports whether stmt is the call common.ClearProgress().
func isClearProgress(stmt ast.Stmt) bool {
	expr, ok := stmt.(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := expr.X.(*ast.CallExpr)
	if !ok {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "ClearProgress" {
		return false
	}
	pkg, ok := sel.X.(*ast.Ident)
	return ok && pkg.Name == "common"
}
