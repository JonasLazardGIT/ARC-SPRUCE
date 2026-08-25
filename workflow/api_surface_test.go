package workflow

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// TestWorkflowExportedSurface makes the deliberately small integration API
// reviewable. Additions require an explicit decision instead of accidentally
// becoming supported merely because an identifier starts with a capital.
func TestWorkflowExportedSurface(t *testing.T) {
	want := []string{
		"func New",
		"method Engine.Commit",
		"method Engine.CreatePresentation",
		"method Engine.FinalizeIssuance",
		"method Engine.ListProfiles",
		"method Engine.ProveIssuance",
		"method Engine.RunProfile",
		"method Engine.SetupKeys",
		"method Engine.SetupPublic",
		"method Engine.SignIssuance",
		"method Engine.VerifyPresentation",
		"type ArtifactResult",
		"type CommitRequest",
		"type Engine",
		"type EngineOptions",
		"type FinalizeRequest",
		"type PhaseParameters",
		"type PhaseSummary",
		"type PresentationResult",
		"type ProfileSummary",
		"type ProofResult",
		"type ProveRequest",
		"type RunProfileRequest",
		"type RunProfileResult",
		"type SecuritySummary",
		"type SetupKeysRequest",
		"type SetupPublicRequest",
		"type ShowRequest",
		"type SignRequest",
		"type VerificationResult",
		"type VerifyRequest",
	}
	sort.Strings(want)

	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	files := token.NewFileSet()
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(files, entry.Name(), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", entry.Name(), err)
		}
		for _, declaration := range parsed.Decls {
			switch value := declaration.(type) {
			case *ast.FuncDecl:
				if !value.Name.IsExported() {
					continue
				}
				if value.Recv == nil {
					got = append(got, "func "+value.Name.Name)
					continue
				}
				receiver := receiverName(value.Recv.List[0].Type)
				if ast.IsExported(receiver) {
					got = append(got, "method "+receiver+"."+value.Name.Name)
				}
			case *ast.GenDecl:
				prefix := strings.ToLower(value.Tok.String())
				for _, spec := range value.Specs {
					switch item := spec.(type) {
					case *ast.TypeSpec:
						if item.Name.IsExported() {
							got = append(got, "type "+item.Name.Name)
						}
					case *ast.ValueSpec:
						for _, name := range item.Names {
							if name.IsExported() {
								got = append(got, prefix+" "+name.Name)
							}
						}
					}
				}
			}
		}
	}
	sort.Strings(got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("workflow exported surface changed\n got: %q\nwant: %q", got, want)
	}
}

func receiverName(expression ast.Expr) string {
	switch value := expression.(type) {
	case *ast.Ident:
		return value.Name
	case *ast.StarExpr:
		return receiverName(value.X)
	default:
		return "<unknown>"
	}
}
