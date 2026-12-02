package manager

import (
	"os"
	"sync"
	"testing"

	"github.com/tinfoilsh/confidential-model-router/config"
)

func TestRefuseStructuredOutputComesFromTheImageOnly(t *testing.T) {
	image, err := config.FromBytes([]byte("models:\n" +
		"  refusing: {repo: org/refusing, enclaves: [], refuse_structured_output: true}\n" +
		"  open: {repo: org/open, enclaves: []}\n"))
	if err != nil {
		t.Fatal(err)
	}
	em := &EnclaveManager{models: &sync.Map{}}
	for name, model := range image.Models {
		em.addModel(name, model)
	}
	check := func(stage string) {
		t.Helper()
		if !em.RefusesStructuredOutput("refusing") || em.RefusesStructuredOutput("open") || em.RefusesStructuredOutput("unknown") {
			t.Fatalf("%s: refusing=%v open=%v unknown=%v; want true, false, false", stage,
				em.RefusesStructuredOutput("refusing"), em.RefusesStructuredOutput("open"), em.RefusesStructuredOutput("unknown"))
		}
	}
	check("image config")

	path := t.TempDir() + "/config.yaml"
	em.updateConfigURL = path
	runtime := "models:\n" +
		"  refusing: {repo: org/refusing, enclaves: [], refuse_structured_output: false}\n" +
		"  open: {repo: org/open, enclaves: [], refuse_structured_output: true}\n"
	if err := os.WriteFile(path, []byte(runtime), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := em.sync(); err != nil {
		t.Fatal(err)
	}
	check("after a runtime config that flips both")
}
