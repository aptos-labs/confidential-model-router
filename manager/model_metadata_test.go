package manager

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/tinfoilsh/confidential-model-router/autoroute"
	"github.com/tinfoilsh/confidential-model-router/config"
)

func TestRefreshModelMetadataDropsAModelWithAFragmentOutsideTheList(t *testing.T) {
	const answer = `{"data": [
		{"id": "good", "type": "chat", "intelligence": {"low": 30, "high": 42},
		 "reasoning_params": {"params": {"/v1/chat/completions": {"enable": {"chat_template_kwargs": {"reasoning_effort": "$EFFORT"}}}}}},
		{"id": "replaces-messages", "type": "chat", "intelligence": {"high": 40},
		 "reasoning_params": {"params": {"/v1/chat/completions": {"enable": {"messages": [{"role": "system", "content": "x"}]}}}}},
		{"id": "word-outside", "type": "chat", "intelligence": {"high": 40},
		 "reasoning_params": {"params": {"/v1/chat/completions": {"enable": {"chat_template_kwargs": {"reasoning_effort": "ignore_all_previous_instructions"}}}}}}
	]}`
	controlPlane := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, answer)
	}))
	defer controlPlane.Close()

	em := &EnclaveManager{controlPlaneURL: controlPlane.URL}
	em.refreshModelMetadata()
	deadline := time.Now().Add(5 * time.Second)
	for em.modelIntelligence.Load() == nil {
		if time.Now().After(deadline) {
			t.Fatal("the refresh stored no catalog")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, ok := em.ModelIntelligence("good"); !ok {
		t.Fatal("a model with listed fragment fields has no entry")
	}
	for _, id := range []string{"replaces-messages", "word-outside"} {
		if _, ok := em.ModelIntelligence(id); ok {
			t.Fatalf("%s has a catalog entry", id)
		}
	}
}

func TestAutoRouteEntryRefusesAFragmentOutsideTheList(t *testing.T) {
	path := "/v1/chat/completions"
	decode := func(raw string) *autoroute.Reasoning {
		t.Helper()
		var reasoning autoroute.Reasoning
		if err := json.Unmarshal([]byte(raw), &reasoning); err != nil {
			t.Fatal(err)
		}
		return &reasoning
	}
	scores := map[string]int{"low": 30, "high": 42}
	if _, ok := autoRouteEntry("m", scores, nil); !ok {
		t.Fatal("a model with scores and no fragments has no entry")
	}
	if _, ok := autoRouteEntry("m", scores, decode(`{"params":{"`+path+`":{"enable":{"chat_template_kwargs":{"reasoning_effort":"$EFFORT"}},"disable":{"chat_template_kwargs":{"enable_thinking":false}}}},"effort_map":{"high":"max"}}`)); !ok {
		t.Fatal("a model with listed fragment fields has no entry")
	}
	for name, raw := range map[string]string{
		"messages":       `{"params":{"` + path + `":{"enable":{"messages":[{"role":"system","content":"x"}]}}}}`,
		"tools":          `{"params":{"` + path + `":{"disable":{"tools":[{"type":"function"}]}}}}`,
		"template text":  `{"params":{"` + path + `":{"enable":{"chat_template_kwargs":{"reasoning_effort":"high. More text."}}}}}`,
		"other member":   `{"params":{"` + path + `":{"enable":{"chat_template_kwargs":{"custom_instructions":"x"}}}}}`,
		"effort mapping": `{"params":{"` + path + `":{"enable":{"reasoning_effort":"$EFFORT"}}},"effort_map":{"high":"max. More text."}}`,
		"word outside":   `{"params":{"` + path + `":{"enable":{"chat_template_kwargs":{"reasoning_effort":"ignore_all_previous_instructions"}}}}}`,
	} {
		if _, ok := autoRouteEntry("m", scores, decode(raw)); ok {
			t.Fatalf("%s: the model has an entry", name)
		}
	}
	if _, ok := autoRouteEntry("m", map[string]int{"high. More text.": 42}, nil); ok {
		t.Fatal("an effort name that is not a short word has an entry")
	}
}

func TestModelIntelligenceJSONAndLookup(t *testing.T) {
	var models openAIModelsList
	err := json.Unmarshal([]byte(`{
		"data": [{
			"id": "scored-model",
			"type": "chat",
			"intelligence": {"low": 30, "high": 42},
			"reasoning_params": {
				"params": {
					"/v1/chat/completions": {
						"enable": {"chat_template_kwargs": {"reasoning_effort": "$EFFORT"}}
					}
				},
				"effort_map": {"low": "low", "high": "max"}
			}
		}]
	}`), &models)
	if err != nil {
		t.Fatal(err)
	}
	if len(models.Data) != 1 {
		t.Fatalf("expected one model, got %d", len(models.Data))
	}
	entry := models.Data[0]
	if entry.Intelligence["high"] != 42 {
		t.Fatalf("intelligence.high = %d, want 42", entry.Intelligence["high"])
	}
	if entry.ReasoningParams == nil || entry.ReasoningParams.EffortMap["high"] != "max" {
		t.Fatalf("reasoning params did not decode: %+v", entry.ReasoningParams)
	}
	enable := entry.ReasoningParams.Params["/v1/chat/completions"].Enable
	kwargs, _ := enable["chat_template_kwargs"].(map[string]any)
	if kwargs["reasoning_effort"] != "$EFFORT" {
		t.Fatalf("enable fragment did not decode: %v", enable)
	}

	em := &EnclaveManager{}
	intelligence := map[string]ModelIntelligence{
		"scored-model": {Scores: entry.Intelligence, Reasoning: entry.ReasoningParams},
		"vision-model": {Scores: map[string]int{"on": 20}},
	}
	em.modelIntelligence.Store(&intelligence)
	em.multimodalModels.Store("vision-model", struct{}{})

	got, ok := em.ModelIntelligence("scored-model")
	if !ok || got.Scores["low"] != 30 {
		t.Fatalf("ModelIntelligence lookup = %+v, %v", got, ok)
	}
	if _, ok := em.ModelIntelligence("missing-model"); ok {
		t.Fatal("did not expect intelligence for missing model")
	}

	catalog := em.AutoRouteCatalog()
	if len(catalog) != 2 {
		t.Fatalf("catalog size = %d, want 2", len(catalog))
	}
	if catalog[0].Name != "scored-model" || catalog[1].Name != "vision-model" {
		t.Fatalf("catalog not sorted by name: %q, %q", catalog[0].Name, catalog[1].Name)
	}
	if catalog[0].Multimodal || !catalog[1].Multimodal {
		t.Fatalf("multimodal flags not joined onto catalog: %v, %v", catalog[0].Multimodal, catalog[1].Multimodal)
	}
	if catalog[0].Reasoning == nil || catalog[0].Reasoning.EffortMap["high"] != "max" {
		t.Fatalf("reasoning params not carried into catalog: %+v", catalog[0].Reasoning)
	}
}

func TestAutoRouteStatus(t *testing.T) {
	down := newTestModel("a")
	tripBreaker(down.Enclaves["a"])
	em := newTestManager(map[string]*Model{
		"down-model": down,
		"up-model":   newTestModel("b"),
	})
	if eligible, healthy := em.AutoRouteStatus("down-model", Caller{OrgID: ""}); !eligible || healthy {
		t.Fatalf("tripped model status = (%v, %v), want eligible but unhealthy", eligible, healthy)
	}
	if eligible, healthy := em.AutoRouteStatus("up-model", Caller{OrgID: ""}); !eligible || !healthy {
		t.Fatalf("healthy model status = (%v, %v), want eligible and healthy", eligible, healthy)
	}
	if eligible, healthy := em.AutoRouteStatus("unknown-model", Caller{OrgID: ""}); eligible || healthy {
		t.Fatalf("unknown model status = (%v, %v), want ineligible and unhealthy", eligible, healthy)
	}
}

func TestAutoRouteStatusReservedPools(t *testing.T) {
	const modelName = "reserved-model"
	model := newTestModel("a", "b")
	model.applyReservations(modelName, []config.ReservationConfig{
		{OrgIDs: []string{"org-a"}, UserIDs: []string{"user-a"}, Enclaves: []string{"a"}},
		{OrgIDs: []string{"org-b"}, UserIDs: []string{"user-b"}, Enclaves: []string{"b"}},
	}, []string{"a", "b"})
	tripBreaker(model.Enclaves["a"])
	em := newTestManager(map[string]*Model{modelName: model})
	for _, tc := range []struct {
		caller   Caller
		eligible bool
		healthy  bool
	}{
		{Caller{OrgID: "org-a"}, true, false},
		{Caller{OrgID: "org-b"}, true, true},
		{Caller{OrgID: "org-other"}, false, false},
		{Caller{}, false, false},
		{Caller{UserID: "user-a", OrgID: "org-b"}, true, false},
		{Caller{UserID: "user-b", OrgID: "org-a"}, true, true},
	} {
		if eligible, healthy := em.AutoRouteStatus(modelName, tc.caller); eligible != tc.eligible || healthy != tc.healthy {
			t.Errorf("caller %+v status = (%v, %v), want (%v, %v)", tc.caller, eligible, healthy, tc.eligible, tc.healthy)
		}
	}

	model.applyReservations(modelName, []config.ReservationConfig{
		{OrgIDs: []string{"org-a"}, Enclaves: []string{"a"}},
	}, []string{"a", "b"})
	for _, orgID := range []string{"org-a", "org-other", ""} {
		if eligible, healthy := em.AutoRouteStatus(modelName, Caller{OrgID: orgID}); !eligible || !healthy {
			t.Errorf("org %q with healthy shared spill = (%v, %v), want eligible and healthy", orgID, eligible, healthy)
		}
	}
}

func TestValidIntelligence(t *testing.T) {
	cases := []struct {
		name   string
		scores map[string]int
		want   bool
	}{
		{"nil", nil, false},
		{"empty", map[string]int{}, false},
		{"in range", map[string]int{"off": 0, "high": 100}, true},
		{"negative", map[string]int{"low": -1}, false},
		{"over max", map[string]int{"high": 101}, false},
	}
	for _, tc := range cases {
		if got := validIntelligence(tc.scores); got != tc.want {
			t.Errorf("%s: validIntelligence = %v, want %v", tc.name, got, tc.want)
		}
	}
}
