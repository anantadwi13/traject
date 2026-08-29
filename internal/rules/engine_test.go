package rules

import (
	"testing"

	"github.com/anantadwi13/traject/internal/config"
)

func TestEngine_LookupDelegatesToCurrentRuleSet(t *testing.T) {
	rs, err := Compile(&config.RawRules{Rules: []config.RawRule{
		{
			Match:  config.Matcher{Host: "api.internal.com"},
			Inject: &config.InjectRule{Request: &config.InjectSpec{Headers: map[string]string{"X-Env": "v1"}}},
		},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	e := NewEngine(rs)

	d := e.Lookup("http", "api.internal.com", "/", "GET")
	if d.RequestHeaders.Get("X-Env") != "v1" {
		t.Fatalf("Lookup before swap = %+v", d)
	}
}

func TestEngine_SwapReplacesActiveRuleSet(t *testing.T) {
	rsV1, err := Compile(&config.RawRules{Rules: []config.RawRule{
		{
			Match:  config.Matcher{Host: "api.internal.com"},
			Inject: &config.InjectRule{Request: &config.InjectSpec{Headers: map[string]string{"X-Env": "v1"}}},
		},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	rsV2, err := Compile(&config.RawRules{Rules: []config.RawRule{
		{
			Match:  config.Matcher{Host: "api.internal.com"},
			Inject: &config.InjectRule{Request: &config.InjectSpec{Headers: map[string]string{"X-Env": "v2"}}},
		},
	}})
	if err != nil {
		t.Fatalf("Compile: %v", err)
	}
	e := NewEngine(rsV1)

	e.Swap(rsV2)

	d := e.Lookup("http", "api.internal.com", "/", "GET")
	if d.RequestHeaders.Get("X-Env") != "v2" {
		t.Fatalf("Lookup after swap = %+v, want v2", d)
	}
}
