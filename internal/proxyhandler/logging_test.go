package proxyhandler

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"testing"
)

func TestLogRequest_EmitsExpectedFields(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))

	LogRequest(logger, RequestLog{
		Method:        "GET",
		Scheme:        "https",
		Host:          "api.example.com",
		Path:          "/v1/users",
		MatchedRule:   "*.example.com",
		Status:        200,
		LatencyMs:     42,
		RemoteAddr:    "10.0.0.1:5555",
		RequestBytes:  100,
		ResponseBytes: 200,
	})

	var entry map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("unmarshal log line: %v", err)
	}

	want := map[string]interface{}{
		"method":       "GET",
		"scheme":       "https",
		"host":         "api.example.com",
		"path":         "/v1/users",
		"matched_rule": "*.example.com",
		"remote_addr":  "10.0.0.1:5555",
	}
	for k, v := range want {
		if entry[k] != v {
			t.Errorf("field %q = %v, want %v", k, entry[k], v)
		}
	}
	if entry["status"].(float64) != 200 {
		t.Errorf("status = %v, want 200", entry["status"])
	}
}

func TestLogRequest_NoMatchedRuleLogsDash(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))

	LogRequest(logger, RequestLog{Method: "GET", Scheme: "http", Host: "unknown.com"})

	var entry map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("unmarshal log line: %v", err)
	}
	if entry["matched_rule"] != "-" {
		t.Errorf("matched_rule = %v, want \"-\"", entry["matched_rule"])
	}
}

func TestLogRequest_EmitsTransparentField(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&buf, nil))

	LogRequest(logger, RequestLog{Method: "GET", Scheme: "https", Host: "api.example.com", Transparent: true})

	var entry map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatalf("unmarshal log line: %v", err)
	}
	if entry["transparent"] != true {
		t.Errorf("transparent = %v, want true", entry["transparent"])
	}
}
