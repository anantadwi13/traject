package rules

import (
	"net/http"
	"sync/atomic"
)

// Engine holds the currently active RuleSet and allows it to be swapped
// atomically (e.g. by the reload poller) without locking readers.
type Engine struct {
	current atomic.Pointer[RuleSet]
}

// NewEngine creates an Engine starting with the given RuleSet.
func NewEngine(initial *RuleSet) *Engine {
	e := &Engine{}
	e.current.Store(initial)
	return e
}

// Lookup delegates to the currently active RuleSet.
func (e *Engine) Lookup(hostname string) (http.Header, string, bool) {
	return e.current.Load().Lookup(hostname)
}

// Swap atomically replaces the active RuleSet.
func (e *Engine) Swap(rs *RuleSet) {
	e.current.Store(rs)
}
