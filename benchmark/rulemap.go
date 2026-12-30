// Package benchmark exposes the benchmark's rule map to the Go triage gate,
// so deduplication groups results the same way the scorer does.
package benchmark

import _ "embed"

// RuleMap is rulemap.yaml: tool name, then rule ID, then issue class.
//
//go:embed rulemap.yaml
var RuleMap []byte
