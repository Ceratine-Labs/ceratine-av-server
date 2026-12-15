// Package engine implements the original Ceratine raw-file rule semantics.
// It does not execute samples, interpret YARA, extract archives or remediate files.
// Production callers must use an isolated worker; the in-memory API is also used
// by deterministic tests and the publisher's rule validation.
package engine

import (
	"context"
	"errors"
	"time"
)

const (
	EngineID             = "ceratine-native"
	Semantics            = "ceratine-native/1"
	Format               = "ceratine-rules-v1"
	Coverage             = "raw-files-v1"
	MaxRulesBytes        = 1 << 20
	MaxFileBytes         = 32 << 20
	MaxWork       uint64 = 100_000_000
	MaxMatches           = 200
	MaxErrors            = 50
)

type Truth string

const (
	False   Truth = "false"
	True    Truth = "true"
	Unknown Truth = "unknown"
)

// Result describes these exact snapshot bytes, never the current state of a path.
type Result struct {
	Engine     string           `json:"engine"`
	Semantics  string           `json:"semantics"`
	Coverage   string           `json:"coverage"`
	SHA256     string           `json:"sha256"`
	Bytes      int              `json:"bytes"`
	Outcome    string           `json:"outcome"`
	Matches    []string         `json:"matches"`
	RuleValues map[string]Truth `json:"rule_values"`
	Errors     []string         `json:"errors"`
	Work       uint64           `json:"work"`
}

type Limits struct {
	// Zero selects the ceiling. A caller may lower a ceiling, never raise it.
	Work    uint64
	Timeout time.Duration
	Matches int
	Errors  int
}

var ErrWork = errors.New("native evaluation work limit reached")

type byteTest struct{ value, mask byte }
type token struct {
	bytes    []byteTest
	min, max int
	gap      bool
}
type pattern struct {
	tokens   []token
	min, max int
}
type condition struct {
	op, id, value        string
	offset, width, count int
	number               uint64
	args                 []*condition
	patterns             []string
}
type rule struct {
	id        string
	private   bool
	patterns  map[string]*pattern
	condition *condition
}

// Program is immutable after Compile and safe for concurrent evaluation.
type Program struct {
	rules          map[string]*rule
	order          []string
	artifactSHA256 string
}

func (p *Program) ArtifactSHA256() string { return p.artifactSHA256 }

func (p *Program) DetectionIDs() []string {
	ids := []string{}
	for _, id := range p.order {
		if !p.rules[id].private {
			ids = append(ids, id)
		}
	}
	return ids
}

type budget struct {
	ctx       context.Context
	max, used uint64
	stopped   error
}

func (b *budget) spend(n uint64) bool {
	if b.stopped != nil {
		return false
	}
	if err := b.ctx.Err(); err != nil {
		b.stopped = err
		return false
	}
	if n > b.max-b.used {
		b.stopped = ErrWork
		return false
	}
	b.used += n
	return true
}
