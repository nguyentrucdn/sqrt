// Package model holds the data shared by every part of the scanner.
package model

// Level is a severity or an overall rating.
type Level string

const (
	Low      Level = "LOW"
	Medium   Level = "MEDIUM"
	High     Level = "HIGH"
	Critical Level = "CRITICAL"
)

// Rank orders levels from lowest to highest. Unknown levels rank 0.
func (l Level) Rank() int {
	switch l {
	case Low:
		return 1
	case Medium:
		return 2
	case High:
		return 3
	case Critical:
		return 4
	}
	return 0
}

// Confidence says how a finding was established.
type Confidence string

const (
	Confirmed   Confidence = "CONFIRMED"
	Likely      Confidence = "LIKELY"
	AISuspected Confidence = "AI_SUSPECTED"
)

// Status says whether a part of the scan ran.
type Status string

const (
	Completed Status = "completed"
	Skipped   Status = "skipped"
	Failed    Status = "failed"
)

// Mode is why the user is scanning: their own app, or one they may use.
type Mode string

const (
	Own Mode = "own"
	Vet Mode = "vet"
)

// SchemaVersion is the version of the JSON result format.
const SchemaVersion = "1.2"

// Target is what the user asked to scan.
type Target struct {
	Raw     string `json:"raw"`
	Kind    string `json:"kind"` // folder, github, npm or pypi
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
	Commit  string `json:"commit,omitempty"`
}

// Snapshot is the fetched target. Nothing may write to Root.
type Snapshot struct {
	Root    string       `json:"root"`
	Target  Target       `json:"target"`
	Notes   []string     `json:"notes,omitempty"` // content that was not fetched or unpacked
	Cleanup func() error `json:"-"`               // never nil
}

// Location points at a place in the target.
type Location struct {
	File string `json:"file,omitempty"`
	Line int    `json:"line,omitempty"`
}

// Finding is a possible problem.
type Finding struct {
	ID             string     `json:"id"`
	Class          string     `json:"class"` // class ID in docs/roadmap.md
	Title          string     `json:"title"`
	Evidence       string     `json:"evidence"`
	Why            string     `json:"why"`
	Fix            string     `json:"fix"`
	Producer       string     `json:"producer"`
	Severity       Level      `json:"severity"`
	Confidence     Confidence `json:"confidence"`
	Location       Location   `json:"location"`
	Repeat         string     `json:"repeat,omitempty"` // the command that shows a live finding again
	KnownExploited bool       `json:"known_exploited"`
	Malicious      bool       `json:"malicious"`
	// Experimental is set by the core: this class has not passed the tests for a core class yet.
	Experimental bool `json:"experimental,omitempty"`
}

// CoreClasses are the classes in docs/roadmap.md that are tested with vulnerable and fixed samples.
// The tests are listed in test/classes_live_test.go.
var CoreClasses = []string{"A1", "A2", "A3", "A9", "A10", "B1", "B2", "B3", "B5", "B6", "B7", "D1", "E1", "E2", "E3", "E5", "F1", "F2", "F3", "I4", "L1", "L2"}

// Fact is something observed, without a judgement. Path rules join facts and findings.
type Fact struct {
	Kind     string   `json:"kind"`
	Detail   string   `json:"detail,omitempty"`
	Producer string   `json:"producer"`
	Location Location `json:"location"`
}

// Path is a way in which findings and facts can join into one attack.
type Path struct {
	ID         string     `json:"id"`
	Title      string     `json:"title"`
	Confidence Confidence `json:"confidence"` // that of the weakest step
	Critical   bool       `json:"critical,omitempty"`
	Pack       string     `json:"pack,omitempty"` // empty for ours
	Steps      []Step     `json:"steps"`
}

// Step is one part of a path.
type Step struct {
	Text       string     `json:"text"`
	From       string     `json:"from"` // the finding's ID, or fact:KIND
	Confidence Confidence `json:"confidence"`
	Location   Location   `json:"location"`
}

// Coverage records what a part of the scan did or could not do.
type Coverage struct {
	Part     string `json:"part"`
	Status   Status `json:"status"`
	Required bool   `json:"required"`
	Where    string `json:"where,omitempty"` // the route, input or test; empty for a whole part
	Detail   string `json:"detail,omitempty"`
}

// ScanResult is the one result format every report reads.
type ScanResult struct {
	SchemaVersion string            `json:"schema_version"`
	Target        Target            `json:"target"`
	Mode          Mode              `json:"mode"`
	Findings      []Finding         `json:"findings"`
	Facts         []Fact            `json:"facts,omitempty"`
	Paths         []Path            `json:"paths,omitempty"`
	Coverage      []Coverage        `json:"coverage"`
	Rating        Level             `json:"rating"`
	Incomplete    bool              `json:"incomplete"`
	Ignored       int               `json:"ignored"`
	Tools         map[string]string `json:"tools"`
	// Hidden holds places with a secret that the project chose to ignore. They are
	// not shown, but must not be sent anywhere either.
	Hidden []Location `json:"-"`
}

// Sink receives results. Parts can add to it but never remove from it.
type Sink interface {
	AddFinding(Finding)
	AddCoverage(Coverage)
	AddIgnored(n int)
}

// Facter is a sink that also takes facts.
type Facter interface{ AddFact(Fact) }

// Hider is a sink that also remembers places which must not leave this computer.
type Hider interface{ AddHidden(Location) }

// Withdrawn is the part of the coverage that names what the AI took back. Every report
// shows all of it, because a clever target could have talked the AI out of it.
const Withdrawn = "withdrawn by the AI after a second look"

// NotTested is the part of the coverage that lists what a live test left out. Without a
// Where, such a line is about a whole class or step, and every report shows it.
const NotTested = "not tested"
