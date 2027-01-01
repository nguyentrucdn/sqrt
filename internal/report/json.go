package report

import (
	"encoding/json"
	"io"

	"sqrt/internal/model"
)

// JSON writes the full result for other programs to read.
func JSON(w io.Writer, r model.ScanResult) error {
	if r.Findings == nil {
		r.Findings = []model.Finding{}
	}
	if r.Coverage == nil {
		r.Coverage = []model.Coverage{}
	}
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(r)
}
