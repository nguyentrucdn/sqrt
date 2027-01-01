package deps

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"sqrt/internal/model"
)

const maxList = 20 << 20

// markExploited flags findings on CISA's list of flaws used in real attacks.
func (c Check) markExploited(ctx context.Context, findings []model.Finding) model.Coverage {
	cov := model.Coverage{Part: kevPart, Status: model.Completed}
	exploited, err := c.exploited(ctx)
	if err != nil {
		cov.Status, cov.Detail = model.Failed, err.Error()
		return cov
	}
	for i := range findings {
		// Evidence ends with " (ID, ID, ...)". The package name before it is untrusted.
		e := findings[i].Evidence
		ids := strings.TrimSuffix(e[strings.LastIndex(e, " (")+2:], ")")
		for _, id := range strings.Split(ids, ", ") {
			if exploited[id] {
				findings[i].KnownExploited = true
				findings[i].Why += " Attackers are known to use this flaw."
			}
		}
	}
	return cov
}

func (c Check) exploited(ctx context.Context) (map[string]bool, error) {
	b, err := c.Guard.Get(ctx, c.KEVURL, maxList)
	if err != nil {
		return nil, err
	}
	var list struct {
		Vulnerabilities []struct {
			CVE string `json:"cveID"`
		}
	}
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, err
	}
	if len(list.Vulnerabilities) == 0 {
		return nil, errors.New("the list is empty")
	}
	set := map[string]bool{}
	for _, v := range list.Vulnerabilities {
		set[v.CVE] = true
	}
	return set, nil
}
