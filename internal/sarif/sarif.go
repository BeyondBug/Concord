// Package sarif flattens SARIF 2.1.0 logs into one result per reported problem.
// It follows benchmark/score.py so the worker and the benchmark read logs the same way.
package sarif

import (
	"encoding/json"
	"errors"
	"net/url"
	"path"
	"regexp"
	"strings"
)

// Result is one problem a tool reported.
type Result struct {
	Tool      string // lower case driver name
	RuleID    string
	Level     string // error, warning, note or none
	Message   string
	File      string // relative to the scanned root; empty when the tool gave no usable location
	StartLine int
	EndLine   int
}

type artifactLocation struct {
	URI       *string `json:"uri"`
	URIBaseID string  `json:"uriBaseId"`
	Index     *int    `json:"index"`
}

type log struct {
	Version string `json:"version"`
	Runs    []struct {
		Tool struct {
			Driver struct {
				Name string `json:"name"`
			} `json:"driver"`
		} `json:"tool"`
		Artifacts []struct {
			Location artifactLocation `json:"location"`
		} `json:"artifacts"`
		Bases   map[string]artifactLocation `json:"originalUriBaseIds"`
		Results []struct {
			RuleID string `json:"ruleId"`
			Rule   struct {
				ID string `json:"id"`
			} `json:"rule"`
			Kind    string `json:"kind"`
			Level   string `json:"level"`
			Message struct {
				Text string `json:"text"`
			} `json:"message"`
			Locations []struct {
				Physical struct {
					Artifact artifactLocation `json:"artifactLocation"`
					Region   struct {
						StartLine int `json:"startLine"`
						EndLine   int `json:"endLine"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
		} `json:"results"`
	} `json:"runs"`
}

var (
	scheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]+:`) // two or more letters, so C:/x stays a path
	drive  = regexp.MustCompile(`^/?[A-Za-z]:/`)
)

// Parse reads a SARIF 2.1.0 log. root is the directory the tool scanned
// (for example /src in the sandbox); paths under it become relative.
func Parse(data []byte, root string) ([]Result, error) {
	var doc log
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	if doc.Version != "2.1.0" {
		return nil, errors.New("not a SARIF 2.1.0 log")
	}
	var out []Result
	for _, run := range doc.Runs {
		tool := strings.ToLower(run.Tool.Driver.Name)
		if tool == "" {
			tool = "unknown"
		}
		for _, res := range run.Results {
			if res.Kind == "pass" || res.Kind == "notApplicable" {
				continue // not a problem report (SARIF 3.27.9)
			}
			r := Result{Tool: tool, RuleID: res.RuleID, Level: res.Level, Message: res.Message.Text}
			if r.RuleID == "" {
				r.RuleID = res.Rule.ID
			}
			if r.Level == "" {
				r.Level = "warning" // the SARIF default
			}
			if len(res.Locations) > 0 {
				phys := res.Locations[0].Physical
				art := phys.Artifact
				if art.URI == nil && art.Index != nil && *art.Index >= 0 && *art.Index < len(run.Artifacts) {
					// A location may point into run.artifacts instead of repeating the URI.
					indexed := run.Artifacts[*art.Index].Location
					art.URI = indexed.URI
					if art.URIBaseID == "" {
						art.URIBaseID = indexed.URIBaseID
					}
				}
				if art.URI != nil && *art.URI != "" {
					r.File = relative(resolveBase(*art.URI, art.URIBaseID, run.Bases), root)
					r.StartLine = max(phys.Region.StartLine, 1)
					r.EndLine = max(phys.Region.EndLine, r.StartLine)
				}
			}
			out = append(out, r)
		}
	}
	return out, nil
}

// resolveBase prefixes uri with its uriBaseId chain (SARIF 3.14.14).
func resolveBase(uri, baseID string, bases map[string]artifactLocation) string {
	seen := map[string]bool{}
	for baseID != "" && !scheme.MatchString(uri) {
		base, ok := bases[baseID]
		if !ok || seen[baseID] {
			break // unknown or cyclic base: keep what we have, as the spec allows
		}
		seen[baseID] = true
		prefix := ""
		if base.URI != nil {
			prefix = *base.URI
		}
		if prefix != "" && !strings.HasSuffix(prefix, "/") {
			prefix += "/"
		}
		uri, baseID = prefix+uri, base.URIBaseID
	}
	return uri
}

// relative turns a (percent-encoded) SARIF URI into a clean path under root,
// or "" when it is absolute and outside root.
func relative(uri, root string) string {
	p := uri
	if scheme.MatchString(uri) {
		parsed, err := url.Parse(uri)
		if err != nil {
			return ""
		}
		p = parsed.Path
	} else if unescaped, err := url.PathUnescape(uri); err == nil {
		p = unescaped
	}
	p = strings.ReplaceAll(p, `\`, "/")
	if drive.MatchString(p) {
		p = strings.TrimPrefix(p, "/") // file:///C:/x parses to /C:/x
	}
	p = path.Clean(p)
	if root != "" {
		r := strings.TrimSuffix(path.Clean(strings.ReplaceAll(root, `\`, "/")), "/")
		if p == r {
			p = ""
		} else if strings.HasPrefix(p, r+"/") {
			p = p[len(r)+1:]
		}
	}
	if strings.HasPrefix(p, "/") || drive.MatchString(p) || p == ".." || strings.HasPrefix(p, "../") {
		return ""
	}
	if p == "." {
		return ""
	}
	return strings.TrimPrefix(p, "./")
}
