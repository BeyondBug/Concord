package sarif

import "testing"

func TestParse(t *testing.T) {
	log := `{"version":"2.1.0","runs":[{
	  "tool":{"driver":{"name":"Checkov"}},
	  "artifacts":[{"location":{"uri":"modules/s3.tf","uriBaseId":"SRC"}}],
	  "originalUriBaseIds":{"SRC":{"uri":"file:///src/"}},
	  "results":[
	    {"ruleId":"CKV_AWS_20","level":"error","message":{"text":"public bucket"},
	     "locations":[{"physicalLocation":{"artifactLocation":{"uri":"/src/main.tf"},"region":{"startLine":3,"endLine":9}}}]},
	    {"rule":{"id":"CKV_AWS_18"},"locations":[{"physicalLocation":{"artifactLocation":{"index":0},"region":{"startLine":5}}}]},
	    {"ruleId":"R3","locations":[{"physicalLocation":{"artifactLocation":{"uri":"file:///src/a%20b/c.tf"}}}]},
	    {"ruleId":"R4","locations":[{"physicalLocation":{"artifactLocation":{"uri":"/etc/passwd"}}}]},
	    {"ruleId":"R5","locations":[{"physicalLocation":{"artifactLocation":{"uri":"../outside.tf"}}}]},
	    {"ruleId":"R6"},
	    {"ruleId":"PASS","kind":"pass"}
	  ]}]}`
	got, err := Parse([]byte(log), "/src")
	if err != nil {
		t.Fatal(err)
	}
	want := []Result{
		{"checkov", "CKV_AWS_20", "error", "public bucket", "main.tf", 3, 9},
		{"checkov", "CKV_AWS_18", "warning", "", "modules/s3.tf", 5, 5},
		{"checkov", "R3", "warning", "", "a b/c.tf", 1, 1},
		{"checkov", "R4", "warning", "", "", 1, 1},
		{"checkov", "R5", "warning", "", "", 1, 1},
		{"checkov", "R6", "warning", "", "", 0, 0},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d results: %+v", len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("result %d = %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestParseRejectsOtherVersions(t *testing.T) {
	for _, log := range []string{`{"version":"2.0.0","runs":[]}`, `[`, `{}`} {
		if _, err := Parse([]byte(log), ""); err == nil {
			t.Errorf("%s: expected an error", log)
		}
	}
}

func TestResolveBaseStopsOnCycles(t *testing.T) {
	a, b := "a/", "b/"
	bases := map[string]artifactLocation{"A": {URI: &a, URIBaseID: "B"}, "B": {URI: &b, URIBaseID: "A"}}
	if got := resolveBase("x.tf", "A", bases); got != "b/a/x.tf" {
		t.Fatalf("got %q", got)
	}
}
