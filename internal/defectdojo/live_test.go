package defectdojo_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/BeyondBug/Concord/internal/defectdojo"
	"github.com/BeyondBug/Concord/internal/findings"
	"github.com/BeyondBug/Concord/internal/testdb"
)

// Two failed checks in a Checkov JSON report, as DefectDojo's Checkov parser reads it.
const checkovReport = `{"check_type":"terraform","results":{"failed_checks":[
 {"check_id":"CKV_AWS_20","check_name":"S3 Bucket has an ACL defined which allows public READ access.","file_path":"/main.tf","file_line_range":[1,5],"resource":"aws_s3_bucket.data","severity":"HIGH"},
 {"check_id":"CKV_AWS_19","check_name":"Ensure the S3 bucket has server-side-encryption enabled","file_path":"/main.tf","file_line_range":[1,5],"resource":"aws_s3_bucket.data","severity":"LOW"}
]}}`

// TestAgainstDefectDojo runs Sync against a real DefectDojo (CI starts one).
func TestAgainstDefectDojo(t *testing.T) {
	base := os.Getenv("CONCORD_TEST_DEFECTDOJO_URL")
	if base == "" {
		t.Skip("set CONCORD_TEST_DEFECTDOJO_URL, _USER and _PASSWORD to test against a real DefectDojo")
	}
	pool := testdb.Pool(t)
	call := func(method, path, token, contentType string, body []byte, out any) {
		t.Helper()
		request, _ := http.NewRequestWithContext(t.Context(), method, strings.TrimRight(base, "/")+path, bytes.NewReader(body))
		request.Header.Set("Content-Type", contentType)
		if token != "" {
			request.Header.Set("Authorization", "Token "+token)
		}
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		if response.StatusCode/100 != 2 {
			t.Fatalf("%s %s: HTTP %d", method, path, response.StatusCode)
		}
		if err := json.NewDecoder(response.Body).Decode(out); err != nil {
			t.Fatal(err)
		}
	}

	var login struct{ Token string }
	credentials, _ := json.Marshal(map[string]string{
		"username": os.Getenv("CONCORD_TEST_DEFECTDOJO_USER"), "password": os.Getenv("CONCORD_TEST_DEFECTDOJO_PASSWORD")})
	call(http.MethodPost, "/api/v2/api-token-auth/", "", "application/json", credentials, &login)

	// Let DefectDojo's own parser create the findings.
	var form bytes.Buffer
	writer := multipart.NewWriter(&form)
	for key, value := range map[string]string{"scan_type": "Checkov Scan", "product_type_name": "Concord CI",
		"product_name": "concord-ci-" + strings.ToLower(t.Name()), "engagement_name": "ci", "auto_create_context": "true",
		"active": "true", "verified": "false", "minimum_severity": "Info"} {
		_ = writer.WriteField(key, value)
	}
	file, _ := writer.CreateFormFile("file", "checkov.json")
	_, _ = file.Write([]byte(checkovReport))
	_ = writer.Close()
	var imported struct {
		ProductID int `json:"product_id"`
	}
	call(http.MethodPost, "/api/v2/import-scan/", login.Token, writer.FormDataContentType(), form.Bytes(), &imported)

	client := defectdojo.Client{URL: base, Token: login.Token}
	report, err := defectdojo.Sync(t.Context(), client, pool, imported.ProductID, "o/r", findings.DefaultTriage)
	if err != nil {
		t.Fatal(err)
	}
	if report != (defectdojo.Report{Read: 2, Triaged: 2, WrittenBack: 2}) {
		t.Fatalf("first sync: %+v", report)
	}

	active, err := client.ActiveFindings(t.Context(), imported.ProductID)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range active {
		if r := defectdojo.Result(f); r.Tool != "checkov" || r.File != "main.tf" || r.StartLine != 1 {
			t.Errorf("finding %d read back as %+v", f.ID, r)
		}
		if !slices.ContainsFunc(f.Tags, func(tag string) bool { return strings.HasPrefix(tag, defectdojo.TagPrefix) }) {
			t.Errorf("finding %d has no Concord tag: %v", f.ID, f.Tags)
		}
		var notes struct {
			Notes []struct{ Entry string } `json:"notes"`
		}
		call(http.MethodGet, fmt.Sprintf("/api/v2/findings/%d/notes/", f.ID), login.Token, "application/json", nil, &notes)
		if len(notes.Notes) != 1 || !strings.HasPrefix(notes.Notes[0].Entry, "Concord triage of finding F-") {
			t.Errorf("finding %d notes: %+v", f.ID, notes.Notes)
		}
	}

	report, err = defectdojo.Sync(t.Context(), client, pool, imported.ProductID, "o/r", findings.DefaultTriage)
	if err != nil || report != (defectdojo.Report{Read: 2, Skipped: 2}) {
		t.Fatalf("second sync: %+v %v", report, err)
	}
}
