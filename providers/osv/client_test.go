package osv

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/jarcoal/httpmock"
	"github.com/stretchr/testify/assert"
)

const testPurl = "pkg:pypi/jinja2@2.4.1"

func mockOSV(t *testing.T) {
	t.Helper()
	wait, maxWait := client.RetryWaitTime, client.RetryMaxWaitTime
	client.SetRetryWaitTime(time.Millisecond).SetRetryMaxWaitTime(2 * time.Millisecond)
	httpmock.ActivateNonDefault(client.GetClient())
	t.Cleanup(func() {
		httpmock.DeactivateAndReset()
		client.SetRetryWaitTime(wait).SetRetryMaxWaitTime(maxWait)
	})
}

func TestProvider_Scan(t *testing.T) {
	mockOSV(t)
	httpmock.RegisterResponder("POST", batchURL, httpmock.NewStringResponder(200,
		`{"results":[{},{"vulns":[{"id":"GHSA-462w-v97r-4m45"},{"id":"GHSA-none"}]}]}`))
	httpmock.RegisterResponder("GET", vulnURL+"GHSA-462w-v97r-4m45", httpmock.NewStringResponder(200,
		`{"id":"GHSA-462w-v97r-4m45","summary":"Sandbox escape","details":"Details","aliases":["PYSEC-2019-217","CVE-2019-10906"],"database_specific":{"severity":"HIGH","cwe_ids":["CWE-693"]}}`))
	httpmock.RegisterResponder("GET", vulnURL+"GHSA-none", httpmock.NewStringResponder(200, `{"id":"GHSA-none"}`))

	packages, err := Provider{}.Scan([]string{"pkg:pypi/safe@1.0.0", testPurl}, nil)
	assert.NoError(t, err)
	assert.Len(t, packages, 1)
	assert.Equal(t, testPurl, packages[0].Purl)
	assert.Len(t, packages[0].Vulnerabilities, 2)

	first := packages[0].Vulnerabilities[0]
	assert.Equal(t, "CVE-2019-10906", first.ID)
	assert.Equal(t, "Sandbox escape", first.Title)
	assert.Equal(t, "Details", first.Description)
	assert.Equal(t, "HIGH", first.Severity)
	assert.Equal(t, "PYSEC-2019-217,CVE-2019-10906", first.Cve)

	second := packages[0].Vulnerabilities[1]
	assert.Equal(t, "GHSA-none", second.ID)
	assert.Equal(t, "UNSPECIFIED", second.Severity)
	assert.Equal(t, "NOT PROVIDED", second.Cve)
}

func TestProvider_BadResponse(t *testing.T) {
	mockOSV(t)
	httpmock.RegisterResponder("POST", batchURL, httpmock.NewStringResponder(500, ""))

	_, err := Provider{}.Scan([]string{testPurl}, nil)
	assert.ErrorContains(t, err, "osv.dev batched request failed: unexpected status code: 500")
	assert.Equal(t, 4, httpmock.GetTotalCallCount())
}

func TestProvider_BadVulnerabilityResponse(t *testing.T) {
	mockOSV(t)
	httpmock.RegisterResponder("POST", batchURL, httpmock.NewStringResponder(200, `{"results":[{"vulns":[{"id":"GHSA-gone"}]}]}`))
	httpmock.RegisterResponder("GET", vulnURL+"GHSA-gone", httpmock.NewStringResponder(404, ""))

	_, err := Provider{}.Scan([]string{testPurl}, nil)
	assert.ErrorContains(t, err, "osv.dev hydration request failed: GHSA-gone: unexpected status code: 404")
}

func TestFindIDs_Retries(t *testing.T) {
	mockOSV(t)
	httpmock.RegisterResponder("POST", batchURL, httpmock.NewStringResponder(503, "").
		Then(httpmock.NewStringResponder(200, `{"results":[{"vulns":[{"id":"A"}]}]}`)))

	ids, err := findIDs([]string{testPurl})
	assert.NoError(t, err)
	assert.Equal(t, [][]string{{"A"}}, ids)
}

func TestFindIDs_PagesAndBatches(t *testing.T) {
	mockOSV(t)
	purls := make([]string, maxBatchSize+1)
	for i := range purls {
		purls[i] = fmt.Sprintf("pkg:npm/p@%d", i)
	}
	httpmock.RegisterResponder("POST", batchURL, func(r *http.Request) (*http.Response, error) {
		var request batchRequest
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			return nil, err
		}
		assert.LessOrEqual(t, len(request.Queries), maxBatchSize)
		results := make([]map[string]interface{}, len(request.Queries))
		for i, q := range request.Queries {
			results[i] = map[string]interface{}{"vulns": []map[string]string{{"id": q.Package.Purl + q.PageToken}}}
			if q.Package.Purl == purls[0] && q.PageToken == "" {
				results[i]["next_page_token"] = "-page2"
			}
		}
		return httpmock.NewJsonResponse(200, map[string]interface{}{"results": results})
	})

	ids, err := findIDs(purls)
	assert.NoError(t, err)
	assert.Equal(t, []string{purls[0], purls[0] + "-page2"}, ids[0])
	assert.Equal(t, []string{purls[maxBatchSize]}, ids[maxBatchSize])
	assert.Equal(t, 2, httpmock.GetTotalCallCount())
}

func TestFindIDs_WrongResultCount(t *testing.T) {
	mockOSV(t)
	httpmock.RegisterResponder("POST", batchURL, httpmock.NewStringResponder(200, `{"results":[]}`))

	_, err := findIDs([]string{testPurl})
	assert.ErrorContains(t, err, "expected 1 results but received 0")
}
