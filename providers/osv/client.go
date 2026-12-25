package osv

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sync"

	"github.com/go-resty/resty/v2"
	"github.com/remeh/sizedwaitgroup"
)

const (
	batchURL      = "https://api.osv.dev/v1/querybatch"
	vulnURL       = "https://api.osv.dev/v1/vulns/"
	maxBatchSize  = 1000 // the most queries OSV.dev accepts in one request
	maxConcurrent = 25
)

type batchPackage struct {
	Purl string `json:"purl"`
}

type batchQuery struct {
	Package   batchPackage `json:"package"`
	PageToken string       `json:"page_token,omitempty"`
}

type batchRequest struct {
	Queries []batchQuery `json:"queries"`
}

type batchResponse struct {
	Results []struct {
		Vulns []struct {
			ID string `json:"id"`
		} `json:"vulns"`
		NextPageToken string `json:"next_page_token"`
	} `json:"results"`
}

// vulnerability holds the parts of an OSV.dev record that bomber uses
type vulnerability struct {
	ID               string                 `json:"id"`
	Summary          string                 `json:"summary"`
	Details          string                 `json:"details"`
	Aliases          []string               `json:"aliases"`
	DatabaseSpecific map[string]interface{} `json:"database_specific"`
}

// shouldRetry reports whether a request failed in a way that may be temporary
func shouldRetry(resp *resty.Response, err error) bool {
	return err != nil || resp.StatusCode() == http.StatusTooManyRequests || resp.StatusCode() >= http.StatusInternalServerError
}

// decode checks the status of a response and reads its JSON body into target
func decode(resp *resty.Response, target interface{}) error {
	if resp.StatusCode() != http.StatusOK {
		return fmt.Errorf("unexpected status code: %d", resp.StatusCode())
	}
	return json.Unmarshal(resp.Body(), target)
}

// findIDs returns the IDs of the vulnerabilities of each purl, in the order of the purls
func findIDs(purls []string) ([][]string, error) {
	ids := make([][]string, len(purls))
	type pending struct {
		index int
		token string
	}
	queue := make([]pending, len(purls))
	for i := range purls {
		queue[i].index = i
	}

	for len(queue) > 0 {
		batch := queue[:min(len(queue), maxBatchSize)]
		queue = queue[len(batch):]

		request := batchRequest{}
		for _, p := range batch {
			request.Queries = append(request.Queries, batchQuery{
				Package:   batchPackage{Purl: purls[p.index]},
				PageToken: p.token,
			})
		}

		resp, err := client.R().SetBody(request).Post(batchURL)
		if err != nil {
			return nil, err
		}
		var response batchResponse
		if err := decode(resp, &response); err != nil {
			return nil, err
		}
		if len(response.Results) != len(batch) {
			return nil, fmt.Errorf("expected %d results but received %d", len(batch), len(response.Results))
		}

		for i, result := range response.Results {
			index := batch[i].index
			for _, v := range result.Vulns {
				ids[index] = append(ids[index], v.ID)
			}
			if result.NextPageToken != "" {
				queue = append(queue, pending{index: index, token: result.NextPageToken})
			}
		}
	}

	return ids, nil
}

// fetchVulnerabilities retrieves the full record of each distinct vulnerability ID
func fetchVulnerabilities(ids [][]string) (map[string]vulnerability, error) {
	found := map[string]vulnerability{}
	requested := map[string]bool{}
	var firstErr error
	var mu sync.Mutex
	wg := sizedwaitgroup.New(maxConcurrent)

	for _, list := range ids {
		for _, id := range list {
			if requested[id] {
				continue
			}
			requested[id] = true
			wg.Add()
			go func() {
				defer wg.Done()
				var v vulnerability
				resp, err := client.R().Get(vulnURL + url.PathEscape(id))
				if err == nil {
					err = decode(resp, &v)
				}
				mu.Lock()
				defer mu.Unlock()
				if err != nil && firstErr == nil {
					firstErr = fmt.Errorf("%s: %w", id, err)
				}
				found[id] = v
			}()
		}
	}
	wg.Wait()

	return found, firstErr
}
