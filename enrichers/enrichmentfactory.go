// Package enrichers contains functionality to enrich vulnerability data from other sources
package enrichers

import (
	"fmt"

	"github.com/devops-kung-fu/bomber/enrichers/epss"
	"github.com/devops-kung-fu/bomber/enrichers/openai"
	"github.com/devops-kung-fu/bomber/models"
)

// NewEnricher will return an enricher interface for the requested enrichment service
func NewEnricher(name string) (enricher models.Enricher, err error) {
	switch name {
	case "epss":
		enricher = epss.Enricher{}
	case "openai":
		enricher = openai.Enricher{}
	default:

		err = fmt.Errorf("%s is not a valid provider type", name)
	}
	return
}
