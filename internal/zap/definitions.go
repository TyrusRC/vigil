package zap

import (
	"errors"
	"fmt"
)

// DefinitionKind is a format that describes an API to scan.
type DefinitionKind string

const (
	OpenAPI DefinitionKind = "openapi"
	GraphQL DefinitionKind = "graphql"
	Postman DefinitionKind = "postman"
	SOAP    DefinitionKind = "soap"
)

// Definition is an API description ZAP should import before it scans, so that it
// knows endpoints no page links to.
//
// Importing is not implemented yet. ZAP reads each format with an add-on of the
// same name that is not in the Core archive, so it takes: the pinned add-on in
// Fetch, its import call in session.explore (after the seeds, before the
// spider), and the servers named in the file staying subject to Proxy.
type Definition struct {
	Kind DefinitionKind
	// Path is a local file.
	Path string
}

// ErrDefinitions is returned for a scan with Definitions.
var ErrDefinitions = errors.New("API definitions are not supported yet")

func checkDefinitions(defs []Definition) error {
	if len(defs) == 0 {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrDefinitions, defs[0].Kind)
}
