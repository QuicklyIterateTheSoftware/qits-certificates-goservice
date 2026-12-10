// Package docs embeds docs/openapi.yml so /certificates/q/openapi serves it verbatim.
package docs

import _ "embed"

// OpenAPI is docs/openapi.yml.
//
//go:embed openapi.yml
var OpenAPI []byte
