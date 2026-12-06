// Package source holds the shared types of the five sources of raw records.
package source

import "encoding/json"

const (
	Wappalyzer     = "wappalyzer"
	Registry       = "registry"
	CompanyCollect = "companycollect"
	Local          = "local"
)

var FieldOrder = []string{Local, CompanyCollect, Wappalyzer}          // a product's fields
var NameOrder = []string{Local, CompanyCollect, Wappalyzer, Registry} // the spelling a joined product carries

type Record struct {
	Kind, Key string
	Document  json.RawMessage
}

type Batch struct {
	Source, Version string
	Records         []Record
}
