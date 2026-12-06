// Package source holds the shared types of the four sources of raw records.
package source

import "encoding/json"

const (
	Wappalyzer     = "wappalyzer"
	Registry       = "registry"
	CompanyCollect = "companycollect"
	PulsarProtect  = "pulsarprotect"
)

var FieldOrder = []string{PulsarProtect, CompanyCollect, Wappalyzer}          // a product's fields
var NameOrder = []string{PulsarProtect, CompanyCollect, Wappalyzer, Registry} // the spelling a joined product carries

type Record struct {
	Kind, Key string
	Document  json.RawMessage
}

type Batch struct {
	Source, Version string
	Records         []Record
}
