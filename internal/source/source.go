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

// Batch is one import of a source. Icons are the icon files it brings (Wappalyzer's and
// companycollect's imports; nil for the others, whose imports leave the icons alone).
type Batch struct {
	Source, Version string
	Records         []Record
	Icons           []Icon
}
