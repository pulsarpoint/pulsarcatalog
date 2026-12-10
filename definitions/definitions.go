// Package definitions embeds PulsarCatalog's own data: the product definitions (the source
// local: product files, network services, plain-protocol marks, the definitions pulled from
// the other sources) and, apart from them, the technologies and vendors (the source custom).
package definitions

import (
	"embed"
	"io/fs"
)

//go:embed products network_services protocols.json pulled.json
var files embed.FS

// FS is the definitions folder: products/*.json, network_services/*.json, protocols.json and pulled.json.
func FS() fs.FS { return files }

//go:embed custom
var custom embed.FS

// Custom is the custom folder: technologies.json, categories.json, vendors.json,
// technology_vendors.json, technology_aliases.json, dns_signals.yaml and the vendors' logos in
// logos/ (internal/sources/custom reads them). It is apart from FS, so the local definitions'
// version does not change with them.
func Custom() fs.FS {
	sub, err := fs.Sub(custom, "custom")
	if err != nil {
		panic(err) // the folder is embedded above: fs.Sub fails only on a bad path
	}
	return sub
}
