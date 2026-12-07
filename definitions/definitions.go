// Package definitions embeds PulsarCatalog's own definitions: the product files, the
// plain-protocol marks and the definitions pulled from the other sources.
package definitions

import (
	"embed"
	"io/fs"
)

//go:embed products protocols.json pulled.json
var files embed.FS

// FS is the definitions folder: products/*.json, protocols.json and pulled.json.
func FS() fs.FS { return files }
