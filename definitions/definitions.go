// Package definitions embeds PulsarCatalog's own definitions: the product files, the
// plain-protocol marks and the definitions pulled from the other sources; and, apart from
// them, the files taken over from companycollect.
package definitions

import (
	"embed"
	"io/fs"
)

//go:embed products network_services protocols.json pulled.json
var files embed.FS

// FS is the definitions folder: products/*.json, network_services/*.json, protocols.json and pulled.json.
func FS() fs.FS { return files }

// companyCollect is embedded with all: so the .gitkeep of the logo folder is in it, as it was
// in companycollect's checkout: the reader's version counts every file of that folder, and the
// same bytes keep the version they were imported with from there.
//
//go:embed all:companycollect
var companyCollect embed.FS

// CompanyCollect is the companycollect folder: the five files of the technology catalogue,
// dns_signals.yaml and the vendors' logos, at the paths internal/sources/companycollect reads
// (the paths of companycollect's checkout). They were taken over from companycollect on
// 2026-12-10 and are edited here. It is apart from FS, so the local definitions' version does
// not change with them.
func CompanyCollect() fs.FS {
	sub, err := fs.Sub(companyCollect, "companycollect")
	if err != nil {
		panic(err) // the folder is embedded above: fs.Sub fails only on a bad path
	}
	return sub
}
