package local

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
)

// PulledFile is the file of the definitions folder that says which edit marks git has.
const PulledFile = "pulled.json"

// ReadPulled reads pulled.json: a product's key to the edit marks whose edits the folder
// already holds. A missing file is no marks.
func ReadPulled(fsys fs.FS) (map[string][]string, error) {
	data, err := fs.ReadFile(fsys, PulledFile)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string][]string{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("local: %s: %w", PulledFile, err)
	}
	var out map[string][]string
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("local: %s: expected an object of key to list of marks: %w", PulledFile, err)
	}
	if out == nil {
		out = map[string][]string{}
	}
	return out, nil
}
