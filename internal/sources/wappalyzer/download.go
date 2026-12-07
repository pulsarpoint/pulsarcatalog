package wappalyzer

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
)

// CodeloadBase is the production address the fork's tarballs are downloaded from.
const CodeloadBase = "https://codeload.github.com"

// Download downloads a commit of the fork (the newest when ref is empty) into a temporary
// directory, reads it and removes the directory. The HTTP client has no timeout of its own:
// no largest download is measured, so the wait ends with ctx. The command line and the
// admin's button both call it.
func Download(ctx context.Context, ref, codeload, api string) (source.Batch, []string, error) {
	client := &http.Client{}
	if ref == "" {
		c, err := Newest(ctx, client, api)
		if err != nil {
			return source.Batch{}, nil, withoutURL(err)
		}
		ref = c.SHA
	}
	tmp, err := os.MkdirTemp("", "pulsarcatalog-wappalyzer-")
	if err != nil {
		return source.Batch{}, nil, err
	}
	defer os.RemoveAll(tmp)
	fsys, err := Fetch(ctx, client, codeload, ref, tmp)
	if err != nil {
		return source.Batch{}, nil, withoutURL(err)
	}
	return Read(fsys, ref)
}

// withoutURL drops the address an HTTP client error quotes.
func withoutURL(err error) error {
	var ue *url.Error
	if !errors.As(err, &ue) {
		return err
	}
	return errors.New(strings.Replace(err.Error(), ue.Error(), ue.Op+": "+ue.Err.Error(), 1))
}
