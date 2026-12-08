package main

import (
	"gocloud.dev/blob"

	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
)

// setOpenTarget replaces how the commands open a target's bucket; the returned function puts
// it back.
func setOpenTarget(f func(publish.S3) (*blob.Bucket, error)) (reset func()) {
	old := openTarget
	openTarget = f
	return func() { openTarget = old }
}
