package schedule

import (
	"context"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
)

// Registry polls the registry bucket (every tick of serve): when the newest run of
// changes/index.json is not the version of the last registry import, it reads the bucket
// and imports it. Off without a registry bucket.
func (s *Schedules) Registry(ctx context.Context) {
	bk := s.c.RegistryBucket
	if bk == nil {
		return
	}
	s.run(ctx, "registry", false, func(ctx context.Context) (string, error) {
		v, err := registry.BucketVersion(ctx, bk)
		if err != nil {
			return "", err
		}
		last, ok, err := s.c.Store.LastImportVersion(ctx, source.Registry)
		if err != nil {
			return "", err
		}
		if ok && last == v {
			return "no new run", nil
		}
		b, err := registry.ReadBucket(ctx, bk)
		if err != nil {
			return "", err
		}
		return s.importBatch(ctx, b)
	})
}
