package schedule

import (
	"context"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
)

// Registry polls the registry bucket (every tick of serve): when the newest run of
// changes/index.json is not the version of the last registry import, it reads the bucket
// and imports it; when it is, and that import's merge failed, it merges it again. When it is
// and a provider record has no stored address ranges (it was imported before the import kept
// them), it imports the same run again: the records do not change, the ranges are written.
// Off without a registry bucket.
func (s *Schedules) Registry(ctx context.Context) {
	bk := s.c.RegistryBucket
	if bk == nil {
		return
	}
	s.run(ctx, "registry", 0, func(ctx context.Context) (string, error) {
		v, err := registry.BucketVersion(ctx, bk)
		if err != nil {
			return "", err
		}
		last, ok, err := s.c.Store.LastImport(ctx, source.Registry)
		if err != nil {
			return "", err
		}
		if ok && last.Version == v {
			if !last.Merged {
				return s.mergeAgain(ctx, last)
			}
			missing, err := s.c.Store.RangesMissing(ctx)
			if err != nil {
				return "", err
			}
			if !missing {
				return "no new run", nil
			}
		}
		b, err := registry.ReadBucket(ctx, bk)
		if err != nil {
			return "", err
		}
		return s.importBatch(ctx, b, nil)
	})
}
