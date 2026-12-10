package schedule

import (
	"context"
	"errors"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/registry"
)

// The refusals of "Import now" of the registry. Their texts are shown as they are: neither
// names a bucket, an endpoint or a key.
var (
	ErrRegistryNotConfigured = errors.New("the registry bucket is not set up on this machine (PC_REGISTRY_S3_* in the deploy's vault)")
	ErrRegistryBusy          = errors.New("the registry check is running already")
)

// registryName is the registry poll's schedule (its lock and its record).
const registryName = "registry"

// Registry polls the registry bucket (every tick of serve): when the newest run of
// changes/index.json is not the version of the last registry import, it reads the bucket
// and imports it; when it is, and that import's merge failed, it merges it again. When it is
// and a provider record has no stored address ranges (it was imported before the import kept
// them), it imports the same run again: the records do not change, the ranges are written.
// Off without a registry bucket.
func (s *Schedules) Registry(ctx context.Context) {
	if s.c.RegistryBucket == nil {
		return
	}
	s.run(ctx, registryName, 0, func(ctx context.Context) (string, error) { return s.registry(ctx, importedBy) })
}

// RegistryConfigured says whether the registry poll has a bucket.
func (s *Schedules) RegistryConfigured() bool { return s.c.RegistryBucket != nil }

// StartRegistry is the Imports page's "Import now": it takes the poll's lock
// (ErrRegistryBusy when the poll runs, here or on another server), records the start and
// returns the poll's work, which the caller runs in the background; the work records the end
// and releases the lock. An import it makes is recorded as by.
func (s *Schedules) StartRegistry(ctx context.Context, by string) (func(), error) {
	if s.c.RegistryBucket == nil {
		return nil, ErrRegistryNotConfigured
	}
	l, taken, err := s.c.Store.TryLockSchedule(ctx, registryName)
	if err != nil {
		return nil, err
	}
	if !taken {
		return nil, ErrRegistryBusy
	}
	if err := s.c.Store.ScheduleStarted(ctx, registryName, s.c.Clock()); err != nil {
		l.Release()
		return nil, err
	}
	return func() {
		defer l.Release()
		result, err := s.registry(ctx, by)
		s.finished(ctx, registryName, result, err)
	}, nil
}

// RegistryRun is the registry poll's last run as the Imports page shows it; Running while
// its lock is held and the run has not ended.
func (s *Schedules) RegistryRun(ctx context.Context) (Run, error) {
	return s.lastRun(ctx, registryName)
}

// lastRun is a schedule's last run; Running while its lock is held and the run has not ended.
func (s *Schedules) lastRun(ctx context.Context, name string) (Run, error) {
	r, ok, err := s.c.Store.ScheduleRun(ctx, name)
	if err != nil {
		return Run{}, err
	}
	v := view(r, ok)
	if v.Ran && v.Finished.IsZero() {
		held, err := s.c.Store.ScheduleLockHeld(ctx, name)
		if err != nil {
			return Run{}, err
		}
		v.Running = held
	}
	return v, nil
}

// registry is the poll's work; an import it makes is recorded as by.
func (s *Schedules) registry(ctx context.Context, by string) (string, error) {
	bk := s.c.RegistryBucket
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
	return s.importBatch(ctx, b, nil, by)
}
