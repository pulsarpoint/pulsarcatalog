package schedule

import (
	"context"
	"fmt"
	"time"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/wappalyzer"
)

// Wappalyzer uses the same advisory lock as the Imports button and CLI.
func (s *Schedules) Wappalyzer(ctx context.Context) {
	v, err := s.c.Store.WappalyzerSettings(ctx)
	if err != nil {
		s.c.Logf("reading Wappalyzer settings failed: %v", err)
		return
	}
	if !v.AutoSyncEnabled {
		return
	}
	s.run(ctx, source.Wappalyzer, time.Duration(v.SyncIntervalMinutes)*time.Minute, func(ctx context.Context) (string, error) {
		remote, err := s.c.Catalog.ResolveWappalyzerRemote(v)
		if err != nil {
			return "", err
		}
		return s.pollWappalyzer(ctx, remote)
	})
}

func (s *Schedules) pollWappalyzer(ctx context.Context, remote wappalyzer.Remote) (string, error) {
	commit, err := remote.Newest(ctx)
	if err != nil {
		return "", err
	}
	last, ok, err := s.c.Store.LastImport(ctx, source.Wappalyzer)
	if err != nil {
		return "", err
	}
	if ok && last.Version == commit.SHA {
		if !last.Merged {
			return s.mergeAgain(ctx, last)
		}
		return "up to date", nil
	}
	b, warnings, err := remote.Download(ctx, commit.SHA)
	if err != nil {
		return "", err
	}
	// Read drops malformed entries and missing icons. Require manual review
	// before applying a partial snapshot over the last good automatic import.
	if len(warnings) > 0 {
		return "", fmt.Errorf("automatic import stopped with %d warning(s). First warning: %s", len(warnings), warnings[0])
	}
	return s.importBatch(ctx, b, warnings, importedBy)
}

func (s *Schedules) WappalyzerRun(ctx context.Context) (Run, error) {
	return s.lastRun(ctx, source.Wappalyzer)
}
