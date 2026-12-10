package schedule

import (
	"context"
	"os"
	"os/exec"

	"github.com/pulsarpoint/pulsarcatalog/internal/source"
	"github.com/pulsarpoint/pulsarcatalog/internal/sources/companycollect"
)

// CompanyCollect is the daily companycollect import: `git pull --ff-only` in the checkout,
// then, when the fingerprint of its files is not the version of the last companycollect
// import, read and import; when it is, and that import's merge failed, merge it again. Off
// without PC_COMPANYCOLLECT_DIR.
func (s *Schedules) CompanyCollect(ctx context.Context) {
	dir := s.c.CompanyCollectDir
	if dir == "" {
		return
	}
	s.run(ctx, "companycollect", interval, func(ctx context.Context) (string, error) {
		// git's output goes nowhere: it can quote the remote's address and its credentials
		cmd := exec.CommandContext(ctx, s.c.Git, "-C", dir, "pull", "--ff-only")
		cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
		if err := cmd.Run(); err != nil {
			return "", exitText("git pull", err)
		}
		fp, err := companycollect.Fingerprint(dir)
		if err != nil {
			return "", err
		}
		last, ok, err := s.c.Store.LastImport(ctx, source.CompanyCollect)
		if err != nil {
			return "", err
		}
		if ok && last.Version == fp {
			if !last.Merged {
				return s.mergeAgain(ctx, last)
			}
			return "unchanged", nil
		}
		b, warnings, err := companycollect.Read(dir)
		if err != nil {
			return "", err
		}
		return s.importBatch(ctx, b, warnings)
	})
}
