package catalog

import (
	"github.com/pulsarpoint/pulsarcatalog/internal/github"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// nucleiTokenPurpose is what a Nuclei source's GitHub token is sealed for.
const nucleiTokenPurpose = "nuclei_sources.github_token"

// ResolveNucleiRemote opens the source's sealed token (ErrTokenUnreadable when this machine's
// key cannot) and returns the remote of its repository and branch, as ResolveWappalyzerRemote
// does for Wappalyzer's.
func (s *Service) ResolveNucleiRemote(src store.NucleiSource) (github.Remote, error) {
	token := ""
	if src.SealedToken != nil {
		if s.key == nil {
			return github.Remote{}, ErrTokenUnreadable
		}
		var err error
		token, err = s.key.Open(nucleiTokenPurpose, src.SealedToken)
		if err != nil {
			return github.Remote{}, ErrTokenUnreadable
		}
	}
	return github.NewRemote(src.Repository, src.Branch, token)
}
