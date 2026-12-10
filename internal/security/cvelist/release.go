package cvelist

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

// GitHubAPI is the production base address of the GitHub API.
const GitHubAPI = "https://api.github.com"

// Downloads is where the release archives are downloaded from: an asset's address must start
// with it.
const Downloads = "https://github.com/" + Repo + "/releases/download/"

// Repo is the repository of the CVE list.
const Repo = "CVEProject/cvelistV5"

// maxAPIAnswer caps the release answer: four times the 55,113 bytes of
// GET /repos/CVEProject/cvelistV5/releases/latest measured on 2026-12-10 (release
// "CVE 2026-12-10_2200Z", 3 assets; most of the answer is the release notes' text).
const maxAPIAnswer = 4 * 55_113

// maxArchiveBytes caps the archive and its unpacked inner zip: four times the 694,939,266 bytes
// of the archive on 2026-12-10 (the same in the full import of Task 14, whose inner zip unpacked
// to 768,048,028 bytes with 444,845 entries; the largest record, CVE-2025-61726.json, is
// 2,402,038 bytes). A variable so a test can lower it.
var maxArchiveBytes int64 = 4 * 694_939_266

const assetSuffix = "_all_CVEs_at_midnight.zip.zip"

// subdir is the folder under the caller's directory that holds the archive.
const subdir = "cvelist"

// Release is the archive asset of a release.
type Release struct {
	Name, URL string
	Size      int64
}

// Latest finds the newest release's archive (the asset whose name ends "_all_CVEs_at_midnight.zip.zip").
func Latest(ctx context.Context, client *http.Client, apiBase string) (Release, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiBase+"/repos/"+Repo+"/releases/latest", nil)
	if err != nil {
		return Release{}, err
	}
	req.Header.Set("User-Agent", "pulsarcatalog")
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := client.Do(req)
	if err != nil {
		return Release{}, fmt.Errorf("cvelist: github: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Release{}, fmt.Errorf("cvelist: github: %s", resp.Status)
	}
	var answer struct {
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
			Size int64  `json:"size"`
		} `json:"assets"`
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAPIAnswer+1))
	if err != nil {
		return Release{}, fmt.Errorf("cvelist: github: %w", err)
	}
	if len(body) > maxAPIAnswer {
		return Release{}, fmt.Errorf("cvelist: github: the release answer is over the cap of %d bytes", maxAPIAnswer)
	}
	if err := json.Unmarshal(body, &answer); err != nil {
		return Release{}, fmt.Errorf("cvelist: github: %w", err)
	}
	for _, a := range answer.Assets {
		if strings.HasSuffix(a.Name, assetSuffix) {
			return Release{Name: a.Name, URL: a.URL, Size: a.Size}, nil
		}
	}
	return Release{}, fmt.Errorf("cvelist: the latest release has no asset named *%s", assetSuffix)
}

// Download saves the archive of rel in a folder of dir and returns its path. Everything else in
// that folder (other archives, .part files, leftover inner zips) is removed first. A file already
// there with exactly rel.Size bytes is used as it is. rel.URL must start with downloads
// (Downloads in production); any other address is an error and nothing is asked. An empty
// downloads is an error too: it would let every address through.
func Download(ctx context.Context, client *http.Client, downloads string, rel Release, dir string) (string, error) {
	if downloads == "" {
		return "", errors.New("cvelist: the download address prefix is not set")
	}
	if rel.Name == "" || filepath.Base(rel.Name) != rel.Name || rel.Name == "." || rel.Name == ".." {
		return "", fmt.Errorf("cvelist: %q is not a plain file name", rel.Name)
	}
	if !strings.HasPrefix(rel.URL, downloads) {
		return "", fmt.Errorf("cvelist: the archive's address %q is not under %s", rel.URL, downloads)
	}
	if rel.Size <= 0 || rel.Size > maxArchiveBytes {
		return "", fmt.Errorf("cvelist: the archive is %d bytes; the cap is %d bytes", rel.Size, maxArchiveBytes)
	}
	folder := filepath.Join(dir, subdir)
	if err := os.MkdirAll(folder, 0o755); err != nil {
		return "", err
	}
	path := filepath.Join(folder, rel.Name)
	entries, err := os.ReadDir(folder)
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if e.Name() == rel.Name {
			continue
		}
		if err := os.RemoveAll(filepath.Join(folder, e.Name())); err != nil {
			return "", err
		}
	}
	if st, err := os.Stat(path); err == nil {
		if st.Mode().IsRegular() && st.Size() == rel.Size {
			return path, nil
		}
		if err := os.RemoveAll(path); err != nil {
			return "", err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rel.URL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "pulsarcatalog")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("cvelist: download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("cvelist: download: %s", resp.Status)
	}
	part := path + ".part"
	f, err := os.Create(part)
	if err != nil {
		return "", err
	}
	n, err := io.Copy(f, io.LimitReader(resp.Body, rel.Size+1))
	err = errors.Join(err, f.Close())
	if err == nil && n != rel.Size {
		err = fmt.Errorf("cvelist: download: got %d bytes, expected %d", n, rel.Size)
	}
	if err != nil {
		os.Remove(part)
		return "", err
	}
	if err := os.Rename(part, path); err != nil {
		os.Remove(part)
		return "", err
	}
	return path, nil
}
