package catalog

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode"

	"github.com/pulsarpoint/pulsarcatalog/internal/config"
	"github.com/pulsarpoint/pulsarcatalog/internal/publish"
	"github.com/pulsarpoint/pulsarcatalog/internal/store"
)

// TargetInput is a target as an admin saves it. On an edit, a key left empty keeps the stored
// one, and so does Security left nil.
type TargetInput struct {
	Name, Endpoint, Region, Bucket, Prefix string
	AccessKey, SecretKey                   string
	Enabled                                bool
	Nuclei                                 bool  // the target takes the Nuclei templates
	Security                               *bool // the target takes the security set; nil: off for a new target, the stored value on an edit
}

// The refusals of a save. Their texts are shown as they are: none repeats an endpoint, a
// bucket or a key.
var (
	ErrNoSecretKey = errors.New("this machine has no secret key (PC_SECRET_KEY), so a target's keys cannot be stored; " +
		"the deploy makes it (deploy/README.md)")
	ErrBackupBucket = errors.New("this is the backup bucket (PC_BACKUP_S3_*): readers read the targets, and the database " +
		"dumps hold password and key hashes; give the catalogue another bucket")
	ErrTargetNameUsed  = store.ErrTargetNameUsed
	ErrTargetPlaceUsed = store.ErrTargetPlaceUsed
)

// BadTargetError is a target that cannot be saved as typed; its text says which field and why.
type BadTargetError struct{ text string }

func (e *BadTargetError) Error() string { return e.text }

func bad(format string, args ...any) error { return &BadTargetError{fmt.Sprintf(format, args...)} }

func hasControl(s string) bool { return strings.ContainsFunc(s, unicode.IsControl) }

// clean checks a target and returns it as stored: fields trimmed, the endpoint without a
// trailing slash, the prefix as publish.CleanPrefix gives it. newTarget asks for both keys.
func (s *Service) clean(in TargetInput, newTarget bool) (store.PublishTarget, error) {
	t := store.PublishTarget{Name: strings.TrimSpace(in.Name), Endpoint: strings.TrimRight(strings.TrimSpace(in.Endpoint), "/"),
		Region: strings.TrimSpace(in.Region), Bucket: strings.TrimSpace(in.Bucket), Enabled: in.Enabled, Nuclei: in.Nuclei,
		Security: in.Security != nil && *in.Security}
	if t.Name == "" || hasControl(t.Name) {
		return t, bad("Give the target a name (one line of text).")
	}
	u, err := url.Parse(t.Endpoint)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil || u.Path != "" ||
		u.RawQuery != "" || u.Fragment != "" || hasControl(t.Endpoint) {
		return t, bad("The endpoint is the store's address, such as https://<account>.r2.cloudflarestorage.com: http or https, a host, no path.")
	}
	if t.Bucket == "" || strings.ContainsAny(t.Bucket, "/\\ ") || hasControl(t.Bucket) {
		return t, bad("The bucket is its name alone, without slashes or spaces.")
	}
	if hasControl(t.Region) || strings.Contains(t.Region, " ") {
		return t, bad("The region is one word, such as auto (R2) or us-east-1; empty is auto.")
	}
	if t.Prefix, err = publish.CleanPrefix(in.Prefix); err != nil {
		return t, bad("The prefix: %v.", err)
	}
	ak, sk := strings.TrimSpace(in.AccessKey), strings.TrimSpace(in.SecretKey)
	if newTarget && (ak == "" || sk == "") {
		return t, bad("A new target needs its access key and its secret key.")
	}
	if hasControl(ak) || hasControl(sk) {
		return t, bad("A key is one line of text.")
	}
	if config.SameBucket(t.Endpoint, t.Bucket, s.backupEndpoint, s.backupBucket) {
		return t, ErrBackupBucket
	}
	if ak != "" {
		if t.AccessKey, err = s.key.Seal(purposeAccess, ak); err != nil {
			return t, err
		}
	}
	if sk != "" {
		if t.SecretKey, err = s.key.Seal(purposeSecret, sk); err != nil {
			return t, err
		}
	}
	return t, nil
}

// AddTarget adds a target and returns its id; when it is on, its first push (and, when it takes
// them, its first template push and its first security push) starts in the background. Refused: no machine key (ErrNoSecretKey), a field as typed (*BadTargetError),
// the backup bucket (ErrBackupBucket), a name or a place another target has.
func (s *Service) AddTarget(ctx context.Context, in TargetInput, by string) (int32, error) {
	if s.key == nil {
		return 0, ErrNoSecretKey
	}
	t, err := s.clean(in, true)
	if err != nil {
		return 0, err
	}
	t.UpdatedBy, t.UpdatedAt = by, s.clock()
	id, err := s.st.InsertPublishTarget(ctx, t)
	if err != nil {
		return 0, err
	}
	if t.Enabled {
		s.StartPush(id)
		if t.Nuclei {
			s.StartNucleiPush(id)
		}
		if t.Security {
			s.StartSecurityPush(id)
		}
	}
	return id, nil
}

// EditTarget saves an edit of target id, refused as AddTarget is (store.ErrNotFound when
// there is no such target); a key left empty keeps the stored one, but keys that do not open
// with this machine's key are entered both again; in.Security nil keeps the stored switch. When
// the target is on, a push (and a template push, when it takes them) starts in the background (a
// target switched on gets the newest version), and a security push when it now takes the security
// set and did not before (switched on, or its Security switched on); switched off, the first make
// no longer waits for its check.
func (s *Service) EditTarget(ctx context.Context, id int32, in TargetInput, by string) error {
	if s.key == nil {
		return ErrNoSecretKey
	}
	stored, err := s.st.PublishTarget(ctx, id)
	if err != nil {
		return err
	}
	if _, _, ok := s.keys(stored); !ok && (strings.TrimSpace(in.AccessKey) == "" || strings.TrimSpace(in.SecretKey) == "") {
		return bad("Its keys do not decrypt with this machine's key: enter both again.")
	}
	t, err := s.clean(in, false)
	if err != nil {
		return err
	}
	t.ID, t.UpdatedBy, t.UpdatedAt = id, by, s.clock()
	if err := s.st.EditPublishTarget(ctx, t, in.Security); err != nil {
		return err
	}
	if in.Security == nil {
		t.Security = stored.Security
	}
	if t.Enabled {
		s.StartPush(id)
		if t.Nuclei {
			s.StartNucleiPush(id)
		}
		if t.Security && !(stored.Enabled && stored.Security) {
			s.StartSecurityPush(id)
		}
	} else {
		s.checked(id) // the first make no longer waits for its check
	}
	return nil
}

// RemoveTarget removes target id from the list; nothing in its bucket is deleted, and the first
// make no longer waits for its check.
func (s *Service) RemoveTarget(ctx context.Context, id int32) error {
	if err := s.st.DeletePublishTarget(ctx, id); err != nil {
		return err
	}
	s.checked(id) // the first make no longer waits for its check
	return nil
}

// Credentials of a target as the page shows them: never the keys.
const (
	CredentialsSet        = "set"
	CredentialsUnreadable = "unreadable" // they do not decrypt with this machine's key: enter both again
)

// Targets reads one page of the targets (by name) without their keys, each target's
// credentials (CredentialsSet or CredentialsUnreadable, in the same order), and whether
// another page follows.
func (s *Service) Targets(ctx context.Context, page int64) ([]store.PublishTarget, []string, bool, error) {
	rows, more, err := s.st.PublishTargets(ctx, page)
	if err != nil {
		return nil, nil, false, err
	}
	creds := make([]string, len(rows))
	for i, t := range rows {
		creds[i] = CredentialsUnreadable
		if _, _, ok := s.keys(t); ok {
			creds[i] = CredentialsSet
		}
		rows[i].AccessKey, rows[i].SecretKey = nil, nil // never further than here
	}
	return rows, creds, more, nil
}

// Target reads one target; store.ErrNotFound when there is none.
func (s *Service) Target(ctx context.Context, id int32) (store.PublishTarget, error) {
	t, err := s.st.PublishTarget(ctx, id)
	t.AccessKey, t.SecretKey = nil, nil
	return t, err
}

// TargetOnBucket names the target whose bucket is endpoint's bucket (config.SameBucket, any
// prefix); ok is false when none is. serve switches the backup off when its bucket is one.
func (s *Service) TargetOnBucket(ctx context.Context, endpoint, bucket string) (name string, ok bool, err error) {
	for page := int64(1); ; page++ {
		rows, more, err := s.st.PublishTargets(ctx, page)
		if err != nil {
			return "", false, err
		}
		for _, t := range rows {
			if config.SameBucket(t.Endpoint, t.Bucket, endpoint, bucket) {
				return t.Name, true, nil
			}
		}
		if !more {
			return "", false, nil
		}
	}
}
