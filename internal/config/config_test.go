package config_test

import (
	"strings"
	"testing"

	"github.com/pulsarpoint/pulsarcatalog/internal/config"
)

func TestLoad(t *testing.T) {
	t.Setenv("PC_DATABASE_URL", "postgres://x")
	t.Setenv("PC_LISTEN", "")
	t.Setenv("PC_REGISTRY_S3_BUCKET", "b")
	t.Setenv("PC_REGISTRY_S3_SECRET_KEY", "s")
	c, err := config.Load()
	if err != nil {
		t.Fatal(err)
	}
	if c.DatabaseURL != "postgres://x" || c.Listen != "127.0.0.1:9020" || c.RegistryS3.Bucket != "b" || c.RegistryS3.SecretKey != "s" {
		t.Errorf("unexpected config: database set %v, listen %q, bucket %q, secret key set %v", c.DatabaseURL != "", c.Listen, c.RegistryS3.Bucket, c.RegistryS3.SecretKey != "")
	}
	t.Setenv("PC_LISTEN", "0.0.0.0:1")
	if c, _ = config.Load(); c.Listen != "0.0.0.0:1" {
		t.Errorf("listen %q", c.Listen)
	}
}

func TestLoadNeedsDatabaseURL(t *testing.T) {
	t.Setenv("PC_DATABASE_URL", "")
	if _, err := config.Load(); err == nil {
		t.Fatal("expected an error")
	}
}

func TestLoadScheduleSettings(t *testing.T) {
	t.Setenv("PC_DATABASE_URL", "postgres://x")
	for _, k := range []string{"ENDPOINT", "REGION", "BUCKET", "ACCESS_KEY", "SECRET_KEY"} {
		t.Setenv("PC_BACKUP_S3_"+k, "")
		t.Setenv("PC_REGISTRY_S3_"+k, "")
	}
	c, err := config.Load()
	if err != nil || c.BackupS3.Set() || c.RegistryS3.Set() {
		t.Fatalf("nothing set: a schedule is on (%v)", err)
	}
	t.Setenv("PC_BACKUP_S3_BUCKET", "b")
	t.Setenv("PC_REGISTRY_S3_BUCKET", "r")
	if c, _ = config.Load(); !c.BackupS3.Set() || c.BackupS3.Bucket != "b" || !c.RegistryS3.Set() {
		t.Fatal("the schedule settings are not read")
	}
}

// PC_SECRET_KEY is the machine's key for the targets' keys: none set is no key (no target can
// be saved), a set one must be 64 hex characters, and a bad one is refused without repeating it.
func TestLoadSecretKey(t *testing.T) {
	t.Setenv("PC_DATABASE_URL", "postgres://x")
	t.Setenv("PC_SECRET_KEY", "")
	c, err := config.Load()
	if err != nil || c.SecretKey != nil {
		t.Fatalf("no key set: %v %v", c, err)
	}
	t.Setenv("PC_SECRET_KEY", strings.Repeat("0a", 32))
	if c, err = config.Load(); err != nil || c.SecretKey == nil {
		t.Fatalf("a key set is not read: %v", err)
	}
	bad := strings.Repeat("0a", 31) + "zz"
	t.Setenv("PC_SECRET_KEY", bad)
	_, err = config.Load()
	if err == nil || strings.Contains(err.Error(), bad) || !strings.Contains(err.Error(), "PC_SECRET_KEY") {
		t.Fatalf("a bad key: %v", err)
	}
}

// A publish target that is the backup bucket is refused: SameBucket compares the endpoint
// without case and a trailing slash, and the bucket's name.
func TestSameBucket(t *testing.T) {
	for _, c := range []struct {
		ea, ba, eb, bb string
		same           bool
	}{
		{"https://s3.example", "b", "https://s3.example", "b", true},
		{"https://s3.example", "b", "HTTPS://S3.example/", "b", true},
		{" https://s3.example ", "b", "https://s3.example", " b ", true},
		{"https://h", "b", "https://h:443/", "b", true},
		{"http://h", "b", "https://h", "b", true},
		{"http://h:80", "b", "https://H", "b", true},
		{"https://h:9000", "b", "https://h", "b", false},
		{"http://h:443", "b", "http://h", "b", false},
		{"https://s3.example", "b", "https://s3.example", "c", false},
		{"https://s3.example", "b", "https://other.example", "b", false},
		{"", "b", "", "b", false},
		{"https://s3.example", "", "https://s3.example", "", false},
	} {
		if got := config.SameBucket(c.ea, c.ba, c.eb, c.bb); got != c.same {
			t.Errorf("%q %q vs %q %q: %v", c.ea, c.ba, c.eb, c.bb, got)
		}
	}
}

// The dumps go under a prefix of PulsarCatalog's own in a bucket that is shared with
// PulsarProtect's backups: pulsarcatalog/ unless PC_BACKUP_S3_PREFIX names another.
func TestLoadBackupPrefix(t *testing.T) {
	t.Setenv("PC_DATABASE_URL", "postgres://x")
	t.Setenv("PC_BACKUP_S3_PREFIX", "")
	c, err := config.Load()
	if err != nil || c.BackupPrefix != "pulsarcatalog/" {
		t.Fatalf("default prefix %q (%v)", c.BackupPrefix, err)
	}
	t.Setenv("PC_BACKUP_S3_PREFIX", "catalogue/dumps/")
	if c, _ = config.Load(); c.BackupPrefix != "catalogue/dumps/" {
		t.Fatalf("prefix %q", c.BackupPrefix)
	}
	if c.BackupS3.Set() {
		t.Error("a prefix alone switches the backup on")
	}
}

// PC_SECURITY_SCHEDULE turns only the security lists' daily import off (a development stack):
// unset or "on" is the daily import, "off" none; any other value is refused naming the setting
// and its two values.
func TestLoadSecuritySchedule(t *testing.T) {
	t.Setenv("PC_DATABASE_URL", "postgres://x")
	for value, want := range map[string]bool{"": true, "on": true, "off": false} {
		t.Setenv("PC_SECURITY_SCHEDULE", value)
		c, err := config.Load()
		if err != nil || c.SecuritySchedule != want {
			t.Errorf("%q: %v %v", value, c, err)
		}
	}
	for _, bad := range []string{"OFF", "false", "0", "no"} {
		t.Setenv("PC_SECURITY_SCHEDULE", bad)
		_, err := config.Load()
		if err == nil || !strings.Contains(err.Error(), "PC_SECURITY_SCHEDULE") || !strings.Contains(err.Error(), `"on"`) || !strings.Contains(err.Error(), `"off"`) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

// PC_PUBLISH_OS_CPES: unset or "off" publishes only application names, "on" the others too;
// any other value is refused naming the setting and its two values.
func TestLoadPublishOSCPEs(t *testing.T) {
	t.Setenv("PC_DATABASE_URL", "postgres://x")
	for value, want := range map[string]bool{"": false, "off": false, "on": true} {
		t.Setenv("PC_PUBLISH_OS_CPES", value)
		c, err := config.Load()
		if err != nil || c.PublishOSCPEs != want {
			t.Errorf("%q: %v %v", value, c, err)
		}
	}
	for _, bad := range []string{"ON", "true", "1"} {
		t.Setenv("PC_PUBLISH_OS_CPES", bad)
		_, err := config.Load()
		if err == nil || err.Error() != `PC_PUBLISH_OS_CPES must be "on" or "off" (unset is "off")` {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
