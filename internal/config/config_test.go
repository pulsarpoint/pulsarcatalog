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

func TestLoadPublishS3(t *testing.T) {
	t.Setenv("PC_DATABASE_URL", "postgres://x")
	for _, k := range []string{"ENDPOINT", "REGION", "BUCKET", "ACCESS_KEY", "SECRET_KEY"} {
		t.Setenv("PC_PUBLISH_S3_"+k, "")
	}
	c, err := config.Load()
	if err != nil || c.PublishS3.Set() {
		t.Fatalf("nothing set: publishing on (%v)", err)
	}
	t.Setenv("PC_PUBLISH_S3_ENDPOINT", "e")
	t.Setenv("PC_PUBLISH_S3_REGION", "r")
	t.Setenv("PC_PUBLISH_S3_BUCKET", "b")
	t.Setenv("PC_PUBLISH_S3_ACCESS_KEY", "a")
	t.Setenv("PC_PUBLISH_S3_SECRET_KEY", "s")
	if c, _ = config.Load(); !c.PublishS3.Set() || c.PublishS3 != (config.PublishS3{Endpoint: "e", Region: "r", Bucket: "b", AccessKey: "a", SecretKey: "s"}) {
		t.Fatal("the publish settings are not read")
	}
}

func TestLoadScheduleSettings(t *testing.T) {
	t.Setenv("PC_DATABASE_URL", "postgres://x")
	for _, k := range []string{"ENDPOINT", "REGION", "BUCKET", "ACCESS_KEY", "SECRET_KEY"} {
		t.Setenv("PC_BACKUP_S3_"+k, "")
		t.Setenv("PC_REGISTRY_S3_"+k, "")
	}
	t.Setenv("PC_COMPANYCOLLECT_DIR", "")
	c, err := config.Load()
	if err != nil || c.BackupS3.Set() || c.RegistryS3.Set() || c.CompanyCollectDir != "" {
		t.Fatalf("nothing set: a schedule is on (%v)", err)
	}
	t.Setenv("PC_BACKUP_S3_BUCKET", "b")
	t.Setenv("PC_REGISTRY_S3_BUCKET", "r")
	t.Setenv("PC_COMPANYCOLLECT_DIR", "/data/cc")
	if c, _ = config.Load(); !c.BackupS3.Set() || c.BackupS3.Bucket != "b" || !c.RegistryS3.Set() || c.CompanyCollectDir != "/data/cc" {
		t.Fatal("the schedule settings are not read")
	}
}

// The dumps hold password and key hashes; the publish bucket is read with PulsarProtect's
// read-only key, so the backup never goes to the publish bucket.
func TestLoadRefusesTheBackupInThePublishBucket(t *testing.T) {
	t.Setenv("PC_DATABASE_URL", "postgres://x")
	for _, k := range []string{"ENDPOINT", "REGION", "BUCKET", "ACCESS_KEY", "SECRET_KEY"} {
		t.Setenv("PC_PUBLISH_S3_"+k, "")
		t.Setenv("PC_BACKUP_S3_"+k, "")
	}
	set := func(prefix, endpoint, bucket string) {
		t.Setenv(prefix+"ENDPOINT", endpoint)
		t.Setenv(prefix+"BUCKET", bucket)
		t.Setenv(prefix+"ACCESS_KEY", "key-"+prefix)
		t.Setenv(prefix+"SECRET_KEY", "secret-"+prefix)
	}
	set("PC_PUBLISH_S3_", "https://s3-endpoint-value.example", "bucket-name-value")
	for _, endpoint := range []string{"https://s3-endpoint-value.example", "HTTPS://S3-endpoint-value.example/"} {
		set("PC_BACKUP_S3_", endpoint, "bucket-name-value")
		_, err := config.Load()
		if err == nil {
			t.Fatalf("backup endpoint %q in the publish bucket: loaded", endpoint)
		}
		for _, s := range []string{"s3-endpoint-value", "bucket-name-value", "key-PC", "secret-PC"} {
			if strings.Contains(strings.ToLower(err.Error()), strings.ToLower(s)) {
				t.Errorf("%q is in the error %q", s, err)
			}
		}
	}
	set("PC_BACKUP_S3_", "https://s3-endpoint-value.example", "another-bucket")
	if _, err := config.Load(); err != nil {
		t.Fatalf("another bucket on the same endpoint: %v", err)
	}
	set("PC_BACKUP_S3_", "https://other-endpoint.example", "bucket-name-value")
	if _, err := config.Load(); err != nil {
		t.Fatalf("the same bucket name on another endpoint: %v", err)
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
