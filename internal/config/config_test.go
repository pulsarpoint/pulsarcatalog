package config_test

import (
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
