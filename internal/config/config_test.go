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
		t.Errorf("unexpected config %+v", c.RegistryS3)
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
