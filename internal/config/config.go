// Package config reads the PC_* settings from the environment.
package config

import (
	"errors"
	"os"
)

// RegistryS3 is the bucket the PulsarProtect registry snapshot is read from. It is empty
// unless the import of the registry names a bucket.
type RegistryS3 struct {
	Endpoint, Region, Bucket, AccessKey, SecretKey string
}

// PublishS3 is the bucket the snapshots are published to (PC_PUBLISH_S3_*). All empty:
// publishing is off.
type PublishS3 struct {
	Endpoint, Region, Bucket, AccessKey, SecretKey string
}

// Set says whether any PC_PUBLISH_S3_* setting is given; none given means publishing is off.
func (p PublishS3) Set() bool { return p != PublishS3{} }

// Config holds the service's settings. Nothing in it is ever printed.
type Config struct {
	DatabaseURL string // PC_DATABASE_URL: a postgres:// or postgresql:// URL (a key/value setting is refused)
	Listen      string // PC_LISTEN, default 127.0.0.1:9020
	RegistryS3  RegistryS3
	PublishS3   PublishS3
}

// DefaultListen is the address the server listens on when PC_LISTEN is not set.
const DefaultListen = "127.0.0.1:9020"

// Load reads the settings. PC_DATABASE_URL is required.
func Load() (*Config, error) {
	c := &Config{
		DatabaseURL: os.Getenv("PC_DATABASE_URL"),
		Listen:      os.Getenv("PC_LISTEN"),
		RegistryS3: RegistryS3{
			Endpoint:  os.Getenv("PC_REGISTRY_S3_ENDPOINT"),
			Region:    os.Getenv("PC_REGISTRY_S3_REGION"),
			Bucket:    os.Getenv("PC_REGISTRY_S3_BUCKET"),
			AccessKey: os.Getenv("PC_REGISTRY_S3_ACCESS_KEY"),
			SecretKey: os.Getenv("PC_REGISTRY_S3_SECRET_KEY"),
		},
		PublishS3: PublishS3{
			Endpoint:  os.Getenv("PC_PUBLISH_S3_ENDPOINT"),
			Region:    os.Getenv("PC_PUBLISH_S3_REGION"),
			Bucket:    os.Getenv("PC_PUBLISH_S3_BUCKET"),
			AccessKey: os.Getenv("PC_PUBLISH_S3_ACCESS_KEY"),
			SecretKey: os.Getenv("PC_PUBLISH_S3_SECRET_KEY"),
		},
	}
	if c.Listen == "" {
		c.Listen = DefaultListen
	}
	if c.DatabaseURL == "" {
		return nil, errors.New("PC_DATABASE_URL is not set")
	}
	return c, nil
}
