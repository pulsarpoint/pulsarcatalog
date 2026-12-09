// Package config reads the PC_* settings from the environment.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/pulsarpoint/pulsarcatalog/internal/secret"
)

// RegistryS3 is the bucket the PulsarProtect registry snapshot is read from. It is empty
// unless the import of the registry names a bucket.
type RegistryS3 struct {
	Endpoint, Region, Bucket, AccessKey, SecretKey string
}

// Set says whether any PC_REGISTRY_S3_* setting is given; none given means the registry poll is off.
func (r RegistryS3) Set() bool { return r != RegistryS3{} }

// BackupS3 is the bucket the database dumps are written to (PC_BACKUP_S3_*, the prefix aside).
// All empty: the backup is off.
type BackupS3 struct {
	Endpoint, Region, Bucket, AccessKey, SecretKey string
}

// Set says whether any PC_BACKUP_S3_* setting is given; none given means the backup is off.
func (b BackupS3) Set() bool { return b != BackupS3{} }

// Config holds the service's settings. Nothing in it is ever printed.
type Config struct {
	DatabaseURL string // PC_DATABASE_URL: a postgres:// or postgresql:// URL (a key/value setting is refused)
	Listen      string // PC_LISTEN, default 127.0.0.1:9020
	RegistryS3  RegistryS3
	BackupS3    BackupS3

	// SecretKey is PC_SECRET_KEY, the machine's key the publish targets' keys are sealed with
	// (internal/secret); nil when it is not set: no target can be saved, none is pushed.
	SecretKey *secret.Key

	// BackupPrefix is PC_BACKUP_S3_PREFIX, the prefix of the dumps' names in the backup bucket
	// (shared with PulsarProtect's backups), DefaultBackupPrefix when not set.
	BackupPrefix string

	// CompanyCollectDir is PC_COMPANYCOLLECT_DIR, a git checkout of companycollect's data;
	// empty: the daily companycollect import is off.
	CompanyCollectDir string

	// PublishNetworkServices is PC_PUBLISH_NETWORK_SERVICES (default false): when true,
	// published snapshots include the top-level network_services list. Kept false until
	// every reader accepts the field.
	PublishNetworkServices bool

	// PublishProductCPEs is PC_PUBLISH_PRODUCT_CPES (default false): when true, published
	// products include cpes and nmap_aliases. Kept false until every reader accepts them.
	PublishProductCPEs bool
}

// DefaultBackupPrefix is the prefix of the dumps when PC_BACKUP_S3_PREFIX is not set.
const DefaultBackupPrefix = "pulsarcatalog/"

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
		BackupS3: BackupS3{
			Endpoint:  os.Getenv("PC_BACKUP_S3_ENDPOINT"),
			Region:    os.Getenv("PC_BACKUP_S3_REGION"),
			Bucket:    os.Getenv("PC_BACKUP_S3_BUCKET"),
			AccessKey: os.Getenv("PC_BACKUP_S3_ACCESS_KEY"),
			SecretKey: os.Getenv("PC_BACKUP_S3_SECRET_KEY"),
		},
		BackupPrefix:      os.Getenv("PC_BACKUP_S3_PREFIX"),
		CompanyCollectDir: os.Getenv("PC_COMPANYCOLLECT_DIR"),
	}
	if c.BackupPrefix == "" {
		c.BackupPrefix = DefaultBackupPrefix
	}
	if c.Listen == "" {
		c.Listen = DefaultListen
	}
	if c.DatabaseURL == "" {
		return nil, errors.New("PC_DATABASE_URL is not set")
	}
	if h := os.Getenv("PC_SECRET_KEY"); h != "" {
		k, err := secret.ParseKey(h)
		if err != nil {
			return nil, err
		}
		c.SecretKey = k
	}
	if v := strings.TrimSpace(os.Getenv("PC_PUBLISH_NETWORK_SERVICES")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("PC_PUBLISH_NETWORK_SERVICES: %w", err)
		}
		c.PublishNetworkServices = b
	}
	if v := strings.TrimSpace(os.Getenv("PC_PUBLISH_PRODUCT_CPES")); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return nil, fmt.Errorf("PC_PUBLISH_PRODUCT_CPES: %w", err)
		}
		c.PublishProductCPEs = b
	}
	return c, nil
}

// SameBucket says whether two settings name the same bucket: the same bucket name at the same
// endpoint (EndpointKey: host and port compared, scheme, case and a trailing slash ignored). An
// empty endpoint or bucket names none. A publish target that is the backup bucket is refused
// with it: readers read the targets, and the database dumps hold password and key hashes.
func SameBucket(endpointA, bucketA, endpointB, bucketB string) bool {
	a, b := EndpointKey(endpointA), EndpointKey(endpointB)
	return a != "" && strings.TrimSpace(bucketA) != "" && a == b && strings.TrimSpace(bucketA) == strings.TrimSpace(bucketB)
}

// EndpointKey is what two endpoints are compared by: the host in lower case and the port,
// where the port of its scheme (http 80, https 443) is the same as none; the scheme, a path and
// a trailing slash are not part of it. An endpoint that is not a URL with a host is compared as
// typed, in lower case.
func EndpointKey(endpoint string) string {
	e := strings.ToLower(strings.TrimRight(strings.TrimSpace(endpoint), "/"))
	u, err := url.Parse(e)
	if err != nil || u.Host == "" {
		return e
	}
	host, port := u.Hostname(), u.Port()
	if (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		port = ""
	}
	if port == "" {
		return host
	}
	return net.JoinHostPort(host, port)
}
