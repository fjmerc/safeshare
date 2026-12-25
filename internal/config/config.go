package config

import (
	"fmt"
	"log/slog"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/fjmerc/safeshare/internal/claimcode"
	"github.com/fjmerc/safeshare/internal/proxytrust"
)

// PostgreSQLConfig holds PostgreSQL-specific configuration options.
type PostgreSQLConfig struct {
	Host           string // PostgreSQL host (default: localhost)
	Port           int    // PostgreSQL port (default: 5432)
	User           string // PostgreSQL user
	Password       string // PostgreSQL password
	Database       string // PostgreSQL database name
	SSLMode        string // SSL mode: disable, require, verify-ca, verify-full (default: prefer)
	MaxConnections int    // Maximum pool connections (default: 25)
	AutoMigrate    bool   // Automatically run migrations on startup (default: true)
	Options        string // Additional connection options (e.g., "application_name=safeshare")
}

// S3Config holds S3-specific configuration options.
type S3Config struct {
	Bucket          string // S3 bucket name (required if STORAGE_TYPE=s3)
	Region          string // AWS region (default: us-east-1)
	Endpoint        string // Custom S3 endpoint for MinIO or other S3-compatible services
	AccessKeyID     string // AWS access key ID (or use IAM roles)
	SecretAccessKey string // AWS secret access key (or use IAM roles)
	PathStyle       bool   // Use path-style addressing (required for MinIO, default: false)
	StorageQuota    int64  // Optional storage quota in bytes (0 = unlimited)
}

// AutoBackupConfig holds automatic backup scheduler configuration.
type AutoBackupConfig struct {
	Enabled       bool   // Enable automatic backups (default: false)
	Schedule      string // Cron expression (default: "0 2 * * *" = 2 AM daily)
	Mode          string // Backup mode: full, database, config (default: full)
	RetentionDays int    // Days to keep backups, 0 = unlimited (default: 30)
}

// APITokenConfig holds API token limit configuration.
type APITokenConfig struct {
	MaxTokensPerUser int // Maximum API tokens per user (default: 10)
	MaxExpiryDays    int // Maximum token expiration in days (default: 365)
}

// ClamAVConfig holds ClamAV malware scanning configuration.
type ClamAVConfig struct {
	Host    string // ClamAV daemon host (default: "clamav")
	Port    int    // ClamAV daemon port (default: 3310)
	Timeout int    // IDLE timeout in seconds: TCP dial, and each individual write while streaming (default: 30)
	// ScanTimeout bounds the wait for clamd's verdict after the full stream
	// has been sent, separately from Timeout (default: 180). clamd buffers
	// the entire INSTREAM before replying, so this must accommodate a large,
	// legitimately slow scan against clamd's own MaxScanTime — bug-hunter
	// finding: conflating this with the idle Timeout made a sensible
	// "connection stalled" default (30s) also an unintentional hard cap on
	// total scan time, well under clamd's default MaxScanTime (120s),
	// causing legitimate large uploads to fail with SCAN_UNAVAILABLE.
	ScanTimeout int
	MaxFileSize int64 // Maximum file size to scan in bytes, 0 = unlimited (default: 104857600 = 100MB)

	// AllowUnverified lets an upload/download proceed when the malware scan
	// itself could not be completed (clamd unreachable, timed out, or
	// returned an unrecognized response) instead of failing closed
	// (MALWARE_SCAN_ALLOW_UNVERIFIED, default: false). See ADR-015.
	// Never allows a confirmed-infected file through — only pending/error.
	AllowUnverified bool

	// RejectUnscannable rejects an upload outright (422 UNSCANNABLE_UPLOAD)
	// when its content cannot be scanned at all: end-to-end encrypted
	// (client_encrypted) or larger than MaxFileSize
	// (MALWARE_SCAN_REJECT_UNSCANNABLE, default: false — such uploads are
	// otherwise accepted and marked "not_scanned"). See ADR-015.
	RejectUnscannable bool
}

// MFAConfig holds Multi-Factor Authentication configuration.
type MFAConfig struct {
	Enabled                bool   // Enable MFA feature (default: false)
	Required               bool   // Require MFA for all users (default: false)
	Issuer                 string // TOTP issuer name shown in authenticator apps (default: "SafeShare")
	TOTPEnabled            bool   // Enable TOTP as MFA method (default: true when MFA enabled)
	WebAuthnEnabled        bool   // Enable WebAuthn as MFA method (default: true when MFA enabled)
	RecoveryCodesCount     int    // Number of recovery codes to generate (default: 10)
	ChallengeExpiryMinutes int    // How long MFA challenges are valid (default: 5 minutes)
}

// Config holds all application configuration with thread-safe access
type Config struct {
	mu sync.RWMutex // Protects mutable fields

	// Immutable fields (set at startup only)
	Port                        string
	DBPath                      string
	DatabaseType                string            // "sqlite" or "postgresql" (default: sqlite)
	PostgreSQL                  *PostgreSQLConfig // PostgreSQL configuration (if DATABASE_TYPE=postgresql)
	StorageType                 string            // "filesystem" or "s3" (default: filesystem)
	S3                          *S3Config         // S3 configuration (if STORAGE_TYPE=s3)
	AutoBackup                  *AutoBackupConfig // Automatic backup configuration
	APIToken                    *APITokenConfig   // API token limit configuration
	MFA                         *MFAConfig        // MFA configuration
	SSO                         *SSOConfig        // SSO/OIDC configuration
	ClamAV                      *ClamAVConfig     // ClamAV malware scanning configuration
	UploadDir                   string
	BackupDir                   string // Optional backup directory (defaults to DataDir/backups)
	DataDir                     string // Data directory for database and backups
	Version                     string // Application version
	CleanupIntervalMinutes      int
	PublicURL                   string
	DownloadURL                 string     // Optional: Separate URL for downloads (bypasses CDN timeouts)
	ClaimCodeLength             int        // Length of newly generated claim codes (8-32, default 16)
	ShortClaimLinks             bool       // Serve and advertise share links as /<code> (redirects to /api/claim/<code>)
	Drop                        DropConfig // No-JavaScript drop page (DROP_*); see drop.go
	EncryptionKey               string
	AdminUsername               string
	SessionExpiryHours          int
	HTTPSEnabled                bool
	RequireAuthForUpload        bool
	EnforceAPITokenScopes       bool // ENFORCE_API_TOKEN_SCOPES (default true): API tokens may only use routes their scopes allow. false skips the scope checks; account-security routes stay browser-session only either way
	ChunkedUploadEnabled        bool
	ChunkedUploadThreshold      int64
	PartialUploadExpiryHours    int
	MaxFilesPerBundle           int // most files one bundle may hold (MAX_FILES_PER_BUNDLE, 1-100)
	ReadTimeoutSeconds          int
	WriteTimeoutSeconds         int
	TrustProxyHeaders           string // "auto", "true", "false" - controls proxy header trust
	TrustedProxyIPs             string // Comma-separated list of trusted proxy IPs/CIDR ranges
	RateLimitIPv6Prefix         int    // Width (bits) of the IPv6 prefix per-client rate limiters/concurrency caps group by (T43). Default 64; valid range 48-128. 128 = per-address (pre-T43 behavior).
	StripMetadata               bool   // Strip EXIF/metadata from uploaded images (JPEG, PNG)
	anonymousMode               bool   // When true, IPs are not stored and redacted from logs
	requireClientEncryption     bool   // When true, uploads must declare client_encrypted=true (REQUIRE_CLIENT_ENCRYPTION; defaults to ANONYMOUS_MODE)
	MetricsInAnonymousMode      bool   // When true, /metrics stays mounted in anonymous mode (METRICS_IN_ANONYMOUS_MODE, default false)
	AllowPrivateWebhookTargets  bool   // When true, webhook deliveries may target private/loopback IPs (SH-1.1 opt-out for homelab/dev)
	AssemblyWorkersMax          int    // Max concurrent chunked-upload assembly workers (SH-1.4). 503 returned beyond this; raise to absorb burstier upload completions.
	MaxInFlightPerIPPerFile     int    // SH-2.3 bug-hunter M3: max concurrent download reservations per (file, IP). Defence against Slowloris-style reservation exhaustion. 0 disables the cap. Default 3.
	LegacyDecryptMaxBytes       int64  // ADR-017 / master finding #9: max on-disk size a legacy (pre-SFSE, single-shot AES-GCM) encrypted file may be for claim download to decrypt it fully into RAM. Larger files 500 instead of risking OOM; run migrate-encryption to upgrade them to SFSE. Default 128MB — deliberately kept well under DownloadDecryptMemoryBudget's default (256MB) so one max-size legacy decrypt can never by itself consume the whole process-wide budget and serialize every other concurrent encrypted download behind it.
	DownloadDecryptMemoryBudget int64  // ADR-017 (T34): process-wide ceiling, in bytes, on decrypt memory held across all concurrent encrypted claim downloads (SFSE chunk buffers + legacy full-file decrypts) at once. A download that can't get a share of this budget within a few seconds gets a 503 with Retry-After. Default 256MB.
	MaxEncryptedDownloadsPerIP  int    // ADR-017: max concurrent encrypted (SFSE/legacy) claim downloads a single client IP may have in flight at once, across every file. 0 disables the cap. Default 8. Raise (or disable) this for Tor/Ghost-mode or any deployment behind an untrusted/non-forwarding proxy where every client shares one apparent IP — see docs/TOR_DEPLOYMENT.md.

	// Feature flags (enterprise features - can be updated at runtime)
	Features *FeatureFlags

	// Mutable fields (can be updated at runtime via admin dashboard)
	maxFileSize            int64
	defaultExpirationHours int
	maxExpirationHours     int
	blockedExtensions      []string
	rateLimitUpload        int
	rateLimitDownload      int
	quotaLimitGB           int64
	adminPassword          string // bcrypt hash
}

// Load reads configuration from environment variables with sensible defaults
func Load() (*Config, error) {
	// Default blocked extensions for security
	defaultBlocked := ".exe,.bat,.cmd,.sh,.ps1,.dll,.so,.msi,.scr,.vbs,.jar,.com,.app,.deb,.rpm"

	cfg := &Config{
		// Immutable fields
		Port:                        getEnv("PORT", "8080"),
		DBPath:                      getEnv("DB_PATH", "./safeshare.db"),
		DatabaseType:                getEnv("DATABASE_TYPE", "sqlite"),
		StorageType:                 getEnv("STORAGE_TYPE", "filesystem"),
		UploadDir:                   getEnv("UPLOAD_DIR", "./uploads"),
		BackupDir:                   getEnv("BACKUP_DIR", ""), // Empty = DataDir/backups
		DataDir:                     getEnv("DATA_DIR", "./data"),
		Version:                     getEnv("APP_VERSION", ""), // Empty = main.go fills in the real release version (handlers.Version)
		CleanupIntervalMinutes:      getEnvInt("CLEANUP_INTERVAL_MINUTES", 60),
		PublicURL:                   getEnv("PUBLIC_URL", ""),
		DownloadURL:                 getEnv("DOWNLOAD_URL", ""), // Optional: bypasses CDN for large downloads
		EncryptionKey:               getEnv("ENCRYPTION_KEY", ""),
		AdminUsername:               getEnv("ADMIN_USERNAME", ""),
		SessionExpiryHours:          getEnvInt("SESSION_EXPIRY_HOURS", 24),
		HTTPSEnabled:                getEnvBool("HTTPS_ENABLED", false),
		RequireAuthForUpload:        getEnvBool("REQUIRE_AUTH_FOR_UPLOAD", false),
		EnforceAPITokenScopes:       getEnvBool("ENFORCE_API_TOKEN_SCOPES", true),
		ChunkedUploadEnabled:        getEnvBool("CHUNKED_UPLOAD_ENABLED", true),
		ChunkedUploadThreshold:      getEnvInt64("CHUNKED_UPLOAD_THRESHOLD", 104857600), // 100MB
		PartialUploadExpiryHours:    getEnvInt("PARTIAL_UPLOAD_EXPIRY_HOURS", 24),
		MaxFilesPerBundle:           getEnvInt("MAX_FILES_PER_BUNDLE", 10),
		ReadTimeoutSeconds:          getEnvInt("READ_TIMEOUT", 120),  // 2 minutes (was 15s)
		WriteTimeoutSeconds:         getEnvInt("WRITE_TIMEOUT", 120), // 2 minutes (was 15s)
		TrustProxyHeaders:           getEnv("TRUST_PROXY_HEADERS", "auto"),
		TrustedProxyIPs:             getEnv("TRUSTED_PROXY_IPS", "127.0.0.1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"),
		RateLimitIPv6Prefix:         getEnvInt("RATE_LIMIT_IPV6_PREFIX", proxytrust.DefaultRateLimitIPv6PrefixBits),
		StripMetadata:               getEnvBool("STRIP_METADATA", false),
		anonymousMode:               getEnvBool("ANONYMOUS_MODE", false),
		MetricsInAnonymousMode:      getEnvBool("METRICS_IN_ANONYMOUS_MODE", false),
		AllowPrivateWebhookTargets:  getEnvBool("WEBHOOK_ALLOW_PRIVATE_TARGETS", false),
		AssemblyWorkersMax:          getEnvInt("ASSEMBLY_WORKERS_MAX", 10),
		MaxInFlightPerIPPerFile:     getEnvInt("MAX_INFLIGHT_PER_IP_PER_FILE", 3),
		LegacyDecryptMaxBytes:       getEnvInt64("LEGACY_DECRYPT_MAX_BYTES", 128*1024*1024),
		DownloadDecryptMemoryBudget: getEnvInt64("DOWNLOAD_DECRYPT_MEMORY_BUDGET", 256*1024*1024),
		MaxEncryptedDownloadsPerIP:  getEnvInt("MAX_ENCRYPTED_DOWNLOADS_PER_IP", 8),

		// Feature flags (enterprise features - all default to false)
		Features: loadFeatureFlags(),

		// PostgreSQL configuration (loaded if DATABASE_TYPE=postgresql)
		PostgreSQL: nil, // Will be populated below if needed

		// S3 configuration (loaded if STORAGE_TYPE=s3)
		S3: nil, // Will be populated below if needed

		// Automatic backup configuration (loaded if AUTO_BACKUP_ENABLED=true)
		AutoBackup: loadAutoBackupConfig(),

		// API token limit configuration
		APIToken: loadAPITokenConfig(),

		// MFA configuration
		MFA: loadMFAConfig(),

		// SSO configuration
		SSO: loadSSOConfig(),

		// ClamAV malware scanning configuration
		ClamAV: &ClamAVConfig{
			Host:              getEnv("CLAMAV_HOST", "clamav"),
			Port:              getEnvInt("CLAMAV_PORT", 3310),
			Timeout:           getEnvInt("CLAMAV_TIMEOUT", 30),
			ScanTimeout:       getEnvInt("CLAMAV_SCAN_TIMEOUT", 180),
			MaxFileSize:       getEnvInt64("CLAMAV_MAX_FILE_SIZE", 104857600), // 100MB
			AllowUnverified:   getEnvBool("MALWARE_SCAN_ALLOW_UNVERIFIED", false),
			RejectUnscannable: getEnvBool("MALWARE_SCAN_REJECT_UNSCANNABLE", false),
		},

		// Mutable fields (lowercase, accessed via getters/setters)
		maxFileSize:            getEnvInt64("MAX_FILE_SIZE", 104857600), // 100MB default
		defaultExpirationHours: getEnvInt("DEFAULT_EXPIRATION_HOURS", 24),
		maxExpirationHours:     getEnvInt("MAX_EXPIRATION_HOURS", 168), // 7 days default
		blockedExtensions:      getEnvList("BLOCKED_EXTENSIONS", defaultBlocked),
		rateLimitUpload:        getEnvInt("RATE_LIMIT_UPLOAD", 10),   // 10 uploads per hour per IP
		rateLimitDownload:      getEnvInt("RATE_LIMIT_DOWNLOAD", 50), // 50 downloads per hour per IP
		quotaLimitGB:           getEnvInt64("QUOTA_LIMIT_GB", 0),     // 0 = unlimited (default)
		adminPassword:          getEnv("ADMIN_PASSWORD", ""),         // Required for admin access
	}

	// CLAIM_CODE_LENGTH fails closed: a set-but-invalid value aborts startup
	// instead of silently falling back, since codes are bearer secrets.
	claimCodeLength, err := loadClaimCodeLength()
	if err != nil {
		return nil, fmt.Errorf("configuration validation failed: %w", err)
	}
	cfg.ClaimCodeLength = claimCodeLength
	cfg.ShortClaimLinks = getEnvBool("SHORT_CLAIM_LINKS", false)

	// Fail-closed default: client-side encryption is mandatory whenever the
	// server runs in anonymous (Ghost) mode; an explicit env value overrides.
	cfg.requireClientEncryption = getEnvBool("REQUIRE_CLIENT_ENCRYPTION", cfg.anonymousMode)

	// Metadata stripping likewise defaults on in anonymous mode; an explicit
	// STRIP_METADATA value still wins.
	cfg.StripMetadata = getEnvBool("STRIP_METADATA", cfg.anonymousMode)

	drop, err := loadDropConfig()
	if err != nil {
		return nil, fmt.Errorf("configuration validation failed: %w", err)
	}
	cfg.Drop = drop
	if err := validateDropAuth(drop, cfg.RequireAuthForUpload); err != nil {
		return nil, fmt.Errorf("configuration validation failed: %w", err)
	}

	// Load PostgreSQL configuration if DATABASE_TYPE=postgresql
	if cfg.DatabaseType == "postgresql" {
		cfg.PostgreSQL = loadPostgreSQLConfig()
	}

	// Load S3 configuration if STORAGE_TYPE=s3
	if cfg.StorageType == "s3" {
		cfg.S3 = loadS3Config()
	}

	// Validate configuration
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("configuration validation failed: %w", err)
	}
	if cfg.MaxFilesPerBundle < 1 || cfg.MaxFilesPerBundle > 100 {
		return nil, fmt.Errorf("configuration validation failed: MAX_FILES_PER_BUNDLE must be between 1 and 100, got %d", cfg.MaxFilesPerBundle)
	}

	// CHUNK_SIZE is retired: the server sizes chunks itself, by file size
	// (utils.CalculateOptimalChunkSize). It's still accepted, so an old
	// setting can't stop the server from starting.
	if v, ok := os.LookupEnv("CHUNK_SIZE"); ok && v != "" {
		slog.Warn("CHUNK_SIZE is no longer used and can be removed: chunked uploads use 5 MB chunks below 100 MB, 10 MB up to 1 GB and 20 MB above, chosen per file")
	}

	if cfg.Features.IsMalwareScanEnabled() && cfg.ClamAV.AllowUnverified {
		slog.Warn("MALWARE_SCAN_ALLOW_UNVERIFIED is enabled: uploads/downloads proceed even when clamd is unreachable or a scan fails, instead of blocking (see ADR-015)")
	}

	return cfg, nil
}

// Getter methods for mutable fields (thread-safe reads)

func (c *Config) GetMaxFileSize() int64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.maxFileSize
}

func (c *Config) GetDefaultExpirationHours() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.defaultExpirationHours
}

// GetMaxFilesPerBundle returns the most files a single bundle may hold.
func (c *Config) GetMaxFilesPerBundle() int {
	return c.MaxFilesPerBundle
}

func (c *Config) GetMaxExpirationHours() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.maxExpirationHours
}

func (c *Config) GetBlockedExtensions() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	// Return a copy to prevent external modification
	result := make([]string, len(c.blockedExtensions))
	copy(result, c.blockedExtensions)
	return result
}

func (c *Config) GetRateLimitUpload() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.rateLimitUpload
}

func (c *Config) GetRateLimitDownload() int {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.rateLimitDownload
}

// BundleLimitWarnings reports each hourly limit too low for one client to
// upload or download a bundle of MaxFilesPerBundle files.
func (c *Config) BundleLimitWarnings() []string {
	var warnings []string
	for _, limit := range []struct {
		setting string
		perHour int
	}{
		{"RATE_LIMIT_UPLOAD", c.GetRateLimitUpload()},
		{"RATE_LIMIT_DOWNLOAD", c.GetRateLimitDownload()},
	} {
		if limit.perHour < c.MaxFilesPerBundle {
			warnings = append(warnings, fmt.Sprintf("%s (%d per hour) is below MAX_FILES_PER_BUNDLE (%d): each bundle file counts against it, so a full bundle will be rate limited (a value saved in the admin dashboard overrides the environment)",
				limit.setting, limit.perHour, c.MaxFilesPerBundle))
		}
	}
	return warnings
}

func (c *Config) GetQuotaLimitGB() int64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.quotaLimitGB
}

// QuotaLimitGB returns the quota limit for public access (no lock needed for metrics)
// This is used by the metrics collector which needs direct access
func (c *Config) QuotaLimitGB() float64 {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return float64(c.quotaLimitGB)
}

func (c *Config) GetAdminPassword() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.adminPassword
}

// GetTrustProxyHeaders returns the proxy header trust setting
func (c *Config) GetTrustProxyHeaders() string {
	return c.TrustProxyHeaders
}

// GetTrustedProxyIPs returns the trusted proxy IPs configuration
func (c *Config) GetTrustedProxyIPs() string {
	return c.TrustedProxyIPs
}

// GetRateLimitIPv6Prefix returns the configured IPv6 rate-limit grouping
// width (RATE_LIMIT_IPV6_PREFIX).
func (c *Config) GetRateLimitIPv6Prefix() int {
	return c.RateLimitIPv6Prefix
}

// IsStripMetadata returns whether metadata stripping is enabled
func (c *Config) IsStripMetadata() bool {
	return c.StripMetadata
}

// IsAnonymousMode returns whether anonymous mode is enabled
func (c *Config) IsAnonymousMode() bool {
	return c.anonymousMode
}

// IsClientEncryptionRequired returns whether uploads must be declared as
// client-side (E2E) encrypted. Defaults to the anonymous-mode setting.
func (c *Config) IsClientEncryptionRequired() bool {
	return c.requireClientEncryption
}

// Setter methods for mutable fields (thread-safe writes with validation)

func (c *Config) SetMaxFileSize(size int64) error {
	if size <= 0 {
		return fmt.Errorf("max file size must be positive, got %d", size)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.maxFileSize = size
	return nil
}

func (c *Config) SetDefaultExpirationHours(hours int) error {
	if hours <= 0 {
		return fmt.Errorf("default expiration hours must be positive, got %d", hours)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if hours > c.maxExpirationHours {
		return fmt.Errorf("default expiration (%d) cannot exceed max expiration (%d)", hours, c.maxExpirationHours)
	}
	c.defaultExpirationHours = hours
	return nil
}

func (c *Config) SetMaxExpirationHours(hours int) error {
	if hours <= 0 {
		return fmt.Errorf("max expiration hours must be positive, got %d", hours)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.defaultExpirationHours > hours {
		return fmt.Errorf("max expiration (%d) cannot be less than default expiration (%d)", hours, c.defaultExpirationHours)
	}
	c.maxExpirationHours = hours
	return nil
}

// SetExpirationHours updates the default and max expiration together, so a
// change that raises (or lowers) both doesn't trip the default <= max check
// halfway through, as setting them one at a time can.
func (c *Config) SetExpirationHours(defaultHours, maxHours int) error {
	_, _, err := c.UpdateExpirationHours(&defaultHours, &maxHours)
	return err
}

// UpdateExpirationHours changes the default and/or max expiration (nil leaves
// that value as it is) and checks default <= max against the values in effect
// under the same lock, so a concurrent change to the other value is neither
// overwritten nor missed. It returns the resulting default and max.
func (c *Config) UpdateExpirationHours(defaultHours, maxHours *int) (int, int, error) {
	if defaultHours != nil && *defaultHours <= 0 {
		return 0, 0, fmt.Errorf("default expiration hours must be positive, got %d", *defaultHours)
	}
	if maxHours != nil && *maxHours <= 0 {
		return 0, 0, fmt.Errorf("max expiration hours must be positive, got %d", *maxHours)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	newDefault, newMax := c.defaultExpirationHours, c.maxExpirationHours
	if defaultHours != nil {
		newDefault = *defaultHours
	}
	if maxHours != nil {
		newMax = *maxHours
	}
	if newDefault > newMax {
		return 0, 0, fmt.Errorf("default expiration (%d) cannot exceed max expiration (%d)", newDefault, newMax)
	}
	c.defaultExpirationHours = newDefault
	c.maxExpirationHours = newMax
	return newDefault, newMax, nil
}

func (c *Config) SetBlockedExtensions(extensions []string) error {
	if extensions == nil {
		return fmt.Errorf("blocked extensions cannot be nil")
	}
	// Normalize extensions (add dot prefix, lowercase)
	normalized := make([]string, 0, len(extensions))
	for _, ext := range extensions {
		trimmed := strings.TrimSpace(ext)
		if trimmed != "" {
			if !strings.HasPrefix(trimmed, ".") {
				trimmed = "." + trimmed
			}
			normalized = append(normalized, strings.ToLower(trimmed))
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.blockedExtensions = normalized
	return nil
}

func (c *Config) SetRateLimitUpload(limit int) error {
	if limit <= 0 {
		return fmt.Errorf("upload rate limit must be positive, got %d", limit)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rateLimitUpload = limit
	return nil
}

func (c *Config) SetRateLimitDownload(limit int) error {
	if limit <= 0 {
		return fmt.Errorf("download rate limit must be positive, got %d", limit)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rateLimitDownload = limit
	return nil
}

// MaxQuotaLimitGB is the largest quota whose size in bytes fits in an int64.
const MaxQuotaLimitGB = math.MaxInt64 / (1024 * 1024 * 1024)

func (c *Config) SetQuotaLimitGB(quota int64) error {
	if quota < 0 {
		return fmt.Errorf("quota limit must be 0 (unlimited) or positive, got %d", quota)
	}
	// Callers convert to bytes (quota * 1 GiB); larger values would overflow.
	if quota > MaxQuotaLimitGB {
		return fmt.Errorf("quota limit must be at most %d GB, got %d", MaxQuotaLimitGB, quota)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.quotaLimitGB = quota
	return nil
}

func (c *Config) SetAdminPassword(password string) error {
	if len(password) < 8 {
		return fmt.Errorf("admin password must be at least 8 characters")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.adminPassword = password
	return nil
}

// MFA Config Setters - allow runtime updates to MFA configuration

// SetMFAEnabled enables or disables the MFA feature.
func (c *Config) SetMFAEnabled(enabled bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.MFA == nil {
		c.MFA = &MFAConfig{
			Issuer:                 "SafeShare",
			TOTPEnabled:            true,
			WebAuthnEnabled:        true,
			RecoveryCodesCount:     10,
			ChallengeExpiryMinutes: 5,
		}
	}
	c.MFA.Enabled = enabled
}

// SetMFARequired sets whether MFA is required for all users.
func (c *Config) SetMFARequired(required bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.MFA != nil {
		c.MFA.Required = required
	}
}

// SetMFAIssuer sets the TOTP issuer name.
func (c *Config) SetMFAIssuer(issuer string) error {
	if len(issuer) == 0 || len(issuer) > 64 {
		return fmt.Errorf("MFA issuer must be between 1 and 64 characters")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.MFA != nil {
		c.MFA.Issuer = issuer
	}
	return nil
}

// SetMFATOTPEnabled enables or disables TOTP as an MFA method.
func (c *Config) SetMFATOTPEnabled(enabled bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.MFA != nil {
		c.MFA.TOTPEnabled = enabled
	}
}

// SetMFAWebAuthnEnabled enables or disables WebAuthn as an MFA method.
func (c *Config) SetMFAWebAuthnEnabled(enabled bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.MFA != nil {
		c.MFA.WebAuthnEnabled = enabled
	}
}

// SetMFARecoveryCodesCount sets the number of recovery codes to generate.
func (c *Config) SetMFARecoveryCodesCount(count int) error {
	if count < 5 || count > 20 {
		return fmt.Errorf("recovery codes count must be between 5 and 20")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.MFA != nil {
		c.MFA.RecoveryCodesCount = count
	}
	return nil
}

// SetMFAChallengeExpiryMinutes sets how long MFA challenges are valid.
func (c *Config) SetMFAChallengeExpiryMinutes(minutes int) error {
	if minutes < 1 || minutes > 30 {
		return fmt.Errorf("challenge expiry must be between 1 and 30 minutes")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.MFA != nil {
		c.MFA.ChallengeExpiryMinutes = minutes
	}
	return nil
}

// GetMFAConfig returns a copy of the current MFA configuration.
func (c *Config) GetMFAConfig() *MFAConfig {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.MFA == nil {
		return nil
	}
	// Return a copy
	return &MFAConfig{
		Enabled:                c.MFA.Enabled,
		Required:               c.MFA.Required,
		Issuer:                 c.MFA.Issuer,
		TOTPEnabled:            c.MFA.TOTPEnabled,
		WebAuthnEnabled:        c.MFA.WebAuthnEnabled,
		RecoveryCodesCount:     c.MFA.RecoveryCodesCount,
		ChallengeExpiryMinutes: c.MFA.ChallengeExpiryMinutes,
	}
}

// loadClaimCodeLength reads CLAIM_CODE_LENGTH. Unset yields the default; a
// non-integer or out-of-range value is an error. The 8-character floor matches
// utils.ValidateClaimCode, which every user-dashboard endpoint enforces.
func loadClaimCodeLength() (int, error) {
	value := strings.TrimSpace(os.Getenv("CLAIM_CODE_LENGTH"))
	if value == "" {
		return claimcode.DefaultLength, nil
	}
	n, err := claimcode.ParseLength(value)
	if err != nil {
		return 0, fmt.Errorf("CLAIM_CODE_LENGTH %w", err)
	}
	return n, nil
}

// validate ensures configuration values are sensible
func (c *Config) validate() error {
	if err := c.validatePaths(); err != nil {
		return err
	}

	if err := c.validateDatabaseSettings(); err != nil {
		return err
	}

	if err := c.validateStorageTypeSettings(); err != nil {
		return err
	}

	if err := c.validateStorageSettings(); err != nil {
		return err
	}

	if err := c.validateAuthSettings(); err != nil {
		return err
	}

	if err := c.validateEncryptionKey(); err != nil {
		return err
	}

	if err := c.validateChunkedUploadSettings(); err != nil {
		return err
	}

	if err := c.validateProxySettings(); err != nil {
		return err
	}

	if err := c.validateAutoBackupSettings(); err != nil {
		return err
	}

	if err := c.validateAPITokenSettings(); err != nil {
		return err
	}

	if err := c.validateMFASettings(); err != nil {
		return err
	}

	if err := c.validateSSOSettings(); err != nil {
		return err
	}

	if err := c.validateClamAVSettings(); err != nil {
		return err
	}

	if err := c.validateDownloadDecryptSettings(); err != nil {
		return err
	}

	return nil
}

// validateDownloadDecryptSettings rejects non-positive budgets for the
// ADR-017 decrypt-admission controls: a zero or negative
// LEGACY_DECRYPT_MAX_BYTES would refuse every legacy-encrypted download
// outright, and a zero or negative DOWNLOAD_DECRYPT_MEMORY_BUDGET would
// make utils.NewDecryptAdmission treat the budget as disabled (unlimited) —
// the opposite of what a operator setting either variable at all almost
// certainly intends.
func (c *Config) validateDownloadDecryptSettings() error {
	if c.LegacyDecryptMaxBytes <= 0 {
		return fmt.Errorf("LEGACY_DECRYPT_MAX_BYTES must be positive, got %d", c.LegacyDecryptMaxBytes)
	}
	if c.DownloadDecryptMemoryBudget <= 0 {
		return fmt.Errorf("DOWNLOAD_DECRYPT_MEMORY_BUDGET must be positive, got %d", c.DownloadDecryptMemoryBudget)
	}
	if c.MaxEncryptedDownloadsPerIP < 0 {
		return fmt.Errorf("MAX_ENCRYPTED_DOWNLOADS_PER_IP must be 0 (disabled) or positive, got %d", c.MaxEncryptedDownloadsPerIP)
	}
	return nil
}

// validateClamAVSettings rejects non-positive scan timeouts: a zero or
// negative deadline would make every scan fail immediately — an upload
// outage when failing closed, or every upload unverified under
// MALWARE_SCAN_ALLOW_UNVERIFIED.
func (c *Config) validateClamAVSettings() error {
	if c.ClamAV.Timeout <= 0 {
		return fmt.Errorf("CLAMAV_TIMEOUT must be positive (got %d)", c.ClamAV.Timeout)
	}
	if c.ClamAV.ScanTimeout <= 0 {
		return fmt.Errorf("CLAMAV_SCAN_TIMEOUT must be positive (got %d)", c.ClamAV.ScanTimeout)
	}
	return nil
}

// validateMFASettings validates MFA configuration
func (c *Config) validateMFASettings() error {
	if c.MFA == nil {
		return nil // MFA config is optional (will use defaults)
	}

	// If MFA is not enabled, skip further validation
	if !c.MFA.Enabled {
		return nil
	}

	// Validate issuer name length
	if len(c.MFA.Issuer) == 0 || len(c.MFA.Issuer) > 64 {
		return fmt.Errorf("MFA_ISSUER must be between 1 and 64 characters, got %d", len(c.MFA.Issuer))
	}

	// Validate recovery codes count (reasonable bounds: 5-20)
	if c.MFA.RecoveryCodesCount < 5 || c.MFA.RecoveryCodesCount > 20 {
		return fmt.Errorf("MFA_RECOVERY_CODES_COUNT must be between 5 and 20, got %d", c.MFA.RecoveryCodesCount)
	}

	// Validate challenge expiry (reasonable bounds: 1-30 minutes)
	if c.MFA.ChallengeExpiryMinutes < 1 || c.MFA.ChallengeExpiryMinutes > 30 {
		return fmt.Errorf("MFA_CHALLENGE_EXPIRY_MINUTES must be between 1 and 30, got %d", c.MFA.ChallengeExpiryMinutes)
	}

	// At least one MFA method must be enabled
	if !c.MFA.TOTPEnabled && !c.MFA.WebAuthnEnabled {
		return fmt.Errorf("at least one MFA method must be enabled (MFA_TOTP_ENABLED or MFA_WEBAUTHN_ENABLED)")
	}

	return nil
}

// validatePaths validates required path and port configuration fields
func (c *Config) validatePaths() error {
	if c.Port == "" {
		return fmt.Errorf("PORT cannot be empty")
	}

	if c.DBPath == "" {
		return fmt.Errorf("DB_PATH cannot be empty")
	}

	if c.UploadDir == "" {
		return fmt.Errorf("UPLOAD_DIR cannot be empty")
	}

	return nil
}

// validateStorageSettings validates file size, expiration, rate limits, and quota settings
func (c *Config) validateStorageSettings() error {
	if c.maxFileSize <= 0 {
		return fmt.Errorf("MAX_FILE_SIZE must be positive, got %d", c.maxFileSize)
	}

	if c.defaultExpirationHours <= 0 {
		return fmt.Errorf("DEFAULT_EXPIRATION_HOURS must be positive, got %d", c.defaultExpirationHours)
	}

	if c.maxExpirationHours <= 0 {
		return fmt.Errorf("MAX_EXPIRATION_HOURS must be positive, got %d", c.maxExpirationHours)
	}

	if c.defaultExpirationHours > c.maxExpirationHours {
		return fmt.Errorf("DEFAULT_EXPIRATION_HOURS (%d) cannot exceed MAX_EXPIRATION_HOURS (%d)", c.defaultExpirationHours, c.maxExpirationHours)
	}

	if c.CleanupIntervalMinutes <= 0 {
		return fmt.Errorf("CLEANUP_INTERVAL_MINUTES must be positive, got %d", c.CleanupIntervalMinutes)
	}

	if c.rateLimitUpload <= 0 {
		return fmt.Errorf("RATE_LIMIT_UPLOAD must be positive, got %d", c.rateLimitUpload)
	}

	if c.rateLimitDownload <= 0 {
		return fmt.Errorf("RATE_LIMIT_DOWNLOAD must be positive, got %d", c.rateLimitDownload)
	}

	if c.quotaLimitGB < 0 {
		return fmt.Errorf("QUOTA_LIMIT_GB must be 0 (unlimited) or positive, got %d", c.quotaLimitGB)
	}

	return nil
}

// validateAuthSettings validates session expiry and admin credential configuration
func (c *Config) validateAuthSettings() error {
	if c.SessionExpiryHours <= 0 {
		return fmt.Errorf("SESSION_EXPIRY_HOURS must be positive, got %d", c.SessionExpiryHours)
	}

	// Admin credentials validation - both or neither must be provided
	if (c.AdminUsername == "" && c.adminPassword != "") || (c.AdminUsername != "" && c.adminPassword == "") {
		return fmt.Errorf("both ADMIN_USERNAME and ADMIN_PASSWORD must be set to enable admin dashboard")
	}

	if c.AdminUsername != "" && len(c.AdminUsername) < 3 {
		return fmt.Errorf("ADMIN_USERNAME must be at least 3 characters")
	}

	if c.adminPassword != "" && len(c.adminPassword) < 8 {
		return fmt.Errorf("ADMIN_PASSWORD must be at least 8 characters")
	}

	return nil
}

// validateEncryptionKey validates the encryption key format if provided
func (c *Config) validateEncryptionKey() error {
	// Validate encryption key if provided (must be 64 hex characters = 32 bytes for AES-256)
	if c.EncryptionKey != "" {
		if len(c.EncryptionKey) != 64 {
			return fmt.Errorf("ENCRYPTION_KEY must be exactly 64 hexadecimal characters (32 bytes), got %d", len(c.EncryptionKey))
		}
		// Verify it's valid hex
		for _, ch := range c.EncryptionKey {
			if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')) {
				return fmt.Errorf("ENCRYPTION_KEY must contain only hexadecimal characters (0-9, a-f, A-F)")
			}
		}
	}

	return nil
}

// validateChunkedUploadSettings validates chunked upload configuration parameters
func (c *Config) validateChunkedUploadSettings() error {
	if c.ChunkedUploadThreshold < 0 {
		return fmt.Errorf("CHUNKED_UPLOAD_THRESHOLD must be non-negative, got %d", c.ChunkedUploadThreshold)
	}

	if c.PartialUploadExpiryHours <= 0 {
		return fmt.Errorf("PARTIAL_UPLOAD_EXPIRY_HOURS must be positive, got %d", c.PartialUploadExpiryHours)
	}

	return nil
}

// proxyPublicSpaceWarnBitsV4 and proxyPublicSpaceWarnBitsV6 are the
// broadness thresholds past which a TRUSTED_PROXY_IPS entry is flagged at
// startup as likely covering public address space (e.g. "0.0.0.0/0" or
// "::/0"). Chosen so that SafeShare's own default RFC1918 ranges (/8, /12,
// /16) never trigger the warning, while anything broader than the widest
// private block does.
const (
	proxyPublicSpaceWarnBitsV4 = 8
	proxyPublicSpaceWarnBitsV6 = 32
)

// validateProxySettings validates reverse proxy header trust configuration
func (c *Config) validateProxySettings() error {
	validProxySettings := map[string]bool{"auto": true, "true": true, "false": true}
	if !validProxySettings[c.TrustProxyHeaders] {
		return fmt.Errorf("TRUST_PROXY_HEADERS must be 'auto', 'true', or 'false', got '%s'", c.TrustProxyHeaders)
	}

	// T41: reject unknown keywords or malformed IPs/CIDRs up front rather
	// than silently ignoring them at request time. proxytrust.ParseListSplit
	// also expands the "cloudflare" keyword, so this validates that too.
	local, _, err := proxytrust.ParseListSplit(c.TrustedProxyIPs)
	if err != nil {
		return fmt.Errorf("invalid TRUSTED_PROXY_IPS: %w", err)
	}

	// T41 bug-hunter follow-up: these are deliberately warnings, not
	// errors -- an operator may have a legitimate reason to run this way
	// (e.g. a fully internal/dev deployment) -- but both are easy
	// misconfigurations to make silently, so we surface them once at
	// startup instead of only in the security docs.
	if c.TrustProxyHeaders == "true" {
		slog.Warn("TRUST_PROXY_HEADERS=true: X-Forwarded-For/X-Real-IP are trusted unconditionally, regardless of the immediate peer (RemoteAddr). TRUSTED_PROXY_IPS must still list every hop that can legitimately append to X-Forwarded-For, since it's used to walk the forwarded chain -- see docs/REVERSE_PROXY.md",
			"trust_proxy_headers", "true",
		)
	}
	for _, p := range local {
		addr := p.Addr()
		if addr.Is4() && p.Bits() < proxyPublicSpaceWarnBitsV4 {
			slog.Warn("TRUSTED_PROXY_IPS contains an IPv4 range broader than /8, which likely includes public address space",
				"prefix", p.String(),
			)
		} else if addr.Is6() && p.Bits() < proxyPublicSpaceWarnBitsV6 {
			slog.Warn("TRUSTED_PROXY_IPS contains an IPv6 range broader than /32, which likely includes public address space",
				"prefix", p.String(),
			)
		}
	}

	// T43: RATE_LIMIT_IPV6_PREFIX groups IPv6 clients into rate-limit/
	// concurrency-cap buckets by their leading N bits. Below 48 groups an
	// implausibly large address range (a /48 is already a full standard
	// end-site allocation) into one bucket; above 128 is meaningless.
	if c.RateLimitIPv6Prefix < proxytrust.MinRateLimitIPv6PrefixBits || c.RateLimitIPv6Prefix > proxytrust.MaxRateLimitIPv6PrefixBits {
		return fmt.Errorf("RATE_LIMIT_IPV6_PREFIX must be between %d and %d, got %d",
			proxytrust.MinRateLimitIPv6PrefixBits, proxytrust.MaxRateLimitIPv6PrefixBits, c.RateLimitIPv6Prefix)
	}

	return nil
}

// validateAutoBackupSettings validates automatic backup configuration
func (c *Config) validateAutoBackupSettings() error {
	if c.AutoBackup == nil {
		return nil // AutoBackup is optional
	}

	// If not enabled, skip further validation
	if !c.AutoBackup.Enabled {
		return nil
	}

	// Validate schedule is not empty
	if c.AutoBackup.Schedule == "" {
		return fmt.Errorf("AUTO_BACKUP_SCHEDULE cannot be empty when AUTO_BACKUP_ENABLED=true")
	}

	// Validate backup mode
	validModes := map[string]bool{"full": true, "database": true, "config": true}
	if !validModes[c.AutoBackup.Mode] {
		return fmt.Errorf("AUTO_BACKUP_MODE must be 'full', 'database', or 'config', got '%s'", c.AutoBackup.Mode)
	}

	// Validate retention days (0 = unlimited, positive = number of days)
	if c.AutoBackup.RetentionDays < 0 {
		return fmt.Errorf("AUTO_BACKUP_RETENTION_DAYS must be 0 (unlimited) or positive, got %d", c.AutoBackup.RetentionDays)
	}

	return nil
}

// validateAPITokenSettings validates API token limit configuration
func (c *Config) validateAPITokenSettings() error {
	if c.APIToken == nil {
		return nil // APIToken config is optional (will use defaults)
	}

	// Validate max tokens per user (reasonable bounds: 1-1000)
	if c.APIToken.MaxTokensPerUser < 1 || c.APIToken.MaxTokensPerUser > 1000 {
		return fmt.Errorf("MAX_API_TOKENS_PER_USER must be between 1 and 1000, got %d", c.APIToken.MaxTokensPerUser)
	}

	// Validate max expiry days (reasonable bounds: 1-3650, about 10 years)
	if c.APIToken.MaxExpiryDays < 1 || c.APIToken.MaxExpiryDays > 3650 {
		return fmt.Errorf("MAX_API_TOKEN_EXPIRY_DAYS must be between 1 and 3650, got %d", c.APIToken.MaxExpiryDays)
	}

	return nil
}

// validateDatabaseSettings validates database type and PostgreSQL configuration
func (c *Config) validateDatabaseSettings() error {
	// Validate database type
	validDBTypes := map[string]bool{"sqlite": true, "postgresql": true}
	if !validDBTypes[c.DatabaseType] {
		return fmt.Errorf("DATABASE_TYPE must be 'sqlite' or 'postgresql', got '%s'", c.DatabaseType)
	}

	// If PostgreSQL is selected, validate its configuration
	if c.DatabaseType == "postgresql" {
		if c.PostgreSQL == nil {
			return fmt.Errorf("PostgreSQL configuration is required when DATABASE_TYPE=postgresql")
		}

		if c.PostgreSQL.Host == "" {
			return fmt.Errorf("PG_HOST cannot be empty when DATABASE_TYPE=postgresql")
		}

		if c.PostgreSQL.Port <= 0 || c.PostgreSQL.Port > 65535 {
			return fmt.Errorf("PG_PORT must be between 1 and 65535, got %d", c.PostgreSQL.Port)
		}

		if c.PostgreSQL.User == "" {
			return fmt.Errorf("PG_USER cannot be empty when DATABASE_TYPE=postgresql")
		}

		if c.PostgreSQL.Database == "" {
			return fmt.Errorf("PG_DATABASE cannot be empty when DATABASE_TYPE=postgresql")
		}

		// Validate SSL mode
		validSSLModes := map[string]bool{
			"disable": true, "allow": true, "prefer": true,
			"require": true, "verify-ca": true, "verify-full": true,
		}
		if c.PostgreSQL.SSLMode != "" && !validSSLModes[c.PostgreSQL.SSLMode] {
			return fmt.Errorf("PG_SSL_MODE must be one of: disable, allow, prefer, require, verify-ca, verify-full")
		}

		// Validate max connections
		if c.PostgreSQL.MaxConnections < 1 || c.PostgreSQL.MaxConnections > 1000 {
			return fmt.Errorf("PG_MAX_CONNECTIONS must be between 1 and 1000, got %d", c.PostgreSQL.MaxConnections)
		}
	}

	return nil
}

// validateStorageTypeSettings validates storage type and S3 configuration
func (c *Config) validateStorageTypeSettings() error {
	// Validate storage type
	validStorageTypes := map[string]bool{"filesystem": true, "s3": true}
	if !validStorageTypes[c.StorageType] {
		return fmt.Errorf("STORAGE_TYPE must be 'filesystem' or 's3', got '%s'", c.StorageType)
	}

	// If S3 is selected, validate its configuration
	if c.StorageType == "s3" {
		if c.S3 == nil {
			return fmt.Errorf("S3 configuration is required when STORAGE_TYPE=s3")
		}

		if c.S3.Bucket == "" {
			return fmt.Errorf("S3_BUCKET cannot be empty when STORAGE_TYPE=s3")
		}

		if c.S3.Region == "" {
			return fmt.Errorf("S3_REGION cannot be empty when STORAGE_TYPE=s3")
		}

		if c.S3.StorageQuota < 0 {
			return fmt.Errorf("S3_STORAGE_QUOTA must be 0 (unlimited) or positive, got %d", c.S3.StorageQuota)
		}
	}

	return nil
}

// loadS3Config loads S3 configuration from environment variables.
// Environment variables:
//   - S3_BUCKET: S3 bucket name (required)
//   - S3_REGION: AWS region (default: us-east-1)
//   - S3_ENDPOINT: Custom S3 endpoint for MinIO (optional)
//   - S3_ACCESS_KEY_ID: AWS access key ID (optional, use IAM roles if not set)
//   - S3_SECRET_ACCESS_KEY: AWS secret access key (optional)
//   - S3_PATH_STYLE: Use path-style addressing (default: false, set true for MinIO)
//   - S3_STORAGE_QUOTA: Storage quota in bytes (default: 0 = unlimited)
func loadS3Config() *S3Config {
	return &S3Config{
		Bucket:          getEnv("S3_BUCKET", ""),
		Region:          getEnv("S3_REGION", "us-east-1"),
		Endpoint:        getEnv("S3_ENDPOINT", ""),
		AccessKeyID:     getEnv("S3_ACCESS_KEY_ID", ""),
		SecretAccessKey: getEnv("S3_SECRET_ACCESS_KEY", ""),
		PathStyle:       getEnvBool("S3_PATH_STYLE", false),
		StorageQuota:    getEnvInt64("S3_STORAGE_QUOTA", 0),
	}
}

// loadAutoBackupConfig loads automatic backup configuration from environment variables.
// Environment variables:
//   - AUTO_BACKUP_ENABLED: Enable automatic backups (default: false)
//   - AUTO_BACKUP_SCHEDULE: Cron expression (default: "0 2 * * *" = 2 AM daily)
//   - AUTO_BACKUP_MODE: Backup mode - full, database, config (default: full)
//   - AUTO_BACKUP_RETENTION_DAYS: Days to keep backups, 0 = unlimited (default: 30)
func loadAutoBackupConfig() *AutoBackupConfig {
	return &AutoBackupConfig{
		Enabled:       getEnvBool("AUTO_BACKUP_ENABLED", false),
		Schedule:      getEnv("AUTO_BACKUP_SCHEDULE", "0 2 * * *"),
		Mode:          getEnv("AUTO_BACKUP_MODE", "full"),
		RetentionDays: getEnvInt("AUTO_BACKUP_RETENTION_DAYS", 30),
	}
}

// loadAPITokenConfig loads API token limit configuration from environment variables.
// Environment variables:
//   - MAX_API_TOKENS_PER_USER: Maximum tokens per user (default: 10)
//   - MAX_API_TOKEN_EXPIRY_DAYS: Maximum token expiration in days (default: 365)
func loadAPITokenConfig() *APITokenConfig {
	return &APITokenConfig{
		MaxTokensPerUser: getEnvInt("MAX_API_TOKENS_PER_USER", 10),
		MaxExpiryDays:    getEnvInt("MAX_API_TOKEN_EXPIRY_DAYS", 365),
	}
}

// loadMFAConfig loads MFA configuration from environment variables.
// Environment variables:
//   - MFA_ENABLED: Enable MFA feature (default: false)
//   - MFA_REQUIRED: Require MFA for all users (default: false)
//   - MFA_ISSUER: TOTP issuer name shown in authenticator apps (default: "SafeShare")
//   - MFA_TOTP_ENABLED: Enable TOTP as MFA method (default: true)
//   - MFA_WEBAUTHN_ENABLED: Enable WebAuthn as MFA method (default: true)
//   - MFA_RECOVERY_CODES_COUNT: Number of recovery codes to generate (default: 10)
//   - MFA_CHALLENGE_EXPIRY_MINUTES: How long MFA challenges are valid (default: 5)
func loadMFAConfig() *MFAConfig {
	return &MFAConfig{
		Enabled:                getEnvBool("MFA_ENABLED", false),
		Required:               getEnvBool("MFA_REQUIRED", false),
		Issuer:                 getEnv("MFA_ISSUER", "SafeShare"),
		TOTPEnabled:            getEnvBool("MFA_TOTP_ENABLED", true),
		WebAuthnEnabled:        getEnvBool("MFA_WEBAUTHN_ENABLED", true),
		RecoveryCodesCount:     getEnvInt("MFA_RECOVERY_CODES_COUNT", 10),
		ChallengeExpiryMinutes: getEnvInt("MFA_CHALLENGE_EXPIRY_MINUTES", 5),
	}
}

// loadPostgreSQLConfig loads PostgreSQL configuration from environment variables.
// Environment variables:
//   - PG_HOST: PostgreSQL host (default: localhost)
//   - PG_PORT: PostgreSQL port (default: 5432)
//   - PG_USER: PostgreSQL user (required)
//   - PG_PASSWORD: PostgreSQL password (default: empty)
//   - PG_DATABASE: PostgreSQL database name (required)
//   - PG_SSL_MODE: SSL mode (default: prefer)
//   - PG_MAX_CONNECTIONS: Maximum pool connections (default: 25)
//   - PG_AUTO_MIGRATE: Auto-run migrations on startup (default: true)
//   - PG_OPTIONS: Additional connection options (default: empty)
func loadPostgreSQLConfig() *PostgreSQLConfig {
	return &PostgreSQLConfig{
		Host:           getEnv("PG_HOST", "localhost"),
		Port:           getEnvInt("PG_PORT", 5432),
		User:           getEnv("PG_USER", ""),
		Password:       getEnv("PG_PASSWORD", ""),
		Database:       getEnv("PG_DATABASE", ""),
		SSLMode:        getEnv("PG_SSL_MODE", "prefer"),
		MaxConnections: getEnvInt("PG_MAX_CONNECTIONS", 25),
		AutoMigrate:    getEnvBool("PG_AUTO_MIGRATE", true),
		Options:        getEnv("PG_OPTIONS", ""),
	}
}

// getEnv retrieves an environment variable or returns a default value
func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

// getEnvInt retrieves an integer environment variable or returns a default value
func getEnvInt(key string, defaultValue int) int {
	if value := os.Getenv(key); value != "" {
		if intValue, err := strconv.Atoi(value); err == nil {
			return intValue
		}
	}
	return defaultValue
}

// getEnvInt64 retrieves an int64 environment variable or returns a default value
func getEnvInt64(key string, defaultValue int64) int64 {
	if value := os.Getenv(key); value != "" {
		if intValue, err := strconv.ParseInt(value, 10, 64); err == nil {
			return intValue
		}
	}
	return defaultValue
}

// getEnvList retrieves a comma-separated list from environment variable
func getEnvList(key, defaultValue string) []string {
	value := getEnv(key, defaultValue)
	if value == "" {
		return []string{}
	}

	parts := strings.Split(value, ",")
	result := make([]string, 0, len(parts))

	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			// Ensure extensions start with a dot
			if !strings.HasPrefix(trimmed, ".") {
				trimmed = "." + trimmed
			}
			result = append(result, strings.ToLower(trimmed))
		}
	}

	return result
}

// getEnvBool retrieves a boolean environment variable or returns a default value
func getEnvBool(key string, defaultValue bool) bool {
	if value := os.Getenv(key); value != "" {
		// Parse common boolean representations
		value = strings.ToLower(strings.TrimSpace(value))
		if value == "true" || value == "1" || value == "yes" || value == "on" {
			return true
		}
		if value == "false" || value == "0" || value == "no" || value == "off" {
			return false
		}
	}
	return defaultValue
}
