package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fjmerc/safeshare/internal/audit"
	"github.com/fjmerc/safeshare/internal/backup"
	"github.com/fjmerc/safeshare/internal/config"
	"github.com/fjmerc/safeshare/internal/database"
	"github.com/fjmerc/safeshare/internal/handlers"
	"github.com/fjmerc/safeshare/internal/metrics"
	"github.com/fjmerc/safeshare/internal/middleware"
	"github.com/fjmerc/safeshare/internal/models"
	"github.com/fjmerc/safeshare/internal/privacy"
	"github.com/fjmerc/safeshare/internal/repository/sqlite"
	"github.com/fjmerc/safeshare/internal/static"
	"github.com/fjmerc/safeshare/internal/storage"
	"github.com/fjmerc/safeshare/internal/storage/filesystem"
	"github.com/fjmerc/safeshare/internal/utils"
	"github.com/fjmerc/safeshare/internal/webauthn"
	"github.com/fjmerc/safeshare/internal/webhooks"
)

func main() {
	if err := run(); err != nil {
		slog.Error("fatal error", "error", err)
		os.Exit(1)
	}
}

// run is the main application entry point that can be tested
func run() error {
	// Setup structured logging
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	// Load configuration
	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("failed to load configuration: %w", err)
	}
	if err := requireWiredBackends(cfg); err != nil {
		return err
	}
	// Apply CLAIM_CODE_LENGTH process-wide: the repository layer's claim-code
	// regeneration has no config access and reads the length from utils.
	if err := utils.SetClaimCodeLength(cfg.ClaimCodeLength); err != nil {
		return fmt.Errorf("failed to apply CLAIM_CODE_LENGTH: %w", err)
	}
	// APP_VERSION unset: report the real release version (config cannot
	// import handlers, so the fallback is applied here).
	if cfg.Version == "" {
		cfg.Version = handlers.Version
	}

	// Apply proxy trust settings process-wide so helpers without config
	// access (middleware, handler shortcuts) honor TRUST_PROXY_HEADERS
	utils.ConfigureClientIPTrust(cfg.GetTrustProxyHeaders(), cfg.GetTrustedProxyIPs(), cfg.IsAnonymousMode())
	privacy.SetAnonymousMode(cfg.IsAnonymousMode())
	middleware.SetTokenScopeEnforcement(cfg.EnforceAPITokenScopes)
	if !cfg.EnforceAPITokenScopes {
		slog.Warn("ENFORCE_API_TOKEN_SCOPES=false: API tokens can use every route their user can, whatever their scopes")
	}

	// T43: apply the IPv6 rate-limit grouping width process-wide so every
	// per-IP limiter/concurrency cap (upload/download rate limits, login
	// attempt limits, in-flight download/decrypt caps) groups IPv6 clients
	// by the same configured prefix instead of the full address.
	utils.ConfigureRateLimitIPv6Prefix(cfg.GetRateLimitIPv6Prefix())

	slog.Info("starting safeshare",
		"port", cfg.Port,
		"max_file_size", cfg.GetMaxFileSize(),
		"default_expiration_hours", cfg.GetDefaultExpirationHours(),
		"admin_enabled", cfg.AdminUsername != "" && cfg.GetAdminPassword() != "",
	)

	// Initialize database
	// Anonymous mode: overwrite deleted rows instead of leaving them
	// recoverable in free pages (PRAGMA secure_delete on every connection).
	db, err := database.InitializeWithOptions(cfg.DBPath, database.Options{SecureDelete: cfg.IsAnonymousMode()})
	if err != nil {
		return fmt.Errorf("failed to initialize database: %w", err)
	}
	defer db.Close()

	slog.Info("database initialized", "path", cfg.DBPath)

	// Initialize repositories
	repos, err := sqlite.NewRepositories(cfg, db)
	if err != nil {
		return fmt.Errorf("failed to create repositories: %w", err)
	}

	slog.Info("repositories initialized")

	// Tamper-evident audit log (ADR-018). The signing key lives outside the
	// database: AUDIT_LOG_KEY, or a key file generated next to it.
	auditEnabled, err := audit.Enabled(os.Getenv("AUDIT_LOG"), cfg.IsAnonymousMode())
	if err != nil {
		return err
	}
	var auditLogger *audit.Logger
	if auditEnabled {
		auditKey, err := audit.LoadKey(os.Getenv("AUDIT_LOG_KEY"), filepath.Dir(cfg.DBPath))
		if err != nil {
			return fmt.Errorf("failed to load audit log key: %w", err)
		}
		auditLogger = audit.NewLogger(repos.AuditLogs, auditKey)
		auditLogger.CheckKey(context.Background())
		audit.SetDefault(auditLogger)
		slog.Info("audit log enabled", "key_id", auditKey.ID, "key_source", auditKey.Source)
	} else {
		slog.Info("audit log disabled", "anonymous_mode", cfg.IsAnonymousMode(), "AUDIT_LOG", os.Getenv("AUDIT_LOG"))
		// Entries from before it was turned off stay (and aren't pruned).
		if old, err := repos.AuditLogs.List(context.Background(), models.AuditLogFilter{Limit: 1}); err == nil && len(old) > 0 {
			slog.Warn("audit log is disabled but still holds entries recorded earlier; they remain visible to admins",
				"entries_up_to_id", old[0].ID)
		}
	}

	// Initialize admin credentials if admin is enabled
	if cfg.AdminUsername != "" && cfg.GetAdminPassword() != "" {
		err = repos.Admin.InitializeCredentials(context.Background(), cfg.AdminUsername, cfg.GetAdminPassword())
		if err != nil {
			return fmt.Errorf("failed to initialize admin credentials: %w", err)
		}
		slog.Info("admin credentials initialized", "username", cfg.AdminUsername)
	}

	// Anonymous mode must never run egress features, even if the environment
	// enables them (in-memory here; the database copy is corrected below).
	enforceAnonymousModeEgress(context.Background(), cfg, nil)

	// Load all settings from database (overrides environment variables if set)
	if dbSettings, err := repos.Settings.Get(context.Background()); err != nil {
		slog.Error("failed to load settings from database", "error", err)
	} else if dbSettings != nil {
		// Database has settings - use them instead of env vars
		cfg.SetQuotaLimitGB(dbSettings.QuotaLimitGB)
		cfg.SetMaxFileSize(dbSettings.MaxFileSizeBytes)
		// Apply both together: one at a time, a saved default above the
		// environment's max would be refused and silently dropped.
		if err := cfg.SetExpirationHours(dbSettings.DefaultExpirationHours, dbSettings.MaxExpirationHours); err != nil {
			slog.Error("failed to apply saved expiration settings; keeping environment values",
				"error", err,
				"default_expiration_hours", dbSettings.DefaultExpirationHours,
				"max_expiration_hours", dbSettings.MaxExpirationHours,
			)
		}
		cfg.SetRateLimitUpload(dbSettings.RateLimitUpload)
		cfg.SetRateLimitDownload(dbSettings.RateLimitDownload)
		cfg.SetBlockedExtensions(dbSettings.BlockedExtensions)

		// Load feature flags from database
		cfg.Features.SetAll(config.FeatureFlagsData{
			EnablePostgreSQL:  dbSettings.FeaturePostgreSQL,
			EnableS3Storage:   dbSettings.FeatureS3Storage,
			EnableSSO:         dbSettings.FeatureSSO,
			EnableMFA:         dbSettings.FeatureMFA,
			EnableWebhooks:    dbSettings.FeatureWebhooks,
			EnableAPITokens:   dbSettings.FeatureAPITokens,
			EnableMalwareScan: dbSettings.FeatureMalwareScan,
			EnableBackups:     dbSettings.FeatureBackups,
		})

		// Load MFA configuration from database (syncs with feature flag)
		if dbSettings.FeatureMFA {
			cfg.SetMFAEnabled(true)
			cfg.SetMFARequired(dbSettings.MFARequired)
			if dbSettings.MFAIssuer != "" {
				cfg.SetMFAIssuer(dbSettings.MFAIssuer)
			}
			cfg.SetMFATOTPEnabled(dbSettings.MFATOTPEnabled)
			cfg.SetMFAWebAuthnEnabled(dbSettings.MFAWebAuthnEnabled)
			if dbSettings.MFARecoveryCodesCount > 0 {
				cfg.SetMFARecoveryCodesCount(dbSettings.MFARecoveryCodesCount)
			}
			if dbSettings.MFAChallengeExpiryMinutes > 0 {
				cfg.SetMFAChallengeExpiryMinutes(dbSettings.MFAChallengeExpiryMinutes)
			}
			slog.Info("loaded MFA config from database",
				"enabled", true,
				"required", dbSettings.MFARequired,
				"issuer", dbSettings.MFAIssuer,
			)
		}

		// Load SSO configuration from database (syncs with feature flag)
		if dbSettings.FeatureSSO {
			cfg.SetSSOEnabled(true)
			cfg.SetSSOAutoProvision(dbSettings.SSOAutoProvision)
			if dbSettings.SSODefaultRole != "" {
				cfg.SetSSODefaultRole(dbSettings.SSODefaultRole)
			}
			if dbSettings.SSOSessionLifetime > 0 {
				cfg.SetSSOSessionLifetime(dbSettings.SSOSessionLifetime)
			}
			if dbSettings.SSOStateExpiryMinutes > 0 {
				cfg.SetSSOStateExpiryMinutes(dbSettings.SSOStateExpiryMinutes)
			}
			slog.Info("loaded SSO config from database",
				"enabled", true,
				"auto_provision", dbSettings.SSOAutoProvision,
				"default_role", dbSettings.SSODefaultRole,
			)
		}

		slog.Info("loaded settings from database",
			"quota_limit_gb", dbSettings.QuotaLimitGB,
			"max_file_size_bytes", dbSettings.MaxFileSizeBytes,
			"default_expiration_hours", dbSettings.DefaultExpirationHours,
			"max_expiration_hours", dbSettings.MaxExpirationHours,
			"rate_limit_upload", dbSettings.RateLimitUpload,
			"rate_limit_download", dbSettings.RateLimitDownload,
			"blocked_extensions", dbSettings.BlockedExtensions,
		)
	}

	// Database flags may have enabled egress features in anonymous mode.
	enforceAnonymousModeEgress(context.Background(), cfg, repos.Settings)

	if cfg.IsClientEncryptionRequired() {
		slog.Info("client-side encryption is required for uploads (REQUIRE_CLIENT_ENCRYPTION)")
		clientEncryptionScanConflict(cfg)
	}
	logDropPage(cfg)
	for _, warning := range cfg.BundleLimitWarnings() {
		slog.Warn(warning)
	}

	// Create upload directory if it doesn't exist
	if err := os.MkdirAll(cfg.UploadDir, 0755); err != nil {
		return fmt.Errorf("failed to create upload directory: %w", err)
	}

	slog.Info("upload directory ready", "path", cfg.UploadDir)

	// Initialize storage backend. SH-2.2 deletes the local-FS
	// storage.EncryptedStorage wrapper — production handlers call
	// utils.EncryptFileStreamingV2 directly against the underlying
	// filesystem path for uploads, and utils.OpenSFSEReader (driving
	// http.ServeContent) for downloads, so the wrapper layer was dead code
	// (only its HealthCheck passthrough was reached). Encryption at rest is
	// unchanged: every upload still flows through SFSE2 in the upload
	// handlers (see internal/handlers/upload.go and assembly_worker.go).
	fsStorage, err := filesystem.NewFilesystemStorage(cfg.UploadDir)
	if err != nil {
		return fmt.Errorf("failed to initialize filesystem storage: %w", err)
	}
	var storageBackend storage.StorageBackend = fsStorage
	if utils.IsEncryptionEnabled(cfg.EncryptionKey) {
		slog.Info("storage initialized with encryption (SFSE2 emitted directly by upload handlers)")
	} else {
		slog.Info("storage initialized without encryption")
	}

	// Make storage backend available to handlers
	handlers.SetStorageBackend(storageBackend)

	// SH-2.3 bug-hunter M3: install the per-(file, IP) in-flight reservation
	// cap so a single attacker can't burst-hold many slots concurrently on
	// `max_downloads=N` files. The global rate limiter caps total requests/IP/hr;
	// this caps concurrent ones per file. nil tracker (cfg value 0) disables
	// the cap; the handler still rate-limits via middleware.
	handlers.SetInFlightTracker(handlers.NewInFlightTracker(cfg.MaxInFlightPerIPPerFile))

	// ADR-017 (T34): install the process-wide decrypt-memory admission
	// budget claim downloads acquire from before decrypting an SFSE chunk
	// buffer or a legacy full file into RAM.
	handlers.SetDecryptAdmission(utils.NewDecryptAdmission(cfg.DownloadDecryptMemoryBudget))

	// ADR-017: install the operator-configured per-IP concurrency cap for
	// encrypted claim downloads (MAX_ENCRYPTED_DOWNLOADS_PER_IP, default 8;
	// 0 disables it). Raise or disable this for Tor/Ghost-mode or any
	// deployment behind an untrusted/non-forwarding proxy where every
	// client shares one apparent IP — see docs/TOR_DEPLOYMENT.md.
	handlers.SetEncryptedRangeIPTracker(handlers.NewInFlightTracker(cfg.MaxEncryptedDownloadsPerIP))

	// SH-1.4: size the chunked-upload assembly worker pool from config. The
	// handler returns 503 with Retry-After once all slots are in use; raise
	// ASSEMBLY_WORKERS_MAX to absorb burstier upload completions.
	handlers.InitAssemblyWorkers(cfg.AssemblyWorkersMax)

	// ADR-016: force-expire every "processing" partial_uploads row's lease
	// before accepting any HTTP requests. SQLite is single-process, so any
	// row still "processing" at this point belongs to a worker that died
	// with the previous process — its lease can never be legitimately
	// renewed, and expiring it here (rather than waiting out the TTL) lets
	// the assembly recovery worker's first sweep take it over immediately.
	//
	// Guarded to SQLite specifically (bug-hunter finding L4): this binary
	// currently only ever constructs a SQLite-backed *repository.Repositories
	// (see sqlite.NewRepositories above) regardless of cfg.DatabaseType, so
	// the guard is a no-op today. It exists so that if/when this entry point
	// grows a PostgreSQL-backed path (multi-instance HA — see
	// docs/HA_DEPLOYMENT.md), a fresh instance starting up doesn't
	// force-expire leases that other, still-running instances legitimately
	// hold: PostgreSQL correctness there must rely on the TTL alone, exactly
	// as ExpireAllLeases's own doc comment already says.
	if cfg.DatabaseType != "postgresql" {
		if err := repos.PartialUploads.ExpireAllLeases(context.Background()); err != nil {
			slog.Error("failed to expire stale assembly leases at startup", "error", err)
		}
	}

	// Initialize webhook dispatcher. Anonymous mode never runs one: webhooks
	// connect to third-party URLs. Outside anonymous mode the emit gate also
	// re-checks the Webhooks feature flag on every event.
	handlers.SetWebhookEmitGate(func() bool {
		return !cfg.IsAnonymousMode() && cfg.Features.IsWebhooksEnabled()
	})
	if cfg.IsAnonymousMode() {
		slog.Info("webhook dispatcher not started (anonymous mode)")
	} else {
		webhookMetrics := webhooks.NewPrometheusMetrics()
		webhookDB := database.NewWebhookDBAdapter(db)
		webhookDispatcher := webhooks.NewDispatcher(webhookDB, 5, 1000, webhookMetrics)
		// SH-1.1: SSRF guard on webhook delivery. Off by default; operators that
		// legitimately webhook against localhost (homelab / dev) opt in via
		// WEBHOOK_ALLOW_PRIVATE_TARGETS (mapped onto cfg.AllowPrivateWebhookTargets).
		webhooks.SetAllowPrivateNetworks(cfg.AllowPrivateWebhookTargets)
		webhookDispatcher.Start()
		defer webhookDispatcher.Shutdown()
		slog.Info("webhook dispatcher started",
			"workers", 5,
			"buffer_size", 1000,
			"allow_private_targets", cfg.AllowPrivateWebhookTargets)

		// Make webhook dispatcher available to handlers
		handlers.SetWebhookDispatcher(webhookDispatcher)
	}

	// Initialize WebAuthn service if MFA + WebAuthn is enabled
	if cfg.MFA != nil && cfg.MFA.Enabled && cfg.MFA.WebAuthnEnabled {
		webauthnSvc, err := webauthn.NewService(cfg)
		if err != nil {
			slog.Error("failed to initialize WebAuthn service", "error", err)
			// Don't fail startup - WebAuthn is optional, TOTP can still work
		} else {
			handlers.SetWebAuthnService(webauthnSvc)
			slog.Info("WebAuthn service initialized",
				"rpid", webauthnSvc.GetRPID(),
				"origins", webauthnSvc.GetRPOrigins(),
			)
		}
	}

	// Initialize backup scheduler
	backupScheduler := backup.NewScheduler(cfg, repos)
	if cfg.AutoBackup != nil && cfg.AutoBackup.Enabled {
		if err := backupScheduler.Start(context.Background()); err != nil {
			slog.Error("failed to start backup scheduler", "error", err)
		} else {
			slog.Info("backup scheduler started",
				"schedule", cfg.AutoBackup.Schedule,
				"mode", cfg.AutoBackup.Mode,
				"retention_days", cfg.AutoBackup.RetentionDays,
			)
		}
	} else {
		slog.Info("automatic backups disabled (set AUTO_BACKUP_ENABLED=true to enable)")
	}
	defer backupScheduler.Stop()

	// Record start time for health checks
	startTime := time.Now()

	// Setup HTTP router
	mux := http.NewServeMux()

	// Register public API routes (with IP blocking middleware and conditional user auth)
	ipBlockMw := middleware.IPBlockCheck(repos, cfg)
	anonMode := cfg.IsAnonymousMode()
	optionalUserAuth := middleware.OptionalUserAuth(repos, anonMode)
	userAuth := middleware.UserAuth(repos, anonMode)
	tokenAudit := middleware.APITokenAuditLog(repos, anonMode)
	// Unauthenticated MFA-login-verification group (/api/auth/mfa/verify,
	// webauthn/begin, webauthn/finish) shares one budget - see
	// middleware.MFALoginLimiter. Each route below supplies its own success
	// predicate via Wrap: webauthn/begin proves nothing about the caller and
	// must never count as a genuine attempt either way (middleware.AlwaysRefund),
	// and /mfa/verify's own 429s are refunded (middleware.MFAVerifyLoginSuccess).
	mfaLoginLimiter := middleware.NewMFALoginLimiter(anonMode)
	mfaVerifyLoginHandler := mfaLoginLimiter.Wrap("MFA login verification", middleware.MFAVerifyLoginSuccess)(
		http.HandlerFunc(handlers.MFAVerifyLoginHandler(repos, cfg)))
	webauthnLoginBeginHandler := mfaLoginLimiter.Wrap("WebAuthn login begin", middleware.AlwaysRefund)(
		http.HandlerFunc(handlers.MFAWebAuthnLoginBeginHandler(repos, cfg)))
	webauthnLoginFinishHandler := mfaLoginLimiter.Wrap("WebAuthn login finish", middleware.DefaultLoginSuccess)(
		http.HandlerFunc(handlers.MFAWebAuthnLoginFinishHandler(repos, cfg)))

	// Authenticated MFA-enrollment routes (TOTP verify-and-enable, TOTP
	// disable) get their own instance, keyed by user ID rather than IP - see
	// middleware.RateLimitMFAEnrollment.
	mfaEnrollmentRateLimit := middleware.RateLimitMFAEnrollment(anonMode)

	// Select authentication middleware for uploads based on configuration
	var uploadAuthMw func(http.Handler) http.Handler
	if cfg.RequireAuthForUpload {
		uploadAuthMw = userAuth // Require authentication
		slog.Info("upload authentication required", "require_auth_for_upload", true)
	} else {
		uploadAuthMw = optionalUserAuth // Allow anonymous uploads
		slog.Info("anonymous uploads enabled", "require_auth_for_upload", false)
	}

	// Upload endpoint with conditional authentication and token audit logging
	// API tokens may only use the routes listed in
	// internal/middleware/token_policy.go; add a route there if scripts
	// should reach it with a token.
	mux.HandleFunc("/api/upload", func(w http.ResponseWriter, r *http.Request) {
		ipBlockMw(uploadAuthMw(tokenAudit(http.HandlerFunc(handlers.UploadHandler(repos, cfg))))).ServeHTTP(w, r)
	})

	// Chunked upload endpoints with conditional authentication and token audit logging
	mux.HandleFunc("/api/upload/init", func(w http.ResponseWriter, r *http.Request) {
		ipBlockMw(uploadAuthMw(tokenAudit(http.HandlerFunc(handlers.UploadInitHandler(repos, cfg))))).ServeHTTP(w, r)
	})

	mux.HandleFunc("/api/upload/chunk/", func(w http.ResponseWriter, r *http.Request) {
		ipBlockMw(uploadAuthMw(tokenAudit(http.HandlerFunc(handlers.UploadChunkHandler(repos, cfg))))).ServeHTTP(w, r)
	})

	mux.HandleFunc("/api/upload/complete/", func(w http.ResponseWriter, r *http.Request) {
		ipBlockMw(uploadAuthMw(tokenAudit(http.HandlerFunc(handlers.UploadCompleteHandler(repos, cfg))))).ServeHTTP(w, r)
	})

	mux.HandleFunc("/api/upload/status/", func(w http.ResponseWriter, r *http.Request) {
		ipBlockMw(uploadAuthMw(tokenAudit(http.HandlerFunc(handlers.UploadStatusHandler(repos, cfg))))).ServeHTTP(w, r)
	})

	// Bundles (one link for several files): create a draft, then publish or
	// delete it with the upload token it returns. Members are uploaded
	// through /api/upload and /api/upload/init. Same auth as uploading.
	mux.HandleFunc("/api/bundles", func(w http.ResponseWriter, r *http.Request) {
		ipBlockMw(uploadAuthMw(tokenAudit(http.HandlerFunc(handlers.BundleCreateHandler(repos, cfg))))).ServeHTTP(w, r)
	})
	mux.HandleFunc("/api/bundles/", func(w http.ResponseWriter, r *http.Request) {
		ipBlockMw(uploadAuthMw(tokenAudit(http.HandlerFunc(handlers.BundleManageHandler(repos, cfg))))).ServeHTTP(w, r)
	})

	// No-JavaScript drop page (DROP_RECIPIENT; 404 when unset). Open to
	// anyone, like anonymous uploads: senders have no account.
	dropPage := handlers.DropPageHandler(cfg)
	dropPost := handlers.DropHandler(repos, cfg)
	mux.HandleFunc("/drop", func(w http.ResponseWriter, r *http.Request) {
		handler := func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet, http.MethodHead:
				dropPage(w, r)
			case http.MethodPost:
				dropPost(w, r)
			default:
				w.Header().Set("Allow", "GET, HEAD, POST")
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		}
		ipBlockMw(http.HandlerFunc(handler)).ServeHTTP(w, r)
	})

	// Note: Order matters - info endpoint must be registered before catch-all claim handler
	mux.HandleFunc("/api/claim/", func(w http.ResponseWriter, r *http.Request) {
		handler := func(w http.ResponseWriter, r *http.Request) {
			if strings.HasSuffix(r.URL.Path, "/info") {
				handlers.ClaimInfoHandler(repos, cfg)(w, r)
			} else {
				handlers.ClaimHandler(repos, cfg)(w, r)
			}
		}
		ipBlockMw(http.HandlerFunc(handler)).ServeHTTP(w, r)
	})

	// Bundle receive routes: same middleware as /api/claim/ (no user auth).
	mux.HandleFunc("/api/bundle/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/info") {
			ipBlockMw(http.HandlerFunc(handlers.BundleInfoHandler(repos, cfg))).ServeHTTP(w, r)
			return
		}
		ipBlockMw(http.HandlerFunc(handlers.BundleFileHandler(repos, cfg))).ServeHTTP(w, r)
	})

	// Health check endpoints (no auth required for monitoring)
	// Note: Health handlers still use *sql.DB - use repos.DB for backward compatibility
	mux.HandleFunc("/health", handlers.HealthHandler(repos.DB, cfg, startTime))
	mux.HandleFunc("/health/live", handlers.HealthLivenessHandler(repos.DB))
	mux.HandleFunc("/health/ready", handlers.HealthReadinessHandler(repos.DB, cfg, startTime))

	// Prometheus metrics endpoint (no auth required for Prometheus scraper)
	// Note: Metrics handler still uses *sql.DB - use repos.DB for backward compatibility
	// Anonymous mode: not mounted unless METRICS_IN_ANONYMOUS_MODE=true, since
	// it is unauthenticated and exposes usage statistics.
	if metricsEndpointEnabled(cfg) {
		mux.Handle("/metrics", handlers.MetricsHandler(repos.DB, cfg))
	} else {
		slog.Info("/metrics endpoint not mounted in anonymous mode (set METRICS_IN_ANONYMOUS_MODE=true to enable)")
	}

	// Public configuration endpoint (no auth required)
	mux.HandleFunc("/api/config", handlers.PublicConfigHandler(cfg))

	// User authentication routes (public - no auth required)
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		// Check if user is already authenticated
		cookie, err := r.Cookie("user_session")
		if err == nil {
			// Has cookie, verify it's valid
			session, _ := repos.Users.GetSession(r.Context(), cookie.Value)
			if session != nil {
				// Valid session, redirect to dashboard
				http.Redirect(w, r, "/dashboard", http.StatusFound)
				return
			}
		}
		// Not authenticated, serve login page
		serveUserPage("login.html")(w, r)
	})
	// Login endpoint with MFA support
	// If MFA is enabled globally, uses the MFA-aware handler
	// Otherwise, falls back to standard login handler
	registerUserLoginRoute(mux, repos, cfg, anonMode)

	// MFA login verification endpoint (no auth required - uses challenge token)
	// Rate limited to prevent brute-force attacks on TOTP codes
	mux.HandleFunc("/api/auth/mfa/verify", func(w http.ResponseWriter, r *http.Request) {
		mfaVerifyLoginHandler.ServeHTTP(w, r)
	})

	// User dashboard routes (auth required)
	// Note: userAuth already defined above for conditional upload middleware

	mux.HandleFunc("/dashboard", func(w http.ResponseWriter, r *http.Request) {
		userAuth(http.HandlerFunc(serveUserDashboard(cfg))).ServeHTTP(w, r)
	})

	mux.HandleFunc("/api/auth/logout", func(w http.ResponseWriter, r *http.Request) {
		userAuth(http.HandlerFunc(handlers.UserLogoutHandler(repos, cfg))).ServeHTTP(w, r)
	})

	mux.HandleFunc("/api/auth/user", func(w http.ResponseWriter, r *http.Request) {
		userAuth(http.HandlerFunc(handlers.UserGetCurrentHandler(repos))).ServeHTTP(w, r)
	})

	// Built once, outside the per-request closure (see registerUserLoginRoute
	// for why), and inside userAuth so it can key by the authenticated user.
	changePasswordHandler := userAuth(middleware.RateLimitChangePassword(anonMode)(
		http.HandlerFunc(handlers.UserChangePasswordHandler(repos, cfg))))
	mux.HandleFunc("/api/auth/change-password", func(w http.ResponseWriter, r *http.Request) {
		changePasswordHandler.ServeHTTP(w, r)
	})

	// User file management routes (with token audit logging)
	mux.HandleFunc("/api/user/files", func(w http.ResponseWriter, r *http.Request) {
		userAuth(tokenAudit(http.HandlerFunc(handlers.UserDashboardDataHandler(repos, cfg)))).ServeHTTP(w, r)
	})

	mux.HandleFunc("/api/user/files/delete", func(w http.ResponseWriter, r *http.Request) {
		userAuth(tokenAudit(http.HandlerFunc(handlers.UserDeleteFileHandler(repos, cfg)))).ServeHTTP(w, r)
	})

	// Registered explicitly so "delete" isn't read as a claim code by the
	// /api/user/files/ subtree below.
	mux.HandleFunc("/api/user/files/delete/bulk", func(w http.ResponseWriter, r *http.Request) {
		userAuth(tokenAudit(http.HandlerFunc(handlers.UserBulkDeleteFilesHandler(repos, cfg)))).ServeHTTP(w, r)
	})

	mux.HandleFunc("/api/user/files/rename", func(w http.ResponseWriter, r *http.Request) {
		userAuth(tokenAudit(http.HandlerFunc(handlers.UserRenameFileHandler(repos, cfg)))).ServeHTTP(w, r)
	})

	mux.HandleFunc("/api/user/files/update-expiration", func(w http.ResponseWriter, r *http.Request) {
		userAuth(tokenAudit(http.HandlerFunc(handlers.UserEditExpirationHandler(repos, cfg)))).ServeHTTP(w, r)
	})
	mux.HandleFunc("/api/user/files/regenerate-claim-code", func(w http.ResponseWriter, r *http.Request) {
		userAuth(tokenAudit(http.HandlerFunc(handlers.UserRegenerateClaimCodeHandler(repos, cfg)))).ServeHTTP(w, r)
	})

	// The signed-in user's bundles: list, delete, change expiry, new code.
	mux.HandleFunc("/api/user/bundles", func(w http.ResponseWriter, r *http.Request) {
		userAuth(tokenAudit(http.HandlerFunc(handlers.UserBundlesHandler(repos, cfg)))).ServeHTTP(w, r)
	})
	mux.HandleFunc("/api/user/bundles/", func(w http.ResponseWriter, r *http.Request) {
		userAuth(tokenAudit(http.HandlerFunc(handlers.UserBundlesHandler(repos, cfg)))).ServeHTTP(w, r)
	})

	// SDK-compatible user file management routes (claim code in URL path)
	// These routes support: DELETE /api/user/files/{claimCode}
	//                       PUT /api/user/files/{claimCode}/rename
	//                       PUT /api/user/files/{claimCode}/expiration
	//                       POST /api/user/files/{claimCode}/regenerate
	//                       GET|HEAD /api/user/files/{claimCode}/download (owner download)
	mux.HandleFunc("/api/user/files/", func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path

		// Route based on path suffix and method (with token audit logging)
		switch {
		case strings.HasSuffix(path, "/rename") && r.Method == http.MethodPut:
			userAuth(tokenAudit(http.HandlerFunc(handlers.UserRenameFileByClaimCodeHandler(repos, cfg)))).ServeHTTP(w, r)
		case strings.HasSuffix(path, "/expiration") && r.Method == http.MethodPut:
			userAuth(tokenAudit(http.HandlerFunc(handlers.UserEditExpirationByClaimCodeHandler(repos, cfg)))).ServeHTTP(w, r)
		case strings.HasSuffix(path, "/regenerate") && r.Method == http.MethodPost:
			userAuth(tokenAudit(http.HandlerFunc(handlers.UserRegenerateClaimCodeByClaimCodeHandler(repos, cfg)))).ServeHTTP(w, r)
		case strings.HasSuffix(path, "/download") && (r.Method == http.MethodGet || r.Method == http.MethodHead):
			userAuth(tokenAudit(http.HandlerFunc(handlers.UserDownloadFileHandler(repos, cfg)))).ServeHTTP(w, r)
		case r.Method == http.MethodDelete:
			// DELETE /api/user/files/{claimCode}
			userAuth(tokenAudit(http.HandlerFunc(handlers.UserDeleteFileByClaimCodeHandler(repos, cfg)))).ServeHTTP(w, r)
		default:
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		}
	})

	// API Token management routes
	// Note: Token creation requires session auth (cannot create tokens using tokens)
	mux.HandleFunc("/api/tokens", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			// Create token - requires session auth only (no token audit needed for session-only ops)
			userAuth(http.HandlerFunc(handlers.CreateAPITokenHandler(repos, cfg))).ServeHTTP(w, r)
		} else if r.Method == http.MethodGet {
			// List tokens with usage stats - allows both session and token auth (with token audit logging)
			userAuth(tokenAudit(http.HandlerFunc(handlers.ListAPITokensWithStatsHandler(repos)))).ServeHTTP(w, r)
		} else {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		}
	})

	// User CSRF protection for sensitive token operations
	userCSRF := middleware.UserCSRFProtection(repos, anonMode)

	mux.HandleFunc("/api/tokens/", func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path

		// Route based on path suffix and method
		switch {
		case strings.HasSuffix(path, "/rotate") && r.Method == http.MethodPost:
			// Rotate token - requires session auth + CSRF protection
			userAuth(userCSRF(http.HandlerFunc(handlers.RotateTokenHandler(repos, cfg)))).ServeHTTP(w, r)
		case r.Method == http.MethodDelete:
			// Revoke token - requires session auth + CSRF protection
			userAuth(userCSRF(http.HandlerFunc(handlers.RevokeAPITokenHandler(repos.DB, cfg)))).ServeHTTP(w, r)
		default:
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		}
	})

	// MFA routes (TOTP enrollment and status)
	// Note: MFA routes require user authentication and user-specific CSRF protection
	mfaCSRF := middleware.UserCSRFProtection(repos, anonMode)
	// Note: mfaEnrollmentRateLimit already defined above with other middleware

	mux.HandleFunc("/api/user/mfa/status", func(w http.ResponseWriter, r *http.Request) {
		userAuth(http.HandlerFunc(handlers.MFAStatusHandler(repos, cfg))).ServeHTTP(w, r)
	})

	mux.HandleFunc("/api/user/mfa/totp/setup", func(w http.ResponseWriter, r *http.Request) {
		userAuth(mfaCSRF(http.HandlerFunc(handlers.MFATOTPSetupHandler(repos, cfg)))).ServeHTTP(w, r)
	})

	mux.HandleFunc("/api/user/mfa/totp/verify", func(w http.ResponseWriter, r *http.Request) {
		// Rate limit TOTP verification to prevent brute-force attacks
		userAuth(mfaCSRF(mfaEnrollmentRateLimit(http.HandlerFunc(handlers.MFATOTPVerifyHandler(repos, cfg))))).ServeHTTP(w, r)
	})

	mux.HandleFunc("/api/user/mfa/totp", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			// Rate limit TOTP disable to prevent brute-force attacks
			userAuth(mfaCSRF(mfaEnrollmentRateLimit(http.HandlerFunc(handlers.MFATOTPDisableHandler(repos, cfg))))).ServeHTTP(w, r)
		} else {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		}
	})

	// WebAuthn MFA routes (credential management - requires user auth + CSRF)
	mux.HandleFunc("/api/user/mfa/webauthn/register/begin", func(w http.ResponseWriter, r *http.Request) {
		userAuth(mfaCSRF(http.HandlerFunc(handlers.MFAWebAuthnRegisterBeginHandler(repos, cfg)))).ServeHTTP(w, r)
	})

	mux.HandleFunc("/api/user/mfa/webauthn/register/finish", func(w http.ResponseWriter, r *http.Request) {
		userAuth(mfaCSRF(http.HandlerFunc(handlers.MFAWebAuthnRegisterFinishHandler(repos, cfg)))).ServeHTTP(w, r)
	})

	mux.HandleFunc("/api/user/mfa/webauthn/auth/begin", func(w http.ResponseWriter, r *http.Request) {
		userAuth(mfaCSRF(http.HandlerFunc(handlers.MFAWebAuthnAuthBeginHandler(repos, cfg)))).ServeHTTP(w, r)
	})

	mux.HandleFunc("/api/user/mfa/webauthn/auth/finish", func(w http.ResponseWriter, r *http.Request) {
		userAuth(mfaCSRF(http.HandlerFunc(handlers.MFAWebAuthnAuthFinishHandler(repos, cfg)))).ServeHTTP(w, r)
	})

	mux.HandleFunc("/api/user/mfa/webauthn/credentials", func(w http.ResponseWriter, r *http.Request) {
		userAuth(http.HandlerFunc(handlers.MFAWebAuthnCredentialsHandler(repos, cfg))).ServeHTTP(w, r)
	})

	// WebAuthn credential management (DELETE/PATCH with ID in path)
	mux.HandleFunc("/api/user/mfa/webauthn/credentials/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			userAuth(mfaCSRF(http.HandlerFunc(handlers.MFAWebAuthnCredentialDeleteHandler(repos, cfg)))).ServeHTTP(w, r)
		} else if r.Method == http.MethodPatch {
			userAuth(mfaCSRF(http.HandlerFunc(handlers.MFAWebAuthnCredentialUpdateHandler(repos, cfg)))).ServeHTTP(w, r)
		} else {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		}
	})

	// WebAuthn login flow routes (no auth required - uses challenge token)
	mux.HandleFunc("/api/auth/mfa/webauthn/begin", func(w http.ResponseWriter, r *http.Request) {
		webauthnLoginBeginHandler.ServeHTTP(w, r)
	})

	mux.HandleFunc("/api/auth/mfa/webauthn/finish", func(w http.ResponseWriter, r *http.Request) {
		webauthnLoginFinishHandler.ServeHTTP(w, r)
	})

	// SSO authentication routes
	// Public routes: providers list, login initiation, callback
	// Protected routes: link/unlink account, get linked providers
	// Initiation and callback are rate limited separately - see
	// middleware.RateLimitSSOInitiation / middleware.RateLimitSSOCallback -
	// so a burst against one can't also exhaust the other's budget.
	ssoInitiationRateLimit := middleware.RateLimitSSOInitiation(anonMode)
	ssoCallbackRateLimit := middleware.RateLimitSSOCallback(anonMode)

	// GET /api/auth/sso/providers - List enabled SSO providers (public)
	mux.HandleFunc("/api/auth/sso/providers", handlers.ListSSOProvidersHandler(repos, cfg))

	// GET /api/auth/sso/{provider}/login - Initiate SSO login (public, rate limited)
	// GET /api/auth/sso/{provider}/callback - Handle IdP callback (public, rate limited)
	mux.HandleFunc("/api/auth/sso/", func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path

		// Route based on path suffix
		switch {
		case strings.HasSuffix(path, "/login"):
			ssoInitiationRateLimit(http.HandlerFunc(handlers.SSOLoginHandler(repos, cfg))).ServeHTTP(w, r)
		case strings.HasSuffix(path, "/callback"):
			ssoCallbackRateLimit(http.HandlerFunc(handlers.SSOCallbackHandler(repos, cfg))).ServeHTTP(w, r)
		default:
			http.Error(w, "Not found", http.StatusNotFound)
		}
	})

	// POST /api/auth/sso/link - Initiate SSO account linking (auth + CSRF required)
	// Note: mfaCSRF already defined above for MFA routes
	mux.HandleFunc("/api/auth/sso/link", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			userAuth(mfaCSRF(http.HandlerFunc(handlers.SSOLinkAccountHandler(repos, cfg)))).ServeHTTP(w, r)
		} else {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		}
	})

	// DELETE /api/auth/sso/link/{provider} - Unlink SSO account (auth + CSRF required)
	mux.HandleFunc("/api/auth/sso/link/", func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			userAuth(mfaCSRF(http.HandlerFunc(handlers.SSOUnlinkAccountHandler(repos, cfg)))).ServeHTTP(w, r)
		} else {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		}
	})

	// GET /api/auth/sso/linked - Get linked SSO providers for current user (auth required)
	mux.HandleFunc("/api/auth/sso/linked", func(w http.ResponseWriter, r *http.Request) {
		userAuth(http.HandlerFunc(handlers.SSOGetLinkedProvidersHandler(repos, cfg))).ServeHTTP(w, r)
	})

	// POST /api/auth/sso/refresh - Refresh SSO OAuth2 tokens (auth + CSRF required)
	mux.HandleFunc("/api/auth/sso/refresh", func(w http.ResponseWriter, r *http.Request) {
		userAuth(mfaCSRF(http.HandlerFunc(handlers.SSORefreshTokenHandler(repos, cfg)))).ServeHTTP(w, r)
	})

	// POST /api/auth/sso/logout - SSO logout with optional IdP redirect (auth + CSRF required)
	mux.HandleFunc("/api/auth/sso/logout", func(w http.ResponseWriter, r *http.Request) {
		userAuth(mfaCSRF(http.HandlerFunc(handlers.SSOLogoutHandler(repos, cfg)))).ServeHTTP(w, r)
	})

	// Admin routes (only enabled if admin credentials are configured)
	if cfg.AdminUsername != "" && cfg.GetAdminPassword() != "" {
		slog.Info("admin dashboard enabled", "username", cfg.AdminUsername)

		// Admin authentication routes (no auth required)
		mux.HandleFunc("/admin/login", func(w http.ResponseWriter, r *http.Request) {
			// Check if admin is already authenticated (admin_session or user with admin role)
			adminCookie, adminErr := r.Cookie("admin_session")
			if adminErr == nil {
				// Has admin cookie, verify it's valid
				session, _ := repos.Admin.GetSession(r.Context(), adminCookie.Value)
				if session != nil {
					// Valid admin session, redirect to admin dashboard
					http.Redirect(w, r, "/admin/dashboard", http.StatusFound)
					return
				}
			}

			// Check for user_session with admin role
			userCookie, userErr := r.Cookie("user_session")
			if userErr == nil {
				session, _ := repos.Users.GetSession(r.Context(), userCookie.Value)
				if session != nil {
					user, _ := repos.Users.GetByID(r.Context(), session.UserID)
					if user != nil && user.Role == "admin" {
						// User has admin role, redirect to admin dashboard
						http.Redirect(w, r, "/admin/dashboard", http.StatusFound)
						return
					}
				}
			}

			// Not authenticated as admin, serve login page
			serveAdminPage("admin/login.html")(w, r)
		})
		registerAdminLoginRoute(mux, repos, cfg, anonMode)

		// Admin dashboard routes (auth required)
		adminAuth := middleware.AdminAuth(repos, anonMode)
		csrfProtection := middleware.CSRFProtection(repos, anonMode)

		mux.HandleFunc("/admin", func(w http.ResponseWriter, r *http.Request) {
			// Redirect to dashboard
			http.Redirect(w, r, "/admin/dashboard", http.StatusFound)
		})

		mux.HandleFunc("/admin/dashboard", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(serveAdminDashboard(cfg)).ServeHTTP(w, r)
		})

		// Admin API routes (auth + CSRF protection required)
		mux.HandleFunc("/admin/api/logout", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(http.HandlerFunc(handlers.AdminLogoutHandler(repos, cfg))).ServeHTTP(w, r)
		})

		mux.HandleFunc("/admin/api/dashboard", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(http.HandlerFunc(handlers.AdminDashboardDataHandler(repos, cfg))).ServeHTTP(w, r)
		})

		mux.HandleFunc("/admin/api/files/uploaders", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(http.HandlerFunc(handlers.AdminFileUploadersHandler(repos))).ServeHTTP(w, r)
		})

		mux.HandleFunc("/admin/api/files/delete", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminDeleteFileHandler(repos, cfg)))).ServeHTTP(w, r)
		})

		mux.HandleFunc("/admin/api/files/delete/bulk", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminBulkDeleteFilesHandler(repos, cfg)))).ServeHTTP(w, r)
		})

		mux.HandleFunc("/admin/api/ip/block", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminBlockIPHandler(repos, cfg)))).ServeHTTP(w, r)
		})

		mux.HandleFunc("/admin/api/ip/unblock", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminUnblockIPHandler(repos, cfg)))).ServeHTTP(w, r)
		})

		mux.HandleFunc("/admin/api/quota/update", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminUpdateQuotaHandler(repos, cfg)))).ServeHTTP(w, r)
		})

		mux.HandleFunc("/admin/api/settings/storage", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminUpdateStorageSettingsHandler(repos, cfg)))).ServeHTTP(w, r)
		})

		mux.HandleFunc("/admin/api/settings/security", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminUpdateSecuritySettingsHandler(repos, cfg)))).ServeHTTP(w, r)
		})

		// Built once, outside the per-request closure (see registerUserLoginRoute).
		adminChangePasswordHandler := adminAuth(csrfProtection(middleware.RateLimitAdminChangePassword(anonMode)(
			http.HandlerFunc(handlers.AdminChangePasswordHandler(cfg)))))
		mux.HandleFunc("/admin/api/settings/password", func(w http.ResponseWriter, r *http.Request) {
			adminChangePasswordHandler.ServeHTTP(w, r)
		})

		mux.HandleFunc("/admin/api/partial-uploads/cleanup", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminCleanupPartialUploadsHandler(repos, cfg)))).ServeHTTP(w, r)
		})

		mux.HandleFunc("/admin/api/config", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(http.HandlerFunc(handlers.AdminGetConfigHandler(cfg))).ServeHTTP(w, r)
		})

		// Feature flags management
		mux.HandleFunc("/admin/api/features", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				adminAuth(http.HandlerFunc(handlers.AdminGetFeatureFlagsHandler(repos, cfg))).ServeHTTP(w, r)
			} else if r.Method == http.MethodPut {
				adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminUpdateFeatureFlagsHandler(repos, cfg)))).ServeHTTP(w, r)
			} else {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		})

		// Enterprise configuration management (MFA, SSO config details)
		mux.HandleFunc("/admin/api/config/enterprise", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				adminAuth(http.HandlerFunc(handlers.AdminGetEnterpriseConfigHandler(repos, cfg))).ServeHTTP(w, r)
			} else {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		})

		mux.HandleFunc("/admin/api/config/mfa", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut {
				adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminUpdateMFAConfigHandler(repos, cfg)))).ServeHTTP(w, r)
			} else {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		})

		mux.HandleFunc("/admin/api/config/sso", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut {
				adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminUpdateSSOConfigHandler(repos, cfg)))).ServeHTTP(w, r)
			} else {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		})

		mux.HandleFunc("/admin/api/config-assistant/analyze", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminConfigAssistantHandler(cfg)))).ServeHTTP(w, r)
		})

		// Admin user management routes
		mux.HandleFunc("/admin/api/users/create", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminCreateUserHandler(repos, cfg)))).ServeHTTP(w, r)
		})

		mux.HandleFunc("/admin/api/users", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(http.HandlerFunc(handlers.AdminListUsersHandler(repos))).ServeHTTP(w, r)
		})

		// Match patterns for user-specific operations
		mux.HandleFunc("/admin/api/users/", func(w http.ResponseWriter, r *http.Request) {
			// Route to appropriate handler based on HTTP method and path
			path := r.URL.Path

			// Admin MFA management routes
			// GET /admin/api/users/{id}/mfa/status - Get user's MFA status
			// POST /admin/api/users/{id}/mfa/reset - Disable MFA for user
			// Note: Use HasSuffix for strict path matching to prevent path traversal
			if strings.HasSuffix(path, "/mfa/status") && r.Method == "GET" {
				adminAuth(http.HandlerFunc(handlers.AdminGetUserMFAStatusHandler(repos, cfg))).ServeHTTP(w, r)
				return
			} else if strings.HasSuffix(path, "/mfa/reset") && r.Method == "POST" {
				adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminResetUserMFAHandler(repos, cfg)))).ServeHTTP(w, r)
				return
			}

			if r.Method == "PUT" || r.Method == "PATCH" {
				adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminUpdateUserHandler(repos, cfg)))).ServeHTTP(w, r)
			} else if r.Method == "DELETE" {
				adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminDeleteUserHandler(repos, cfg)))).ServeHTTP(w, r)
			} else if r.Method == "POST" {
				// Check which action: enable, disable, or reset-password
				if strings.Contains(path, "/enable") || strings.Contains(path, "/disable") {
					adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminToggleUserActiveHandler(repos, cfg)))).ServeHTTP(w, r)
				} else if strings.Contains(path, "/reset-password") {
					adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminResetUserPasswordHandler(repos, cfg)))).ServeHTTP(w, r)
				} else {
					http.Error(w, "Not found", http.StatusNotFound)
				}
			} else {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		})

		// Webhook management routes
		// Note: Webhook handlers still use *sql.DB - use repos.DB for backward compatibility
		// Every webhook route requires the Webhooks feature flag; create, update
		// and test are additionally refused (409) in anonymous mode.
		webhooksOn := middleware.WebhooksEnabled(cfg)
		noWebhooksInAnon := middleware.DisabledInAnonymousMode(cfg, "webhooks")
		// 409 in anonymous mode takes precedence over the 403 flag check.
		webhooksOnNoAnon := func(h http.Handler) http.Handler { return noWebhooksInAnon(webhooksOn(h)) }
		mux.Handle("/admin/api/webhooks", webhooksOnNoAnon(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == "GET" {
				adminAuth(http.HandlerFunc(handlers.ListWebhookConfigsHandler(repos.DB))).ServeHTTP(w, r)
			} else if r.Method == "POST" {
				adminAuth(csrfProtection(http.HandlerFunc(handlers.CreateWebhookConfigHandler(repos.DB)))).ServeHTTP(w, r)
			} else {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		})))

		mux.Handle("/admin/api/webhooks/update", webhooksOnNoAnon(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(handlers.UpdateWebhookConfigHandler(repos.DB)))).ServeHTTP(w, r)
		})))

		mux.Handle("/admin/api/webhooks/delete", webhooksOn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(handlers.DeleteWebhookConfigHandler(repos.DB)))).ServeHTTP(w, r)
		})))

		mux.Handle("/admin/api/webhooks/test", webhooksOnNoAnon(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(handlers.TestWebhookConfigHandler(repos.DB)))).ServeHTTP(w, r)
		})))

		mux.Handle("/admin/api/webhook-deliveries", webhooksOn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			adminAuth(http.HandlerFunc(handlers.ListWebhookDeliveriesHandler(repos.DB))).ServeHTTP(w, r)
		})))

		mux.Handle("/admin/api/webhook-deliveries/detail", webhooksOn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			adminAuth(http.HandlerFunc(handlers.GetWebhookDeliveryHandler(repos.DB))).ServeHTTP(w, r)
		})))

		mux.Handle("/admin/api/webhook-deliveries/clear", webhooksOn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(handlers.ClearWebhookDeliveriesHandler(repos.DB)))).ServeHTTP(w, r)
		})))

		mux.Handle("/admin/api/webhook-deliveries/delete", webhooksOn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(handlers.DeleteWebhookDeliveryHandler(repos.DB)))).ServeHTTP(w, r)
		})))

		// Tamper-evident audit log (ADR-018)
		mux.HandleFunc("/admin/api/audit-logs", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(http.HandlerFunc(handlers.AdminAuditLogsHandler(repos, cfg))).ServeHTTP(w, r)
		})

		mux.HandleFunc("/admin/api/audit-logs/export", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(http.HandlerFunc(handlers.AdminAuditLogsExportHandler(repos, cfg))).ServeHTTP(w, r)
		})

		mux.HandleFunc("/admin/api/audit-logs/verify", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminAuditLogsVerifyHandler(repos, cfg)))).ServeHTTP(w, r)
		})

		mux.HandleFunc("/admin/api/audit-logs/retention", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminAuditLogsRetentionHandler(repos, cfg)))).ServeHTTP(w, r)
		})

		// Admin API Token management routes
		mux.HandleFunc("/admin/api/tokens", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				// List all tokens with usage stats
				adminAuth(http.HandlerFunc(handlers.AdminListAPITokensWithStatsHandler(repos))).ServeHTTP(w, r)
			} else {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		})

		mux.HandleFunc("/admin/api/tokens/revoke", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminRevokeAPITokenHandler(repos.DB, cfg)))).ServeHTTP(w, r)
		})

		// Permanently delete a token
		mux.HandleFunc("/admin/api/tokens/delete", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminDeleteAPITokenHandler(repos.DB, cfg)))).ServeHTTP(w, r)
		})

		// Bulk token revocation - revoke multiple tokens by IDs
		mux.HandleFunc("/admin/api/tokens/bulk-revoke", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminBulkRevokeTokensHandler(repos, cfg)))).ServeHTTP(w, r)
		})

		// Bulk token extension - extend expiration of multiple tokens by IDs
		mux.HandleFunc("/admin/api/tokens/bulk-extend", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminBulkExtendTokensHandler(repos, cfg)))).ServeHTTP(w, r)
		})

		// Revoke all tokens for a specific user
		mux.HandleFunc("/admin/api/tokens/revoke-user/", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminRevokeUserTokensHandler(repos, cfg)))).ServeHTTP(w, r)
		})

		// Token usage audit logs
		mux.HandleFunc("/admin/api/tokens/", func(w http.ResponseWriter, r *http.Request) {
			// Only handle /admin/api/tokens/{id}/usage pattern
			if !handlers.IsTokenUsagePath(r.URL.Path) {
				http.NotFound(w, r)
				return
			}
			if r.Method == http.MethodGet {
				adminAuth(http.HandlerFunc(handlers.AdminGetTokenUsageHandler(repos))).ServeHTTP(w, r)
			} else {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		})

		// Backup management routes
		// Note: Backup handlers still use *sql.DB - use repos.DB for backward compatibility
		mux.HandleFunc("/admin/api/backups", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				adminAuth(http.HandlerFunc(handlers.AdminListBackupsHandler(repos.DB, cfg))).ServeHTTP(w, r)
			} else if r.Method == http.MethodPost {
				adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminCreateBackupHandler(repos.DB, cfg)))).ServeHTTP(w, r)
			} else if r.Method == http.MethodDelete {
				adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminDeleteBackupHandler(repos.DB, cfg)))).ServeHTTP(w, r)
			} else {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		})

		mux.HandleFunc("/admin/api/backups/verify", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminVerifyBackupHandler(repos.DB, cfg)))).ServeHTTP(w, r)
		})

		mux.HandleFunc("/admin/api/backups/restore", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminRestoreBackupHandler(repos.DB, cfg)))).ServeHTTP(w, r)
		})

		mux.HandleFunc("/admin/api/backups/download", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminDownloadBackupHandler(repos.DB, cfg)))).ServeHTTP(w, r)
		})

		// Backup scheduler management routes
		backupSchedulerHandler := handlers.NewBackupSchedulerHandler(repos, cfg, backupScheduler)

		mux.HandleFunc("/admin/api/backup-schedules", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(http.HandlerFunc(backupSchedulerHandler.ListSchedules())).ServeHTTP(w, r)
		})

		mux.HandleFunc("/admin/api/backup-schedules/{id}", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				adminAuth(http.HandlerFunc(backupSchedulerHandler.GetSchedule())).ServeHTTP(w, r)
			} else if r.Method == http.MethodPut {
				adminAuth(csrfProtection(http.HandlerFunc(backupSchedulerHandler.UpdateSchedule()))).ServeHTTP(w, r)
			} else {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		})

		mux.HandleFunc("/admin/api/backup-runs", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(http.HandlerFunc(backupSchedulerHandler.ListRuns())).ServeHTTP(w, r)
		})

		mux.HandleFunc("/admin/api/backup-runs/{id}", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(http.HandlerFunc(backupSchedulerHandler.GetRun())).ServeHTTP(w, r)
		})

		mux.HandleFunc("/admin/api/backup-stats", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(http.HandlerFunc(backupSchedulerHandler.GetStats())).ServeHTTP(w, r)
		})

		mux.HandleFunc("/admin/api/backup-trigger", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(csrfProtection(http.HandlerFunc(backupSchedulerHandler.TriggerBackup()))).ServeHTTP(w, r)
		})

		mux.HandleFunc("/admin/api/backup-running", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(http.HandlerFunc(backupSchedulerHandler.GetRunningBackup())).ServeHTTP(w, r)
		})

		// Admin SSO Management endpoints
		// GET /admin/api/sso/providers - List all SSO providers with stats
		mux.HandleFunc("/admin/api/sso/providers", func(w http.ResponseWriter, r *http.Request) {
			switch r.Method {
			case http.MethodGet:
				adminAuth(http.HandlerFunc(handlers.AdminListSSOProvidersHandler(repos, cfg))).ServeHTTP(w, r)
			case http.MethodPost:
				// POST /admin/api/sso/providers - Create new SSO provider
				adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminCreateSSOProviderHandler(repos, cfg)))).ServeHTTP(w, r)
			default:
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		})

		// GET/PUT/DELETE /admin/api/sso/providers/{id} - CRUD operations on specific provider
		// POST /admin/api/sso/providers/{id}/test - Test OIDC connection
		mux.HandleFunc("/admin/api/sso/providers/", func(w http.ResponseWriter, r *http.Request) {
			// Check if this is a /test endpoint
			if strings.HasSuffix(r.URL.Path, "/test") {
				adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminTestSSOProviderHandler(repos, cfg)))).ServeHTTP(w, r)
				return
			}

			switch r.Method {
			case http.MethodGet:
				adminAuth(http.HandlerFunc(handlers.AdminGetSSOProviderHandler(repos, cfg))).ServeHTTP(w, r)
			case http.MethodPut:
				adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminUpdateSSOProviderHandler(repos, cfg)))).ServeHTTP(w, r)
			case http.MethodDelete:
				adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminDeleteSSOProviderHandler(repos, cfg)))).ServeHTTP(w, r)
			default:
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		})

		// GET /admin/api/sso/links - List all SSO links with pagination
		mux.HandleFunc("/admin/api/sso/links", func(w http.ResponseWriter, r *http.Request) {
			adminAuth(http.HandlerFunc(handlers.AdminListSSOLinksHandler(repos, cfg))).ServeHTTP(w, r)
		})

		// DELETE /admin/api/sso/links/{id} - Admin unlink user's SSO
		mux.HandleFunc("/admin/api/sso/links/", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete {
				adminAuth(csrfProtection(http.HandlerFunc(handlers.AdminDeleteSSOLinkHandler(repos, cfg)))).ServeHTTP(w, r)
			} else {
				http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			}
		})

		// Admin static assets
		mux.Handle("/admin/assets/", http.StripPrefix("/", static.Handler()))
	} else {
		slog.Info("admin dashboard disabled - set ADMIN_USERNAME and ADMIN_PASSWORD to enable")
	}

	// Register static file routes (embedded frontend)
	// The URLs web files are served at are mirrored in sdk/go/verify.go
	// (assetRoute) for `safeshare-cli verify`; update it when they change.
	mux.Handle("/assets/", http.StripPrefix("/", static.Handler()))

	// Anonymous mode offers no installable app (it needs the service worker it
	// doesn't install), so the manifest, with its share target, isn't served.
	mux.Handle("/assets/manifest.json", manifestHandler(cfg, static.Handler()))

	// Service worker route (must be at root scope for PWA)
	mux.HandleFunc("/service-worker.js", serveServiceWorker(cfg))

	mux.HandleFunc("/", rootHandler(cfg))

	// Create rate limiter (pass config pointer for runtime updates)
	rateLimiter := middleware.NewRateLimiter(cfg)
	defer rateLimiter.Stop()

	// Wrap with middleware (order: Recovery -> Logging -> Metrics -> Security -> RateLimit -> handlers)
	handler := middleware.NewRecoveryMiddleware(cfg.IsAnonymousMode())(
		middleware.LoggingMiddleware(cfg.IsAnonymousMode())(
			metrics.Middleware(
				middleware.SecurityHeadersMiddleware(
					middleware.RateLimitMiddleware(rateLimiter)(mux),
				),
			),
		),
	)

	// Setup HTTP server with HTTP/2 support, including h2c for non-TLS environments.
	// HTTP/2 over TLS is negotiated via ALPN when HTTPS is enabled.
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetHTTP2(true)
	protocols.SetUnencryptedHTTP2(true)

	server := &http.Server{
		Addr:    ":" + cfg.Port,
		Handler: handler,
		// net/http's own error lines embed remote addresses; route them
		// through slog and mask them in anonymous mode.
		ErrorLog: newServerErrorLog(cfg.IsAnonymousMode()),
		// Headers arrive in one go from any real client or proxy; without
		// this, a client trickling its headers is held for the full
		// ReadTimeout (120s by default).
		ReadHeaderTimeout: 20 * time.Second,
		ReadTimeout:       time.Duration(cfg.ReadTimeoutSeconds) * time.Second,
		WriteTimeout:      time.Duration(cfg.WriteTimeoutSeconds) * time.Second,
		IdleTimeout:       120 * time.Second, // Increased from 60s for HTTP/2 connection reuse
		MaxHeaderBytes:    1 << 20,           // 1MB header limit
		Protocols:         protocols,
		HTTP2:             &http.HTTP2Config{MaxConcurrentStreams: 250},
	}

	// Start cleanup workers with WaitGroup for graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var workerWg sync.WaitGroup

	// Audit log: checkpoints to this log (hourly and at shutdown) and
	// daily retention pruning.
	if auditLogger != nil {
		workerWg.Add(1)
		go func() {
			defer workerWg.Done()
			auditLogger.Run(ctx)
		}()
	}

	// Anonymous mode: periodically truncate the WAL so rows deleted by any path
	// (download-limit auto-delete, user/admin delete, partial-upload cleanup,
	// expiry) do not linger in the -wal file. Best-effort.
	if cfg.IsAnonymousMode() {
		workerWg.Add(1)
		go func() {
			defer workerWg.Done()
			ticker := time.NewTicker(3 * time.Minute)
			defer ticker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					if err := database.CheckpointTruncate(ctx, db); err != nil && ctx.Err() == nil {
						slog.Warn("periodic WAL checkpoint failed", "error", err)
					}
				}
			}
		}()
	}

	// Start file cleanup worker
	workerWg.Add(1)
	go func() {
		defer workerWg.Done()
		var afterDeleted func(int)
		if cfg.IsAnonymousMode() {
			// Flush deleted rows out of the WAL file (best-effort).
			afterDeleted = func(int) {
				if err := database.CheckpointTruncate(context.Background(), db); err != nil {
					slog.Warn("WAL checkpoint after cleanup failed", "error", err)
				}
			}
		}
		utils.StartCleanupWorker(ctx, repos, cfg.UploadDir, cfg.CleanupIntervalMinutes, handlers.EmitWebhookEvent, afterDeleted)
	}()

	// Start partial upload cleanup worker (runs every 6 hours)
	workerWg.Add(1)
	go func() {
		defer workerWg.Done()
		utils.StartPartialUploadCleanupWorker(ctx, repos, cfg.UploadDir, cfg.PartialUploadExpiryHours, 6*time.Hour)
	}()

	// Start download-session reaper (ADR-014, amending SH-2.3 / ADR-012). The
	// lease TTL (uncommitted sessions) is operator-tunable via
	// DOWNLOAD_RESERVATION_TTL (default 5m); the idle TTL (committed sessions)
	// via DOWNLOAD_SESSION_IDLE_TTL (default 1h). The 1-minute tick is fixed so
	// crash-recovery latency is bounded regardless of either TTL. The T42
	// post-completion resume grace window is operator-tunable via
	// DOWNLOAD_SESSION_COMPLETE_GRACE (default 5m; 0 disables it).
	reservationTTL := utils.ResolveReservationTTL()
	sessionIdleTTL := utils.ResolveSessionIdleTTL()
	completeGrace := utils.ResolveCompleteGrace()
	// Installed once, here, before the server starts accepting connections
	// (ListenAndServe runs later, in its own goroutine below) — the claim
	// handler reads this package-level variable per request instead of
	// re-resolving DOWNLOAD_SESSION_COMPLETE_GRACE from the environment on
	// every request (security-audit follow-up to T42; see
	// handlers.SetCompleteGrace's doc).
	handlers.SetCompleteGrace(completeGrace)
	slog.Info("download session reaper configured",
		"lease_ttl", utils.ReservationTTLDescription(reservationTTL),
		"idle_ttl", utils.SessionIdleTTLDescription(sessionIdleTTL),
		"complete_grace", utils.CompleteGraceDescription(completeGrace),
	)
	workerWg.Add(1)
	go func() {
		defer workerWg.Done()
		utils.StartReservationReaper(ctx, repos, reservationTTL, sessionIdleTTL, completeGrace)
	}()

	// Start assembly recovery worker (ADR-016): recovers assemblies whose
	// lease has expired — a crashed/stalled worker, or a row left processing
	// by a shutdown that ran out of grace time — on startup and on a tick of
	// max(leaseTTL/2, 15s).
	assemblyLeaseTTL := utils.ResolveAssemblyLeaseTTL()
	workerWg.Add(1)
	go func() {
		defer workerWg.Done()
		utils.StartAssemblyRecoveryWorker(ctx, repos, assemblyLeaseTTL, cfg.AssemblyWorkersMax, handlers.NewAssemblyRecoverer(repos, cfg))
	}()

	// Start session cleanup worker (clean expired admin and user sessions every 30 minutes)
	workerWg.Add(1)
	go func() {
		defer workerWg.Done()
		ticker := time.NewTicker(30 * time.Minute)
		defer ticker.Stop()

		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				// Add panic recovery to prevent goroutine death
				func() {
					defer func() {
						if r := recover(); r != nil {
							slog.Error("session cleanup worker panic recovered", "panic", r)
						}
					}()

					cleanupCtx := context.Background()

					if err := repos.Admin.CleanupExpiredSessions(cleanupCtx); err != nil {
						slog.Error("failed to cleanup expired admin sessions", "error", err)
					} else {
						slog.Debug("cleaned up expired admin sessions")
					}

					if err := repos.Users.CleanupExpiredSessions(cleanupCtx); err != nil {
						slog.Error("failed to cleanup expired user sessions", "error", err)
					} else {
						slog.Debug("cleaned up expired user sessions")
					}

					// Cleanup expired API tokens
					if count, err := repos.APITokens.CleanupExpired(cleanupCtx); err != nil {
						slog.Error("failed to cleanup expired API tokens", "error", err)
					} else if count > 0 {
						slog.Info("cleaned up expired API tokens", "count", count)
					}
				}()
			}
		}
	}()

	// Start HTTP server in a goroutine
	serverErrors := make(chan error, 1)
	go func() {
		slog.Info("http server listening", "address", server.Addr)
		serverErrors <- server.ListenAndServe()
	}()

	// Setup graceful shutdown
	shutdown := make(chan os.Signal, 1)
	signal.Notify(shutdown, os.Interrupt, syscall.SIGTERM)

	// Wait for shutdown signal or server error
	select {
	case err := <-serverErrors:
		return fmt.Errorf("server error: %w", err)

	case sig := <-shutdown:
		slog.Info("shutdown signal received", "signal", sig)

		// Get upload tracker to manage in-progress uploads
		uploadTracker := utils.GetUploadTracker()

		// Phase 1: Stop accepting new uploads (but allow existing ones to finish)
		slog.Info("phase 1: stopping new uploads",
			"active_uploads", uploadTracker.GetActiveCount(),
		)
		uploadTracker.BeginShutdown()

		// Cancel context to signal workers to stop
		cancel()

		// Phase 2: Wait for in-progress uploads AND assembly workers to
		// complete (up to ASSEMBLY_SHUTDOWN_GRACE, default 30s). This is
		// separate from HTTP server shutdown to give them more time.
		//
		// ADR-016 fix: WaitForUploads already blocks on both wg (uploads)
		// and assemblyWg (assembly workers) — the bug was gating this call
		// on GetActiveCount() > 0, which only reflects wg (regular uploads).
		// A chunked upload with zero regular uploads in flight but an
		// assembly worker running would skip this wait entirely and race
		// straight to HTTP shutdown.
		uploadTimeout := utils.ResolveAssemblyShutdownGrace()
		slog.Info("phase 2: waiting for in-progress uploads and assemblies to complete",
			"timeout_seconds", uploadTimeout.Seconds(),
			"active_uploads", uploadTracker.GetActiveCount(),
			"active_assemblies", uploadTracker.GetActiveAssemblyCount(),
		)
		if !uploadTracker.WaitForUploads(uploadTimeout) {
			// Grace period elapsed with assembly workers still running: ask
			// them to abandon their current step and yield their lease
			// (rather than run indefinitely past shutdown), then give them a
			// short additional window to actually do so.
			slog.Warn("phase 2: grace period elapsed; asking assembly workers to yield",
				"active_assemblies", uploadTracker.GetActiveAssemblyCount(),
			)
			handlers.CancelAssemblies()
			uploadTracker.WaitForUploads(5 * time.Second)
		}

		// Phase 3: Gracefully shutdown HTTP server (give remaining requests 10 seconds)
		slog.Info("phase 3: shutting down HTTP server")
		shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer shutdownCancel()

		if err := server.Shutdown(shutdownCtx); err != nil {
			slog.Error("graceful shutdown failed", "error", err)
			if err := server.Close(); err != nil {
				return fmt.Errorf("server close failed: %w", err)
			}
			return fmt.Errorf("graceful shutdown failed: %w", err)
		}

		slog.Info("HTTP server shutdown complete")

		// Phase 4: Wait for all background workers to finish (with 5 second timeout)
		slog.Info("phase 4: waiting for background workers to finish")
		workerDone := make(chan struct{})
		go func() {
			workerWg.Wait()
			close(workerDone)
		}()

		select {
		case <-workerDone:
			slog.Info("all background workers stopped gracefully")
		case <-time.After(5 * time.Second):
			slog.Warn("background workers did not finish within timeout, forcing exit")
		}

		slog.Info("graceful shutdown complete")
		return nil
	}
}

// serveAdminPage returns a handler that serves an admin HTML page from embedded files
func serveAdminPage(path string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		fs := static.FileSystem()
		file, err := fs.Open(path)
		if err != nil {
			http.Error(w, "Not found", http.StatusNotFound)
			return
		}
		defer file.Close()

		stat, err := file.Stat()
		if err != nil {
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		http.ServeContent(w, r, path, stat.ModTime(), file.(io.ReadSeeker))
	}
}

// serveAdminDashboard serves the admin dashboard and ensures CSRF token is set
func serveAdminDashboard(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Set CSRF token for all admin dashboard access
		// This ensures users who login via user login also get the token
		_, err := middleware.SetCSRFCookie(w, cfg)
		if err != nil {
			slog.Error("failed to set CSRF cookie for dashboard", "error", err)
			// Continue anyway - token might already be set
		}

		// Serve the dashboard page
		serveAdminPage("admin/dashboard.html")(w, r)
	}
}

// serveUserDashboard serves the user dashboard and ensures CSRF token is set
func serveUserDashboard(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Set user CSRF token for all dashboard access
		// This ensures the token is available for WebAuthn and other MFA operations
		_, err := middleware.SetUserCSRFCookie(w, cfg)
		if err != nil {
			slog.Error("failed to set user CSRF cookie for dashboard", "error", err)
			// Continue anyway - token might already be set
		}

		// Serve the dashboard page
		serveUserPage("dashboard.html")(w, r)
	}
}

func serveUserPage(path string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		fs := static.FileSystem()
		file, err := fs.Open(path)
		if err != nil {
			http.Error(w, "Not found", http.StatusNotFound)
			return
		}
		defer file.Close()

		stat, err := file.Stat()
		if err != nil {
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		http.ServeContent(w, r, path, stat.ModTime(), file.(io.ReadSeeker))
	}
}

// serveServiceWorker serves the service worker file with proper headers for PWA.
// In anonymous mode it serves the kill-switch stub instead (see
// killSwitchServiceWorker): a 404 would leave a previously installed worker
// in place, so the route has to answer with a script that removes it.
func serveServiceWorker(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		name, cacheControl := "service-worker.js", "no-cache"
		if cfg.IsAnonymousMode() {
			name, cacheControl = killSwitchServiceWorker, "no-store"
		}
		fs := static.FileSystem()
		file, err := fs.Open(name)
		if err != nil {
			http.Error(w, "Not found", http.StatusNotFound)
			return
		}
		defer file.Close()

		stat, err := file.Stat()
		if err != nil {
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}

		// Set proper MIME type and cache headers for service worker
		w.Header().Set("Content-Type", "application/javascript")
		w.Header().Set("Cache-Control", cacheControl)
		http.ServeContent(w, r, "service-worker.js", stat.ModTime(), file.(io.ReadSeeker))
	}
}

// rootHandler serves the "/" catch-all route: index.html for the root path,
// the opt-in short claim link redirect (SHORT_CLAIM_LINKS) for "/<code>", and
// 404 for everything else. Exact-path routes registered on the mux (/login,
// /dashboard, /health, ...) take precedence over this handler.
func rootHandler(cfg *config.Config) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			if handlers.TryShortClaimRedirect(w, r, cfg) {
				return
			}
			http.NotFound(w, r)
			return
		}

		// Use embedded file system
		fs := static.FileSystem()
		file, err := fs.Open("index.html")
		if err != nil {
			http.Error(w, "Not found", http.StatusNotFound)
			return
		}
		defer file.Close()

		stat, err := file.Stat()
		if err != nil {
			http.Error(w, "Internal error", http.StatusInternalServerError)
			return
		}

		http.ServeContent(w, r, "index.html", stat.ModTime(), file.(io.ReadSeeker))
	}
}
