// SafeShare Frontend Application
(function() {
    'use strict';

    // Service worker registration lives in pwa.js (shared by every page)

    // State
    let selectedFile = null;
    // Two or more files chosen at once: uploaded as one bundle (one link).
    let selectedFiles = [];
    let bundleUploading = false;
    let selectionLocked = false; // the chosen files can't change during an upload
    let maxFileSizeBytes = 104857600; // 100MB default
    let uploadState = 'idle'; // 'idle', 'uploading', 'completed'
    let filePreparationState = 'idle'; // 'idle', 'preparing', 'ready'
    let currentUploadXhr = null; // For simple upload cancellation
    let currentChunkedUploader = null; // For chunked upload cancellation

    // DOM Elements - Dropoff Tab
    const dropZone = document.getElementById('dropZone');
    const fileInput = document.getElementById('fileInput');
    const uploadButton = document.getElementById('uploadButton');
    const removeFileButton = document.getElementById('removeFileButton');
    const expirationHours = document.getElementById('expirationHours');
    const neverExpireCheckbox = document.getElementById('neverExpire');
    const maxDownloads = document.getElementById('maxDownloads');
    const uploadSection = document.getElementById('uploadSection');
    const resultsSection = document.getElementById('resultsSection');
    const uploadProgress = document.getElementById('uploadProgress');
    const progressFill = document.getElementById('progressFill');
    const progressText = document.getElementById('progressText');
    const uploadSpeedEl = document.getElementById('uploadSpeed');
    const uploadETAEl = document.getElementById('uploadETA');
    const newUploadButton = document.getElementById('newUploadButton');
    const themeToggle = document.getElementById('themeToggle');
    const uploadWarningBanner = document.getElementById('uploadWarningBanner');

    // DOM Elements - Pickup Tab
    const claimCodeInput = document.getElementById('claimCodeInput');
    const retrieveButton = document.getElementById('retrieveButton');
    const fileInfoSection = document.getElementById('fileInfoSection');
    const downloadButton = document.getElementById('downloadButton');
    const newPickupButton = document.getElementById('newPickupButton');
    const limitWarning = document.getElementById('limitWarning');
    const passwordPrompt = document.getElementById('passwordPrompt');
    const e2eKeyPrompt = document.getElementById('e2eKeyPrompt');
    const e2eKeyInput = document.getElementById('e2eKeyInput');

    // DOM Elements - User Menu
    const userMenu = document.getElementById('userMenu');
    const userMenuTrigger = document.getElementById('userMenuTrigger');
    const userMenuDropdown = document.getElementById('userMenuDropdown');
    const userName = document.getElementById('userName');
    const logoutBtn = document.getElementById('logoutBtn');

    // DOM Elements - Share
    const shareButton = document.getElementById('shareButton');
    const downloadQRButton = document.getElementById('downloadQRButton');
    const shareModal = document.getElementById('shareModal');
    const shareModalClose = document.querySelector('.share-modal-close');
    const shareViaEmail = document.getElementById('shareViaEmail');
    const shareCopyLink = document.getElementById('shareCopyLink');
    const shareCopyDetails = document.getElementById('shareCopyDetails');

    // State - Pickup
    let currentFileInfo = null;

    // State - User
    let currentUser = null;

    // State - Share
    let currentShareData = null; // Stores upload data for sharing

    // State - Server config
    let serverConfig = {
        require_auth_for_upload: false,
        max_file_size: 104857600, // Default 100MB
        chunked_upload_enabled: false,
        chunked_upload_threshold: 104857600, // Default 100MB
        chunk_size: 5242880, // Default 5MB
        malware_scan_enabled: false,
        unscannable_uploads_rejected: false,
        anonymous_mode: false,            // Ghost mode (older servers omit these: treated as false)
        client_encryption_required: false,
        strip_metadata: false
    };

    // True when this server enforces E2E but the browser cannot do it
    let uploadBlocked = false;
    // False until /api/config has loaded; padding fails closed while unknown
    let serverConfigLoaded = false;
    // One-time notices about metadata stripping
    let metadataNoticeShown = false;
    let orientationNoticeShown = false;

    // Note: Toast notification system is now loaded from toast.js

    // Initialize
    async function init() {
        loadTheme();
        await fetchServerConfig(); // Fetch server configuration first
        await checkAuth(); // Wait for auth check before handling tabs
        updateDropoffTabVisibility(); // Update tab visibility based on config and auth
        fetchMaxFileSize();
        if (serverConfig.anonymous_mode) clearOnDeviceTraces(); // Ghost mode: leave nothing behind
        initE2EEncryption(); // Show/hide E2E toggle based on browser support
        // Ghost mode fails closed: no metadata stripper means no upload
        if (serverConfig.anonymous_mode && serverConfig.strip_metadata && !window.SafeShareMetadata) {
            blockUpload('Uploads are paused because a required privacy script (metadata removal) did not load. Reload the page to try again.');
        }
        setupEventListeners();
        handleInitialTab();
        initRecentUploads(); // Quiet per-device list for anonymous uploaders (replaces the old pop-up)
        setupBeforeUnloadProtection(); // Prevent navigation during upload
        clearLegacyDownloadProgress(); // Remove download_* keys from the removed cross-refresh resume feature
        if (typeof ChunkedUploader !== 'undefined') {
            ChunkedUploader.scrubSavedPasswords(); // Older versions stored upload passwords in plaintext
        }

        // Handle file received via Web Share Target API
        await handleShareTarget();

        // A bundle link (#/bundle/CODE[/key/KEY]) opens the bundle receive view
        const bundleFragment = window.SafeShareCrypto && window.SafeShareBundle &&
            SafeShareCrypto.parseBundleFragment(window.location.hash);
        if (bundleFragment) {
            // The key lives only in memory from here on; clear it from the address bar and history.
            scrubLocationFragment();
            window.SafeShareBundle.open(bundleFragment);
            return;
        }

        // Check for encrypted download URL fragment
        const e2eFragment = window.SafeShareCrypto && SafeShareCrypto.parseFragment(window.location.hash);
        if (e2eFragment) {
            // The key lives only in this in-memory object from here on; take it
            // out of the address bar and history so it isn't left behind.
            scrubLocationFragment();
            handleEncryptedDownload(e2eFragment);
        }
    }

    // Remove the URL fragment (the E2E key) from the address bar and history entry
    function scrubLocationFragment() {
        try {
            history.replaceState(history.state, document.title,
                window.location.pathname + window.location.search);
        } catch (e) {
            console.warn('Could not clear URL fragment:', e);
        }
    }

    // Ghost mode: drop recent-uploads list and any saved chunked-upload state
    function clearOnDeviceTraces() {
        try {
            if (typeof ChunkedUploader !== 'undefined') {
                ChunkedUploader.clearRecentUploads();
                ChunkedUploader.clearAllSavedUploads();
            }
        } catch (e) {
            console.warn('Could not clear on-device traces:', e);
        }
    }

    // One-time cleanup of localStorage entries written by the removed
    // "resume after refresh" download feature (it stored only a byte count,
    // so resuming from it always produced a truncated file).
    function clearLegacyDownloadProgress() {
        const keys = [];
        for (let i = 0; i < localStorage.length; i++) {
            const key = localStorage.key(i);
            if (key && key.startsWith('download_')) {
                keys.push(key);
            }
        }
        keys.forEach(key => localStorage.removeItem(key));
    }

    // Fetch server configuration
    async function fetchServerConfig() {
        try {
            const response = await fetch('/api/config');
            if (response.ok) {
                serverConfig = await response.json();
                serverConfigLoaded = true;
                console.log('Server config loaded:', serverConfig);

                // Display version in footer
                if (serverConfig.version) {
                    const versionElement = document.getElementById('versionInfo');
                    if (versionElement) {
                        versionElement.textContent = `v${serverConfig.version}`;
                    }
                }

                // Update max file size from server config
                if (serverConfig.max_file_size) {
                    maxFileSizeBytes = serverConfig.max_file_size;
                    // Update display in UI
                    const maxFileSizeDisplay = document.getElementById('maxFileSize');
                    if (maxFileSizeDisplay) {
                        maxFileSizeDisplay.textContent = formatFileSize(maxFileSizeBytes);
                    }
                }

                // Log chunked upload configuration
                if (serverConfig.chunked_upload_enabled) {
                    console.log('Chunked upload enabled:', {
                        threshold: formatFileSize(serverConfig.chunked_upload_threshold),
                        chunkSize: formatFileSize(serverConfig.chunk_size)
                    });
                }
            } else {
                console.warn('Failed to fetch server config, using defaults');
            }
        } catch (error) {
            console.error('Error fetching server config:', error);
        }
    }

    // Update Dropoff tab visibility based on server config and auth status
    function updateDropoffTabVisibility() {
        // Show Dropoff tab if: anonymous uploads allowed OR user is logged in
        const shouldShowDropoff = !serverConfig.require_auth_for_upload || currentUser !== null;

        const dropoffButton = document.querySelector('.tab-button[data-tab="dropoff"]');
        const dropoffContent = document.getElementById('dropoffTab');
        const pickupButton = document.querySelector('.tab-button[data-tab="pickup"]');
        const pickupContent = document.getElementById('pickupTab');
        const loginToUploadBtn = document.getElementById('loginToUploadBtn');

        if (shouldShowDropoff) {
            // Show Dropoff tab, hide login button
            if (dropoffButton) dropoffButton.classList.remove('hidden');
            if (dropoffContent) dropoffContent.classList.remove('hidden');
            if (loginToUploadBtn) loginToUploadBtn.classList.add('hidden');
        } else {
            // Hide Dropoff tab, show login button, activate Pickup as default
            if (dropoffButton) {
                dropoffButton.classList.add('hidden');
                dropoffButton.classList.remove('active');
            }
            if (dropoffContent) {
                dropoffContent.classList.add('hidden');
                dropoffContent.classList.remove('active');
            }

            // Show the sign-in-to-upload button, except in anonymous mode:
            // there it would invite anonymous visitors to sign in (and they
            // all share one login lockout behind Tor). Account holders on such
            // a site go to /login directly.
            if (loginToUploadBtn) loginToUploadBtn.classList.toggle('hidden', serverConfig.anonymous_mode !== false);

            // Make sure Pickup tab is visible and active
            if (pickupButton) pickupButton.classList.add('active');
            if (pickupContent) pickupContent.classList.add('active');
        }

        // Keep aria-selected in sync with the active class in both branches
        [dropoffButton, pickupButton].forEach(btn => {
            if (!btn) return;
            const on = btn.classList.contains('active');
            btn.setAttribute('aria-selected', on ? 'true' : 'false');
            btn.setAttribute('tabindex', on ? '0' : '-1');
        });
    }

    // Handle initial tab based on URL hash
    function handleInitialTab() {
        const hash = window.location.hash.substring(1); // Remove the #
        // Don't treat encrypted download fragments as tab switches
        if (hash === 'dropoff' || hash === 'pickup') {
            const tabButton = document.querySelector(`.tab-button[data-tab="${hash}"]`);
            if (tabButton) {
                // If trying to access dropoff without auth, will be redirected by handleTabSwitch
                tabButton.click();
            }
        }
    }

    // Initialize E2E encryption UI based on browser support
    function initE2EEncryption() {
        const e2eGroup = document.getElementById('e2eEncryptionGroup');
        const e2eToggle = document.getElementById('e2eEncryptionToggle');
        const hideFilenameGroup = document.getElementById('e2eHideFilenameGroup');
        const hideFilenameToggle = document.getElementById('e2eHideFilenameToggle');
        if (!e2eGroup || !e2eToggle) return;

        const supported = !!(window.SafeShareCrypto && SafeShareCrypto.isClientEncryptionSupported());
        const required = !!serverConfig.client_encryption_required;
        const ghost = !!serverConfig.anonymous_mode;

        if (required && !supported) {
            // Cannot upload at all: say why, and keep the button disabled.
            blockUpload();
            return;
        }

        if (supported) {
            // ADR-015: when the server rejects uploads it can't scan,
            // end-to-end encrypted content (opaque ciphertext to the server)
            // is one of those cases — hide the toggle entirely rather than
            // let someone enable it and then hit UNSCANNABLE_UPLOAD.
            if (serverConfig.unscannable_uploads_rejected && !required) {
                e2eGroup.classList.add('hidden');
                return;
            }

            e2eGroup.classList.remove('hidden');

            // Show size warning + sub-option when toggle is enabled
            e2eToggle.addEventListener('change', function() {
                updateE2ESizeWarning();
                if (hideFilenameGroup && hideFilenameToggle) {
                    hideFilenameGroup.classList.toggle('hidden', !e2eToggle.checked);
                    if (!e2eToggle.checked) {
                        hideFilenameToggle.checked = false;
                    }
                }
            });

            // Enforced / Ghost defaults: E2E on, filename hidden (still changeable)
            if (required || ghost) {
                applyE2EDefaults();
            }
        }
    }

    // Disable uploading and show an accessible (role=alert) explanation.
    // With no text, the message keeps its default (browser lacks Web Crypto).
    function blockUpload(text) {
        uploadBlocked = true;
        uploadButton.disabled = true;
        uploadButton.setAttribute('aria-disabled', 'true');
        dropZone.querySelector('.paste-hint')?.classList.add('hidden');
        const msg = document.getElementById('e2eUnsupportedMsg');
        if (msg) {
            if (text) msg.textContent = text;
            msg.classList.remove('hidden');
        }
    }

    // Set the E2E toggle to its enforced/default state (also used by resetForm)
    function applyE2EDefaults() {
        const e2eToggle = document.getElementById('e2eEncryptionToggle');
        const hideFilenameGroup = document.getElementById('e2eHideFilenameGroup');
        const hideFilenameToggle = document.getElementById('e2eHideFilenameToggle');
        if (!e2eToggle) return;
        const required = !!serverConfig.client_encryption_required;
        const ghost = !!serverConfig.anonymous_mode;
        const supported = !!(window.SafeShareCrypto && SafeShareCrypto.isClientEncryptionSupported());
        if (!supported || !(required || ghost)) return;

        e2eToggle.checked = true;
        if (hideFilenameGroup) hideFilenameGroup.classList.remove('hidden');
        if (hideFilenameToggle) hideFilenameToggle.checked = true;

        if (required) {
            e2eToggle.disabled = true;
            e2eToggle.setAttribute('aria-disabled', 'true');
            const note = document.getElementById('e2eEnforcedNote');
            if (note) {
                note.classList.remove('hidden');
                e2eToggle.setAttribute('aria-describedby', 'e2eEnforcedNote');
            }
        }
        updateE2ESizeWarning();
    }

    // Show/hide E2E size warning based on selected file size
    function updateE2ESizeWarning() {
        const warning = document.getElementById('e2eSizeWarning');
        const toggle = document.getElementById('e2eEncryptionToggle');
        if (!warning || !toggle) return;

        if (toggle.checked && selectedFile &&
            window.SafeShareCrypto && SafeShareCrypto.isFileTooLargeForClientEncryption(selectedFile.size)) {
            warning.classList.remove('hidden');
            // The warning lives inside Upload Settings; open it if collapsed
            const settingsToggle = document.getElementById('uploadSettingsToggle');
            if (settingsToggle && settingsToggle.getAttribute('aria-expanded') === 'false') {
                settingsToggle.click();
            }
        } else {
            warning.classList.add('hidden');
        }
    }

    // Set a progress bar's fill (transform, not width) and its aria-valuenow
    function setProgress(fillEl, percent) {
        if (!fillEl) return;
        const value = Math.max(0, Math.min(100, Number(percent) || 0));
        fillEl.style.transform = `scaleX(${value / 100})`;
        if (fillEl.parentElement) {
            fillEl.parentElement.setAttribute('aria-valuenow', String(Math.round(value)));
        }
    }

    // theme-init.js has already applied the stored choice or the OS preference;
    // just make the icon (and browser chrome colour) match what is on the page.
    function loadTheme() {
        updateThemeIcon(document.documentElement.getAttribute('data-theme'));
    }

    // Update theme icon (it shows the mode a click switches to) and the
    // browser toolbar colour
    function updateThemeIcon(theme) {
        const themeColor = document.querySelector('meta[name="theme-color"]');
        if (themeColor) themeColor.setAttribute('content', theme === 'dark' ? '#111827' : '#2563eb');
        const sunIcon = document.querySelector('.theme-icon-sun');
        const moonIcon = document.querySelector('.theme-icon-moon');

        if (sunIcon && moonIcon) {
            if (theme === 'dark') {
                sunIcon.style.display = 'block';
                moonIcon.style.display = 'none';
            } else {
                sunIcon.style.display = 'none';
                moonIcon.style.display = 'block';
            }
        }
    }

    // Fetch max file size from health endpoint
    async function fetchMaxFileSize() {
        try {
            // Try to get config from server
            const response = await fetch('/health');
            if (response.ok) {
                // Max file size is configured server-side, use default for display
                document.getElementById('maxFileSize').textContent = formatFileSize(maxFileSizeBytes);
            }
        } catch (error) {
            console.log('Using default max file size');
        }
    }

    // Check authentication status
    async function checkAuth() {
        try {
            const response = await fetch('/api/auth/user', {
                credentials: 'include'
            });

            if (response.ok) {
                const data = await response.json();
                currentUser = data; // API returns user object directly, not nested
                showUserStatus(true);
            } else {
                currentUser = null;
                showUserStatus(false);
            }
        } catch (error) {
            console.log('Not authenticated');
            currentUser = null;
            showUserStatus(false);
        }
    }

    // Show/hide user menu based on authentication
    function showUserStatus(isLoggedIn) {
        if (isLoggedIn && currentUser) {
            userMenu.classList.remove('hidden');
            userName.textContent = currentUser.username;
        } else {
            userMenu.classList.add('hidden');
            userMenuDropdown.classList.remove('show');
        }
        updateAccountControls();
        // Update Dropoff tab visibility when auth status changes
        updateDropoffTabVisibility();
    }

    // Top-right account link: "Dashboard" when signed in, "Sign in" when
    // signed out. Sign in shows only once the server's settings have loaded
    // and never in anonymous mode, where it would invite anonymous visitors
    // to identify themselves (and share one login lockout behind Tor).
    function updateAccountControls() {
        const link = document.getElementById('accountLink');
        if (!link) return;
        const signedIn = !!currentUser;
        // Strictly false: settings that don't say count as anonymous
        const showSignIn = !signedIn && serverConfigLoaded && serverConfig.anonymous_mode === false;

        link.classList.toggle('hidden', !signedIn && !showSignIn);
        link.classList.toggle('is-dashboard', signedIn);
        link.setAttribute('href', signedIn ? '/dashboard' : '/login');
        document.getElementById('accountLinkLabel').textContent = signedIn ? 'Dashboard' : 'Sign in';
        link.querySelector('.account-icon-signin').classList.toggle('hidden', signedIn);
        link.querySelector('.account-icon-dashboard').classList.toggle('hidden', !signedIn);
        // The label is hidden on phones, so the icon-only button needs a name
        if (signedIn) {
            link.setAttribute('aria-label', 'Dashboard');
            link.setAttribute('title', 'Dashboard');
        } else {
            link.removeAttribute('aria-label');
            link.removeAttribute('title');
        }

        // Phones reserve room above the logo for this group from first paint;
        // release it when only the theme toggle is left
        const minimal = link.classList.contains('hidden') && userMenu.classList.contains('hidden');
        document.body.classList.toggle('header-controls-minimal', minimal);
    }

    // Toggle user menu dropdown
    function toggleUserMenu(e) {
        e.stopPropagation();
        userMenuDropdown.classList.toggle('show');
    }

    // Close user menu when clicking outside
    function closeUserMenuOnClickOutside(e) {
        if (!userMenu.contains(e.target)) {
            userMenuDropdown.classList.remove('show');
        }
    }

    // Handle logout
    async function handleLogout() {
        try {
            const response = await fetch('/api/auth/logout', {
                method: 'POST',
                credentials: 'include'
            });

            // 401: the session had already expired, so this page is signed
            // out too
            if (response.ok || response.status === 401) {
                currentUser = null;
                showUserStatus(false);
                // The menu that held focus is gone; keep keyboard users in
                // the same corner of the page
                const accountLink = document.getElementById('accountLink');
                const nextFocus = accountLink && !accountLink.classList.contains('hidden')
                    ? accountLink : document.getElementById('themeToggle');
                if (nextFocus) nextFocus.focus();
                ChunkedUploader.clearRecentUploads();
                renderRecentUploads();
                // Optional: show a success message
                console.log('Logged out successfully');
            } else {
                console.error('Logout failed');
                showToast('Could not log out. Please try again.', 'error', 4000);
            }
        } catch (error) {
            console.error('Logout error:', error);
            showToast('Could not log out. Please try again.', 'error', 4000);
        }
    }

    // Setup event listeners
    function setupEventListeners() {
        // A page restored with Back may show a sign-in state that has since
        // changed (e.g. logged out on the dashboard); check again
        window.addEventListener('pageshow', (e) => {
            if (e.persisted) checkAuth();
        });

        // Warn user before navigating away during upload
        window.addEventListener('beforeunload', (e) => {
            if (uploadState === 'uploading') {
                // Standard way to trigger browser's confirmation dialog
                e.preventDefault();
                e.returnValue = ''; // Required for Chrome
                return ''; // Required for some browsers
            }
        });

        // Tab switching (exclude login button)
        document.querySelectorAll('.tab-button:not(.login-to-upload)').forEach(btn => {
            btn.addEventListener('click', handleTabSwitch);
        });

        // Arrow keys move between the visible tabs (automatic activation)
        const tabList = document.querySelector('.tab-list');
        if (tabList) {
            tabList.addEventListener('keydown', (e) => {
                const tabs = [...tabList.querySelectorAll('[role="tab"]')].filter(t => t.offsetParent !== null);
                const idx = tabs.indexOf(document.activeElement);
                if (idx === -1) return;
                let next = null;
                switch (e.key) {
                    case 'ArrowRight': next = tabs[(idx + 1) % tabs.length]; break;
                    case 'ArrowLeft': next = tabs[(idx - 1 + tabs.length) % tabs.length]; break;
                    case 'Home': next = tabs[0]; break;
                    case 'End': next = tabs[tabs.length - 1]; break;
                    default: return;
                }
                e.preventDefault();
                next.focus();
                next.click();
            });
        }

        // Login to upload button
        const loginToUploadBtn = document.getElementById('loginToUploadBtn');
        if (loginToUploadBtn) {
            loginToUploadBtn.addEventListener('click', () => {
                window.location.href = '/login';
            });
        }

        // Dropoff Tab - Drop zone events
        dropZone.addEventListener('click', () => fileInput.click());
        // Real button for keyboard / screen-reader users; stop the click
        // reaching the zone handler so the picker opens only once
        const browseButton = document.getElementById('browseButton');
        if (browseButton) {
            browseButton.addEventListener('click', (e) => {
                e.stopPropagation();
                fileInput.click();
            });
        }
        dropZone.addEventListener('dragover', handleDragOver);
        dropZone.addEventListener('dragleave', handleDragLeave);
        dropZone.addEventListener('drop', handleDrop);
        document.addEventListener('paste', handlePaste);
        const pasteHint = dropZone.querySelector('.paste-hint');
        if (pasteHint && /Mac/.test(navigator.platform)) pasteHint.textContent = 'or paste with ⌘V';

        // Dropoff Tab - File input
        fileInput.addEventListener('change', handleFileSelect);

        // Dropoff Tab - Upload button
        uploadButton.addEventListener('click', handleUpload);

        // Dropoff Tab - Remove file / Cancel upload button
        removeFileButton.addEventListener('click', handleRemoveOrCancel);

        // Dropoff Tab - Quick select buttons
        document.querySelectorAll('.btn-small[data-hours]').forEach(btn => {
            btn.addEventListener('click', (e) => {
                const hours = e.target.dataset.hours;
                expirationHours.value = hours;
                // Remove active class from all hour buttons
                document.querySelectorAll('.btn-small[data-hours]').forEach(b => b.classList.remove('active'));
                // Add active class to clicked button
                e.target.classList.add('active');
                // Sync checkbox state: check if "never" (0 hours)
                if (neverExpireCheckbox) {
                    neverExpireCheckbox.checked = (hours === '0');
                    // Disable/enable expiration input based on checkbox
                    expirationHours.disabled = (hours === '0');
                }
            });
        });

        document.querySelectorAll('.btn-small[data-downloads]').forEach(btn => {
            btn.addEventListener('click', (e) => {
                maxDownloads.value = e.target.dataset.downloads;
                // Remove active class from all download buttons
                document.querySelectorAll('.btn-small[data-downloads]').forEach(b => b.classList.remove('active'));
                // Add active class to clicked button
                e.target.classList.add('active');
            });
        });

        // Set default active states to 24h and unlimited
        const defaultHourBtn = document.querySelector('.btn-small[data-hours="24"]');
        const unlimitedDownloadBtn = document.querySelector('.btn-small[data-downloads=""]');
        if (defaultHourBtn) defaultHourBtn.classList.add('active');
        if (unlimitedDownloadBtn) unlimitedDownloadBtn.classList.add('active');

        // Never expire checkbox handler
        if (neverExpireCheckbox) {
            neverExpireCheckbox.addEventListener('change', (e) => {
                if (e.target.checked) {
                    // Checkbox checked - set to "never" (0 hours)
                    expirationHours.value = '0';
                    expirationHours.disabled = true;
                    // Activate "Never" button
                    document.querySelectorAll('.btn-small[data-hours]').forEach(b => {
                        b.classList.toggle('active', b.dataset.hours === '0');
                    });
                } else {
                    // Checkbox unchecked - restore default (24 hours)
                    expirationHours.disabled = false;
                    expirationHours.value = '24';
                    // Activate 24h button
                    document.querySelectorAll('.btn-small[data-hours]').forEach(b => {
                        b.classList.toggle('active', b.dataset.hours === '24');
                    });
                }
            });
        }

        // Clear active state when user manually types in input
        expirationHours.addEventListener('input', () => {
            const currentValue = expirationHours.value;
            let matchFound = false;
            document.querySelectorAll('.btn-small[data-hours]').forEach(btn => {
                if (btn.dataset.hours === currentValue) {
                    btn.classList.add('active');
                    matchFound = true;
                } else {
                    btn.classList.remove('active');
                }
            });
            // Update checkbox state based on input value
            if (neverExpireCheckbox) {
                neverExpireCheckbox.checked = (currentValue === '0');
                expirationHours.disabled = (currentValue === '0');
            }
        });

        maxDownloads.addEventListener('input', () => {
            const currentValue = maxDownloads.value;
            let matchFound = false;
            document.querySelectorAll('.btn-small[data-downloads]').forEach(btn => {
                if (btn.dataset.downloads === currentValue) {
                    btn.classList.add('active');
                    matchFound = true;
                } else {
                    btn.classList.remove('active');
                }
            });
        });

        // Dropoff Tab - Upload Settings Toggle
        const uploadSettingsToggle = document.getElementById('uploadSettingsToggle');
        const uploadSettingsSection = uploadSettingsToggle?.closest('.settings');

        if (uploadSettingsToggle && uploadSettingsSection) {
            // Restore state from localStorage (default: expanded on desktop,
            // collapsed on small viewports so the Upload button stays above the fold)
            const savedState = localStorage.getItem('uploadSettingsExpanded');
            const isExpanded = savedState === null ? window.innerWidth > 640 : savedState === 'true';

            if (!isExpanded) {
                uploadSettingsSection.classList.add('collapsed');
                uploadSettingsToggle.setAttribute('aria-expanded', 'false');
            }

            // Toggle function
            const toggleUploadSettings = () => {
                if (uploadSettingsToggle.getAttribute('aria-disabled') === 'true') return;
                const isCurrentlyExpanded = uploadSettingsToggle.getAttribute('aria-expanded') === 'true';
                const newState = !isCurrentlyExpanded;

                uploadSettingsSection.classList.toggle('collapsed');
                uploadSettingsToggle.setAttribute('aria-expanded', newState.toString());
                localStorage.setItem('uploadSettingsExpanded', newState.toString());

                // Scroll into view when expanding
                if (newState) {
                    setTimeout(() => {
                        uploadSettingsSection.scrollIntoView({
                            behavior: 'smooth',
                            block: 'nearest'
                        });
                    }, 50);
                }
            };

            // A real <button>: click covers mouse, touch, Enter and Space
            uploadSettingsToggle.addEventListener('click', toggleUploadSettings);
        }

        // Help badges: click/tap opens the popup, Escape dismisses it
        // until the pointer or focus leaves (WCAG 1.4.13)
        document.querySelectorAll('.tooltip').forEach(tip => {
            tip.addEventListener('click', () => {
                tip.classList.remove('is-dismissed');
                tip.classList.toggle('is-open');
            });
            const reset = () => tip.classList.remove('is-dismissed', 'is-open');
            tip.addEventListener('mouseleave', reset);
            tip.addEventListener('blur', reset);
        });
        document.addEventListener('keydown', (e) => {
            if (e.key !== 'Escape') return;
            document.querySelectorAll('.tooltip').forEach(tip => {
                tip.classList.remove('is-open');
                tip.classList.add('is-dismissed');
            });
        });

        // Dropoff Tab - New upload button
        newUploadButton.addEventListener('click', resetForm);

        // Pickup Tab - Retrieve button
        retrieveButton.addEventListener('click', handleRetrieve);

        // Pickup Tab - Enter key on claim code input
        claimCodeInput.addEventListener('keypress', (e) => {
            if (e.key === 'Enter') {
                handleRetrieve();
            }
        });

        // Pickup Tab - Download button
        downloadButton.addEventListener('click', handleDownload);

        // Pickup Tab - New pickup button
        newPickupButton.addEventListener('click', resetPickupForm);

        // Theme toggle
        themeToggle.addEventListener('click', toggleTheme);

        // User menu
        if (userMenuTrigger) {
            userMenuTrigger.addEventListener('click', toggleUserMenu);
        }

        // Close user menu when clicking outside
        document.addEventListener('click', closeUserMenuOnClickOutside);

        // Share functionality
        if (shareButton) {
            shareButton.addEventListener('click', handleShareClick);
        }

        if (downloadQRButton) {
            downloadQRButton.addEventListener('click', handleDownloadQR);
        }

        if (shareModalClose) {
            shareModalClose.addEventListener('click', closeShareModal);
        }

        if (shareViaEmail) {
            shareViaEmail.addEventListener('click', handleShareViaEmail);
        }

        if (shareCopyLink) {
            shareCopyLink.addEventListener('click', handleShareCopyLink);
        }

        if (shareCopyDetails) {
            shareCopyDetails.addEventListener('click', handleShareCopyDetails);
        }

        // Close share modal on background click
        if (shareModal) {
            shareModal.addEventListener('click', (e) => {
                if (e.target === shareModal) {
                    closeShareModal();
                }
            });
        }

        // Close share modal on Escape key
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape' && shareModal && !shareModal.classList.contains('hidden')) {
                closeShareModal();
            }
        });

        // Logout button
        if (logoutBtn) {
            logoutBtn.addEventListener('click', handleLogout);
        }

        // Universal password toggle handler for all password fields
        document.querySelectorAll('[data-password-toggle]').forEach(button => {
            button.addEventListener('click', () => {
                const targetId = button.getAttribute('data-password-toggle');
                const passwordInput = document.getElementById(targetId);
                const eyeIcon = button.querySelector('.eye-icon');
                const eyeOffIcon = button.querySelector('.eye-off-icon');

                if (passwordInput.type === 'password') {
                    passwordInput.type = 'text';
                    if (eyeIcon && eyeOffIcon) {
                        eyeIcon.style.display = 'none';
                        eyeOffIcon.style.display = 'block';
                    }
                } else {
                    passwordInput.type = 'password';
                    if (eyeIcon && eyeOffIcon) {
                        eyeIcon.style.display = 'block';
                        eyeOffIcon.style.display = 'none';
                    }
                }
            });
        });

        // Copy buttons - Use event delegation to handle dynamically created buttons
        // This prevents the recurring null reference error when buttons are recreated
        document.addEventListener('click', (e) => {
            const copyButton = e.target.closest('.btn-copy');
            if (copyButton) {
                // Create a synthetic event with the button as currentTarget
                const syntheticEvent = {
                    currentTarget: copyButton,
                    preventDefault: () => e.preventDefault(),
                    stopPropagation: () => e.stopPropagation()
                };
                handleCopy(syntheticEvent);
            }
        });
    }

    // Handle drag over
    function handleDragOver(e) {
        e.preventDefault();
        dropZone.classList.add('drag-over');
    }

    // Handle drag leave
    function handleDragLeave(e) {
        e.preventDefault();
        dropZone.classList.remove('drag-over');
    }

    // Handle drop
    function handleDrop(e) {
        e.preventDefault();
        dropZone.classList.remove('drag-over');

        selectFiles(e.dataTransfer.files);
    }

    // Ctrl+V on the upload form selects the clipboard's files, replacing any selection
    function handlePaste(e) {
        const files = Array.from(e.clipboardData?.files || []);
        if (files.length === 0 || uploadBlocked) return;
        if (isTextField(e.target) || isTextField(document.activeElement)) return;
        if (dropZone.getClientRects().length === 0 || dropZone.classList.contains('disabled')) return;
        const dialogs = document.querySelectorAll('.modal, .share-modal, .e2e-decrypt-overlay');
        if (Array.from(dialogs).some((dialog) => dialog.getClientRects().length > 0)) return;

        e.preventDefault();
        // Browsers call every pasted screenshot image.png. No time in the new
        // name: Ghost mode avoids revealing times.
        const pasted = files.map((file) => file.name === 'image.png'
            ? new File([file], 'pasted-image.png', { type: file.type, lastModified: file.lastModified })
            : file);
        selectFiles(pasted);
        showToast(pasted.length === 1 ? `Pasted ${pasted[0].name}` : `Pasted ${pasted.length} files`, 'info', 3000);
    }

    const NON_TYPING_INPUTS = ['button', 'checkbox', 'color', 'file', 'hidden', 'image', 'radio', 'range', 'reset', 'submit'];

    function isTextField(el) {
        if (!el) return false;
        if (el.tagName === 'INPUT') return !NON_TYPING_INPUTS.includes(el.type);
        return el.tagName === 'TEXTAREA' || el.isContentEditable === true;
    }

    // Handle file select
    function handleFileSelect(e) {
        selectFiles(e.target.files);
        e.target.value = ''; // or choosing the same file again fires no change event
    }

    // One file: the usual single-file upload. Several: one bundle.
    function selectFiles(fileList) {
        const files = Array.from(fileList || []);
        if (files.length === 0 || selectionLocked) return;
        if (files.length === 1) {
            selectedFiles = [];
            hideBundleSelection();
            selectedFile = files[0];
            prepareFile(selectedFile);
            return;
        }
        selectedFile = null;
        selectedFiles = files;
        filePreparationState = 'ready';
        showBundleSelection();
    }

    function maxFilesPerBundle() {
        return serverConfig.max_files_per_bundle || 10;
    }

    function hideBundleSelection() {
        document.getElementById('bundleSelection')?.classList.add('hidden');
        document.getElementById('bundleFileList')?.classList.add('hidden');
        document.getElementById('bundleLimitMessage')?.classList.add('hidden');
    }

    // Show the chosen files, check them against the server's limits, and
    // set the drop zone and upload button for a bundle.
    function showBundleSelection() {
        const list = document.getElementById('bundleFileList');
        const limitMessage = document.getElementById('bundleLimitMessage');
        list.innerHTML = '';
        selectedFiles.forEach((file, i) => {
            const li = document.createElement('li');
            const name = document.createElement('span');
            name.className = 'bundle-file-name';
            name.textContent = file.name;
            name.title = file.name;
            const size = document.createElement('span');
            size.className = 'bundle-file-size';
            size.textContent = formatFileSize(file.size);
            const remove = document.createElement('button');
            remove.type = 'button';
            remove.className = 'bundle-file-remove';
            remove.setAttribute('aria-label', 'Remove ' + file.name);
            remove.textContent = '✕';
            remove.addEventListener('click', () => removeBundleFile(i));
            li.append(name, size, remove);
            list.appendChild(li);
        });

        const problems = [];
        if (selectedFiles.length > maxFilesPerBundle()) {
            problems.push(`One link can hold at most ${maxFilesPerBundle()} files. Remove ${selectedFiles.length - maxFilesPerBundle()}.`);
        }
        const tooBig = selectedFiles.filter((f) => f.size > maxFileSizeBytes);
        if (tooBig.length) {
            problems.push(`${tooBig.map((f) => f.name).join(', ')} ${tooBig.length === 1 ? 'is' : 'are'} over the ${formatFileSize(maxFileSizeBytes)} limit.`);
        }
        limitMessage.textContent = problems.join(' ');
        limitMessage.classList.toggle('hidden', problems.length === 0);

        document.getElementById('bundleSelection').classList.remove('hidden');
        list.classList.remove('hidden');
        const spinner = dropZone.querySelector('.file-preparation-spinner');
        if (spinner) spinner.classList.add('hidden');
        const total = selectedFiles.reduce((sum, f) => sum + f.size, 0);
        dropZone.querySelector('h2').textContent = `${selectedFiles.length} files`;
        dropZone.querySelector('p').textContent = `Total size: ${formatFileSize(total)}`;
        uploadButton.textContent = `Upload ${selectedFiles.length} files as one link`;
        uploadButton.disabled = uploadBlocked || problems.length > 0;
        updateRemoveButtonState();
        updateE2ESizeWarning();
    }

    function removeBundleFile(index) {
        if (selectionLocked) return;
        const remaining = selectedFiles.filter((_, i) => i !== index);
        if (remaining.length === 1) {
            selectFiles(remaining);
        } else if (remaining.length === 0) {
            clearSelectedFile();
        } else {
            selectedFiles = remaining;
            showBundleSelection();
        }
    }

    // Handle file received via Web Share Target API
    // Must match SHARE_TARGET_CACHE in service-worker.js
    const SHARE_TARGET_CACHE = 'safeshare-share-target';
    // Must match MAX_SHARED_FILES in service-worker.js
    const MAX_SHARED_FILES = 100;

    async function handleShareTarget() {
        const params = new URLSearchParams(window.location.search);
        if (params.has('share-target-failed')) {
            // The service worker could not save the shared files (and removed any it had saved).
            window.history.replaceState(null, '', '/');
            showToast('Could not receive the shared files. Your device may be low on storage.', 'error', 5000);
            return;
        }
        if (!params.has('share-target')) return;

        // Clean up the URL
        window.history.replaceState(null, '', '/');

        // Cache API requires secure context (HTTPS or localhost)
        if (!('caches' in window)) return;

        // Check if auth is required and user is not logged in
        if (serverConfig.require_auth_for_upload && !currentUser) {
            await caches.delete(SHARE_TARGET_CACHE).catch(() => {});
            showToast('Please log in to upload files.', 'warning', 4000);
            window.location.href = '/login';
            return;
        }

        try {
            // The service worker stores shared files as shared-file-0, -1, ... in share order.
            const cache = await caches.open(SHARE_TARGET_CACHE);
            const files = [];
            let sharedTotal = 0;
            for (let i = 0; i < MAX_SHARED_FILES; i++) {
                const response = await cache.match(`shared-file-${i}`);
                if (!response) break;
                sharedTotal = parseInt(response.headers.get('X-Share-Total'), 10) || 0;

                let filename = `shared-file-${i + 1}`;
                try {
                    filename = decodeURIComponent(response.headers.get('X-Share-Filename') || filename);
                } catch (e) {
                    console.warn('[ShareTarget] Failed to decode filename, using fallback');
                }
                const contentType = response.headers.get('Content-Type') || 'application/octet-stream';
                const blob = await response.blob();
                files.push(new File([blob], filename, { type: contentType }));
            }

            // Clean up cache immediately after reading
            await caches.delete(SHARE_TARGET_CACHE);

            if (files.length === 0) {
                showToast('Could not retrieve the shared files. Please try again.', 'error', 4000);
                return;
            }

            if (sharedTotal > files.length) {
                showToast(`Only the first ${files.length} of ${sharedTotal} shared files were kept.`, 'warning', 6000);
            }

            // One file: check the size here. Several: the bundle view lists any file
            // over the limit (and a count over the bundle limit) and blocks the upload.
            if (files.length === 1 && files[0].size > maxFileSizeBytes) {
                showToast(`Shared file is too large. Maximum size is ${formatFileSize(maxFileSizeBytes)}`, 'error', 5000);
                return;
            }

            // Switch to the Dropoff tab so the upload UI is visible
            const dropoffBtn = document.querySelector('.tab-button[data-tab="dropoff"]');
            if (dropoffBtn) dropoffBtn.click();

            // Same path as picking files or dropping them: one file uploads
            // as usual, several become one bundle link.
            selectFiles(files);
        } catch (error) {
            await caches.delete(SHARE_TARGET_CACHE).catch(() => {});
            console.error('[ShareTarget] Failed to handle shared file:', error);
        }
    }

    // Prepare file for upload (show loading state and verify accessibility)
    async function prepareFile(file) {
        // Set preparing state
        filePreparationState = 'preparing';
        showFilePreparationState(file);

        try {
            // Check file is accessible
            const fileSize = file.size;
            const fileName = file.name;

            // Ensure minimum visual feedback (300ms) so users see the loading state
            const minDelay = new Promise(resolve => setTimeout(resolve, 300));

            // For large files (>100MB), verify file is accessible by reading first byte
            const fileCheck = new Promise((resolve, reject) => {
                if (fileSize > 100 * 1024 * 1024) { // > 100MB
                    const reader = new FileReader();
                    reader.onload = () => resolve();
                    reader.onerror = () => reject(new Error('File is not accessible'));
                    // Read just 1 byte to verify accessibility without loading entire file
                    reader.readAsArrayBuffer(file.slice(0, 1));
                } else {
                    // Small files don't need accessibility check
                    resolve();
                }
            });

            // Wait for both minimum delay and file check
            await Promise.all([minDelay, fileCheck]);
            if (selectedFile !== file) return; // replaced in the meantime

            // File is ready
            filePreparationState = 'ready';
            updateDropZone();
            updateE2ESizeWarning();

        } catch (error) {
            if (selectedFile !== file) return;
            // File preparation failed
            filePreparationState = 'idle';
            selectedFile = null;
            showToast('Failed to prepare file: ' + error.message, 'error', 4000);
            resetDropZoneDisplay();
        }
    }

    // Show file preparation loading state
    function showFilePreparationState(file) {
        const dropZoneTitle = dropZone.querySelector('h2');
        const dropZoneText = dropZone.querySelector('p');
        const spinner = dropZone.querySelector('.file-preparation-spinner');

        // Show spinner
        if (spinner) {
            spinner.classList.remove('hidden');
        }

        // Update text
        dropZoneTitle.textContent = file.name;
        dropZoneText.innerHTML = `<span class="preparing-text">Preparing file...</span>`;

        // Disable upload button and show preparing state
        uploadButton.disabled = true;
        uploadButton.textContent = 'Preparing...';

        // Hide remove button during preparation
        removeFileButton.classList.add('hidden');
    }

    // Reset drop zone to initial state
    function resetDropZoneDisplay() {
        const spinner = dropZone.querySelector('.file-preparation-spinner');
        if (spinner) {
            spinner.classList.add('hidden');
        }

        dropZone.querySelector('h2').textContent = 'Drop files here or click to browse';
        dropZone.querySelector('p').innerHTML = `Maximum file size: <span id="maxFileSize">${formatFileSize(maxFileSizeBytes)}</span>`;
        uploadButton.disabled = true;
        uploadButton.textContent = 'Upload File';
        removeFileButton.classList.add('hidden');
    }

    // Update drop zone display
    function updateDropZone() {
        if (selectedFile && filePreparationState === 'ready') {
            // Hide spinner
            const spinner = dropZone.querySelector('.file-preparation-spinner');
            if (spinner) {
                spinner.classList.add('hidden');
            }

            // Validate file size
            if (selectedFile.size > maxFileSizeBytes) {
                showToast(`File is too large. Maximum size is ${formatFileSize(maxFileSizeBytes)}`, 'error', 4000);
                selectedFile = null;
                uploadButton.disabled = true;
                filePreparationState = 'idle';
                updateRemoveButtonState();
                resetDropZoneDisplay();
                return;
            }

            dropZone.querySelector('h2').textContent = selectedFile.name;
            dropZone.querySelector('p').textContent = `Size: ${formatFileSize(selectedFile.size)}`;
            uploadButton.disabled = uploadBlocked;
            uploadButton.textContent = 'Upload File';
            updateRemoveButtonState();
        }
    }

    // Handle upload - one file, or several as a bundle. The screen is kept
    // awake until the upload has finished, failed or been cancelled.
    async function handleUpload() {
        const isBundle = selectedFiles.length > 1;
        if (uploadBlocked || bundleUploading) return;
        if (isBundle ? !window.SafeShareBundleUpload : !selectedFile) return;

        window.SafeShareWakeLock?.hold();
        try {
            await (isBundle ? handleBundleUpload() : handleSingleUpload());
        } finally {
            window.SafeShareWakeLock?.release();
        }
    }

    // Upload the selected file - routes to chunked or simple upload based on file size
    async function handleSingleUpload() {
        const e2eToggle = document.getElementById('e2eEncryptionToggle');
        const hideFilenameToggle = document.getElementById('e2eHideFilenameToggle');
        const useE2E = e2eToggle && e2eToggle.checked && window.SafeShareCrypto;
        const hideFilename = useE2E && hideFilenameToggle && hideFilenameToggle.checked;

        let fileToUpload = selectedFile;
        let encryptionKey = null; // Base64url, for the link's fragment

        // E2E encryption: encrypt the file in browser before upload
        if (useE2E) {
            try {
                uploadProgress.classList.remove('hidden');
                uploadButton.disabled = true;
                setDropZoneDisabled(true);
                removeFileButton.classList.add('hidden'); // back as Cancel once sending starts
                progressText.textContent = 'Reading file...';
                setProgress(progressFill, 0);

                let arrayBuffer = await selectedFile.arrayBuffer();

                // The server can't strip metadata from ciphertext, so do it here first
                if (serverConfig.strip_metadata && window.SafeShareMetadata) {
                    progressText.textContent = 'Removing metadata...';
                    arrayBuffer = await stripMetadataForUpload(arrayBuffer);
                } else if (serverConfig.strip_metadata) {
                    // Stripper failed to load. Ghost mode is blocked at init; here, warn and continue.
                    showToast('Metadata removal is unavailable (script failed to load); uploading without it.', 'warning', 6000);
                }

                progressText.textContent = 'Encrypting...';
                setProgress(progressFill, 10);

                const cryptoKey = await SafeShareCrypto.generateEncryptionKey();
                encryptionKey = await SafeShareCrypto.exportKey(cryptoKey);

                // Ghost mode: pad to a PADME size bucket inside the encryption so the stored
                // size doesn't reveal the file size. The framed payload (SF02) also carries the
                // real length, and the filename only if Hide filename is on.
                // Otherwise: hiding the filename wraps [SF01 magic + filename + data]; with the
                // filename visible, the raw bytes are encrypted.
                // If the config never loaded the mode is unknown: pad anyway (fail closed).
                // Decryption handles padded payloads in every mode; the cost is ≤12% size.
                const padUpload = !serverConfigLoaded || !!serverConfig.anonymous_mode;
                const payload = padUpload
                    ? SafeShareCrypto.wrapPayloadPadded(hideFilename ? selectedFile.name : '', arrayBuffer, maxFileSizeBytes)
                    : (hideFilename
                        ? SafeShareCrypto.wrapPayload(selectedFile.name, arrayBuffer)
                        : arrayBuffer);
                arrayBuffer = null; // let the plaintext copy be collected while encrypting
                const encryptedBuffer = await SafeShareCrypto.encryptFile(cryptoKey, payload);

                progressText.textContent = 'Uploading...';
                setProgress(progressFill, 15);

                const uploadName = hideFilename ? 'encrypted.bin' : selectedFile.name;
                fileToUpload = new File([encryptedBuffer], uploadName, {
                    type: 'application/octet-stream'
                });

                // Reset progress for the actual upload tracking
                uploadProgress.classList.add('hidden');
            } catch (error) {
                let message;
                if (error && error.code === 'PAYLOAD_TOO_LARGE') {
                    message = `This file is too large to upload encrypted. Encryption adds a small header, so the largest file is a little under ${formatFileSize(maxFileSizeBytes)}.`;
                } else if (error && error.metadataAbort) {
                    message = error.message;
                } else {
                    message = 'Encryption failed: ' + error.message;
                }
                showToast(message, 'error', 6000);
                resetProgress();
                return;
            }
        }

        // Check if file should use chunked upload
        if (serverConfig.chunked_upload_enabled &&
            fileToUpload.size >= serverConfig.chunked_upload_threshold) {
            console.log('Using chunked upload for large file:', formatFileSize(fileToUpload.size));
            await handleChunkedUpload(fileToUpload, encryptionKey);
        } else {
            console.log('Using simple upload for file:', formatFileSize(fileToUpload.size));
            await handleSimpleUpload(fileToUpload, encryptionKey);
        }
    }

    // Upload the selected files as one bundle and show its one link.
    async function handleBundleUpload() {
        const files = selectedFiles.slice();
        const e2eToggle = document.getElementById('e2eEncryptionToggle');
        const hideFilenameToggle = document.getElementById('e2eHideFilenameToggle');
        const useE2E = !!(e2eToggle && e2eToggle.checked && window.SafeShareCrypto);
        const hideFilename = useE2E && !!(hideFilenameToggle && hideFilenameToggle.checked);
        const password = document.getElementById('uploadPassword').value.trim();

        bundleUploading = true;
        uploadState = 'uploading';
        updateRemoveButtonState();
        showUploadWarning();
        resetUploadStats();
        uploadProgress.classList.remove('hidden');
        uploadButton.disabled = true;
        setUploadSettingsDisabled(true);
        setDropZoneDisabled(true);
        progressText.textContent = 'Starting upload...';
        setProgress(progressFill, 0);

        // Encryption still to come is estimated from the files prepared so far
        let preparingSince = null;
        let preparingTimer = null;
        let preparedMs = 0;
        let preparedBytes = 0;
        try {
            const result = await SafeShareBundleUpload.uploadBundle({
                files: files,
                settings: {
                    expiresInHours: parseFloat(expirationHours.value),
                    maxDownloads: parseInt(maxDownloads.value) || 0,
                    password: password
                },
                e2e: { enabled: useE2E, hideFilename: hideFilename, pad: !serverConfigLoaded || !!serverConfig.anonymous_mode },
                serverConfig: serverConfig,
                maxFileSizeBytes: maxFileSizeBytes,
                prepare: (serverConfig.strip_metadata && window.SafeShareMetadata) ? stripMetadataForUpload : null,
                onProgress: (p) => {
                    // An older bundle-upload.js from a cache reports in another shape
                    if (p.fileCount === undefined) return;
                    const done = p.totalBytes > 0 ? p.loadedBytes / p.totalBytes : p.filesDone / p.fileCount;
                    setProgress(progressFill, done * 100);
                    if (p.stage === 'preparing') {
                        progressText.textContent = 'Encrypting...';
                        preparingSince = Date.now();
                        // Only after a while, so that small files don't make the speed flicker
                        preparingTimer = setTimeout(blankUploadSpeed, 1000);
                        return;
                    }
                    progressText.textContent = `Uploading: ${p.filesDone} of ${p.fileCount} files done`;
                    const resumed = preparingSince !== null;
                    if (resumed) {
                        clearTimeout(preparingTimer);
                        const pause = Date.now() - preparingSince;
                        preparingSince = null;
                        skipUploadStatsTime(pause);
                        preparedMs += pause;
                        preparedBytes += files[p.filesDone].size;
                    }
                    if (p.totalBytes > 0 && p.loadedBytes >= p.totalBytes) {
                        // Nothing left to send; the server may still be working
                        blankUploadStats();
                        return;
                    }
                    const extraSeconds = preparedBytes > 0
                        ? preparedMs / 1000 / preparedBytes * (p.totalBytes - preparedBytes)
                        : 0;
                    updateUploadStats(p.loadedBytes, p.totalBytes, extraSeconds);
                    // The pause may have blanked the speed, and the next sample is not due yet
                    if (resumed) showUploadStats(p.loadedBytes, p.totalBytes, extraSeconds);
                }
            });
            bundleUploading = false;
            showBundleResults(result, password !== '');
        } catch (error) {
            bundleUploading = false;
            let message = (error && error.metadataAbort) ? error.message
                : (knownErrorMessage(error && error.code) || (error && error.message) || 'Upload failed');
            if (error && error.code === 'PAYLOAD_TOO_LARGE') {
                message = 'A file is too large to upload encrypted.';
            }
            const which = error && error.file ? `${error.file}: ` : '';
            showToast(`No link was created. ${which}${message}`, 'error', 7000);
            resetProgress();
            if (selectedFiles.length > 1) showBundleSelection();
        } finally {
            clearTimeout(preparingTimer);
        }
    }

    // Show the one link of a bundle, its QR code and its files.
    function showBundleResults(result, passwordUsed) {
        const bundle = result.bundle;
        const isE2E = !!result.key;
        const link = SafeShareCrypto.buildBundleUrl(window.location.origin, bundle.bundle_code, result.key);
        const total = result.files.reduce((sum, f) => sum + f.size, 0);

        currentShareData = {
            claim_code: bundle.bundle_code,
            download_url: link,
            original_filename: `${result.files.length} files`,
            file_size: total,
            expires_at: bundle.expires_at,
            max_downloads: bundle.max_downloads,
            completed_downloads: 0
        };

        document.getElementById('e2eBadge')?.classList.toggle('hidden', !isE2E);
        document.getElementById('e2eWarning')?.classList.toggle('hidden', !isE2E);
        document.getElementById('claimCode').textContent = bundle.bundle_code;
        document.getElementById('downloadUrl').value = link;
        const fileNameElement = document.getElementById('fileName');
        fileNameElement.textContent = `${result.files.length} files`;
        fileNameElement.title = result.files.map((f) => f.name).join(', ');
        document.getElementById('fileSize').textContent = formatFileSize(total);
        document.getElementById('expiresAt').textContent = formatDate(bundle.expires_at);
        document.getElementById('maxDownloadsInfo').textContent = bundle.max_downloads
            ? `${bundle.max_downloads} per file` : 'Unlimited';
        document.getElementById('resultPasswordNote')?.classList.toggle('hidden', !passwordUsed);
        document.getElementById('resultDashboardLink')?.classList.toggle('hidden', !currentUser);

        const filesInfo = document.getElementById('bundleFilesInfo');
        filesInfo.innerHTML = '';
        result.files.forEach((f) => {
            const li = document.createElement('li');
            li.textContent = `${f.name} (${formatFileSize(f.size)})`;
            filesInfo.appendChild(li);
        });
        filesInfo.classList.remove('hidden');

        const qrcodeDiv = document.getElementById('qrcode');
        qrcodeDiv.innerHTML = '';
        if (typeof QRCode !== 'undefined') {
            try {
                new QRCode(qrcodeDiv, { text: link, width: 200, height: 200, colorDark: '#000000', colorLight: '#ffffff', correctLevel: QRCode.CorrectLevel.H });
            } catch (qrError) {
                qrcodeDiv.innerHTML = '<p class="qr-unavailable">QR code unavailable</p>';
            }
        } else {
            qrcodeDiv.innerHTML = '<p class="qr-unavailable">QR code unavailable (library not loaded)</p>';
        }

        uploadSection.classList.add('hidden');
        resultsSection.classList.remove('hidden');
        uploadState = 'idle';
        hideUploadWarning();
        showToast(`${result.files.length} files uploaded under one link`, 'success', 3000);

        sendUploadCompleteNotification(currentShareData);
    }

    // Why metadata couldn't be removed, by SafeShareMetadata error code
    function metadataFailureReason(err) {
        switch (err && err.code) {
            case 'UNSUPPORTED_BROWSER':
                return 'This browser can\'t remove metadata from Office files and PDFs. Use an up-to-date browser (Tor Browser, Firefox, Chrome or Safari)';
            case 'TOO_LARGE':
                return 'This file is too large (over 100 MB) to remove its metadata in the browser';
            case 'ENCRYPTED':
                return 'This file is password-protected or encrypted, which keeps its metadata from being removed';
            default:
                return 'Could not remove metadata from this file';
        }
    }

    // Strip metadata in the browser (JPEG, PNG and Office files). Ghost mode
    // fails closed; otherwise falls back to the original bytes with a warning.
    // Other types pass through with a one-time notice.
    async function stripMetadataForUpload(arrayBuffer) {
        let result;
        try {
            result = await SafeShareMetadata.stripMetadata(arrayBuffer);
        } catch (err) {
            const reason = metadataFailureReason(err);
            if (serverConfig.anonymous_mode) {
                const abort = new Error(reason + ', so the upload was stopped. Scrub the file first (for example with mat2) and try again.');
                abort.metadataAbort = true;
                throw abort;
            }
            showToast(reason + '; uploading it unchanged.', 'warning', 6000);
            return arrayBuffer;
        }
        if (result.incomplete && result.incomplete.length) {
            const parts = 'Metadata can\'t be removed from part of this file (' + result.incomplete.slice(0, 3).join(', ') +
                (result.incomplete.length > 3 ? ', ...' : '') + ')';
            if (serverConfig.anonymous_mode) {
                const abort = new Error(parts + ', so the upload was stopped. Remove it or scrub the file first (for example with mat2) and try again.');
                abort.metadataAbort = true;
                throw abort;
            }
            showToast(parts + '; the rest was cleaned.', 'warning', 8000);
        }
        if (!result.supported && !metadataNoticeShown) {
            metadataNoticeShown = true;
            showToast('Metadata in this file type (OpenDocument, video and others) cannot be removed in the browser. Scrub it first, for example with mat2.', 'warning', 8000);
        }
        if (result.orientation && result.orientation !== 1 && !orientationNoticeShown) {
            orientationNoticeShown = true;
            showToast('This photo is stored rotated. After its metadata is removed it may appear rotated; rotate it before uploading if that matters.', 'warning', 8000);
        }
        return result.data;
    }

    // Plain-language messages for server error codes that the raw server
    // message explains poorly. Returns null for codes without one.
    function knownErrorMessage(code) {
        if (code === 'RATE_LIMIT_EXCEEDED') {
            // Worded about the server, not "you": behind Tor every visitor
            // shares one budget.
            return 'This server has reached its upload limit for the hour, so the upload was stopped. Please try again later.';
        }
        if (code === 'CLIENT_ENCRYPTION_REQUIRED') {
            return 'This server only accepts files encrypted in your browser. Reload the page and try again, using a browser that supports encryption.';
        }
        if (code === 'METADATA_STRIP_FAILED') {
            return 'The server could not remove metadata from this file, so it was not stored. Scrub the metadata first (for example with mat2) and try again.';
        }
        return null;
    }

    // Show upload warning banner
    function showUploadWarning() {
        if (uploadWarningBanner) {
            uploadWarningBanner.classList.remove('hidden');
        }
    }

    // Hide upload warning banner
    function hideUploadWarning() {
        if (uploadWarningBanner) {
            uploadWarningBanner.classList.add('hidden');
        }
    }

    // Handle simple upload (existing logic for files below threshold)
    // encryptionKey: set if the file was encrypted in the browser
    async function handleSimpleUpload(fileToUpload, encryptionKey) {
        const file = fileToUpload || selectedFile;
        if (!file) return;

        const formData = new FormData();
        formData.append('file', file);

        const expiresIn = parseFloat(expirationHours.value);
        if (expiresIn >= 0) {
            // Send 0 for "never expire", or positive value for specific expiration
            formData.append('expires_in_hours', expiresIn);
        }

        const maxDl = parseInt(maxDownloads.value);
        if (maxDl && maxDl > 0) {
            formData.append('max_downloads', maxDl);
        }

        const password = document.getElementById('uploadPassword').value.trim();
        if (password) {
            formData.append('password', password);
        }

        if (encryptionKey) {
            formData.append('client_encrypted', 'true');
        }

        // Update upload state
        uploadState = 'uploading';
        updateRemoveButtonState();
        showUploadWarning();

        // Show progress
        resetUploadStats();
        uploadProgress.classList.remove('hidden');
        uploadButton.disabled = true;
        setUploadSettingsDisabled(true);
        setDropZoneDisabled(true);

        try {
            const xhr = new XMLHttpRequest();
            currentUploadXhr = xhr; // Store for cancellation

            // Progress event
            xhr.upload.addEventListener('progress', (e) => {
                if (e.lengthComputable) {
                    const percent = (e.loaded / e.total) * 100;
                    setProgress(progressFill, percent);
                    updateUploadStats(e.loaded, e.total);
                    if (percent >= 100) {
                        // ADR-015: the body is fully sent, but the server still
                        // has to scan, encrypt, and store the file before it
                        // responds — say so instead of sitting at "100%" with
                        // no explanation for what can be several more seconds.
                        progressText.textContent = serverConfig.malware_scan_enabled
                            ? 'Scanning for malware...'
                            : 'Finishing upload...';
                    } else {
                        progressText.textContent = `Uploading... ${Math.round(percent)}%`;
                    }
                }
            });

            // Load event
            xhr.addEventListener('load', () => {
                let reply;
                try {
                    reply = JSON.parse(xhr.responseText);
                    if (!reply) throw new Error('empty reply');
                } catch (e) {
                    // Not from SafeShare itself, such as a proxy's error page
                    showToast('Upload failed. Please try again.', 'error', 4000);
                    resetProgress();
                    return;
                }
                if (xhr.status === 201) {
                    showResults(reply, encryptionKey);
                } else {
                    const error = reply;
                    // Show user-friendly error message
                    let errorMsg = error.error || 'Upload failed';
                    // ADR-015 error codes get a clearer, purpose-specific message.
                    if (error.code === 'BLOCKED_EXTENSION') {
                        showToast(`Security Alert: ${error.error}. Blocked file types include executables and scripts.`, 'error', 5000);
                    } else if (error.code === 'MALWARE_DETECTED') {
                        showToast(`Upload rejected: ${error.error}`, 'error', 6000);
                    } else if (error.code === 'SCAN_UNAVAILABLE') {
                        showToast('Malware scanning is temporarily unavailable. Please try again shortly.', 'error', 5000);
                    } else if (knownErrorMessage(error.code)) {
                        showToast(knownErrorMessage(error.code), 'error', 7000);
                    } else if (error.code === 'UNSCANNABLE_UPLOAD') {
                        showToast('This file cannot be scanned for malware (end-to-end encrypted or too large) and this server requires all uploads to be scanned.', 'error', 6000);
                    } else {
                        showToast(errorMsg, 'error', 4000);
                    }
                    resetProgress();
                }
            });

            // Error event
            xhr.addEventListener('error', () => {
                showToast('Upload failed. Please try again.', 'error', 4000);
                resetProgress();
            });

            // Abort event
            xhr.addEventListener('abort', () => {
                console.log('Upload cancelled by user');
                resetProgress();
            });

            xhr.open('POST', '/api/upload');
            if (encryptionKey) xhr.setRequestHeader('X-SafeShare-Client-Encrypted', 'true');
            const ended = new Promise((resolve) => xhr.addEventListener('loadend', resolve));
            xhr.send(formData);
            await ended;

        } catch (error) {
            showToast('Upload failed: ' + error.message, 'error', 4000);
            resetProgress();
        }
    }

    // Handle chunked upload for large files
    async function handleChunkedUpload(fileToUpload, encryptionKey) {
        const file = fileToUpload || selectedFile;
        if (!file) return;

        // Get upload parameters
        const expiresIn = parseFloat(expirationHours.value);
        const maxDl = parseInt(maxDownloads.value) || 0;
        const password = document.getElementById('uploadPassword').value.trim();

        // Update upload state
        uploadState = 'uploading';
        updateRemoveButtonState();
        showUploadWarning();

        // Show progress
        resetUploadStats();
        uploadProgress.classList.remove('hidden');
        uploadButton.disabled = true;
        setUploadSettingsDisabled(true);
        setDropZoneDisabled(true);
        progressText.textContent = 'Preparing to upload...';

        // Once this upload has failed or been cancelled the page is ready for the
        // next one, but chunks already on their way can keep this one going. From
        // then on it must leave the page alone.
        let uploader = null;
        const isCurrent = () => currentChunkedUploader === uploader;
        const onEvent = (event, handler) => uploader.on(event, (data) => {
            if (isCurrent()) handler(data);
        });

        try {
            // Create uploader instance
            uploader = new ChunkedUploader(file, {
                expiresInHours: (expiresIn >= 0) ? expiresIn : 24, // Support 0 for "never expire"
                maxDownloads: maxDl,
                password: password,
                clientEncrypted: !!encryptionKey,
                persistState: !serverConfig.anonymous_mode // Ghost mode: no resume state on this device
            });
            currentChunkedUploader = uploader; // Store for cancellation

            // Register progress event
            onEvent('progress', (data) => {
                const percent = data.percentage;
                setProgress(progressFill, percent);

                // Show user-friendly progress (no technical chunk details)
                const uploaded = formatFileSize(data.uploadedBytes);
                const total = formatFileSize(data.totalBytes);

                progressText.textContent = `Uploading... ${Math.round(percent)}% • ${uploaded} / ${total}`;
                updateUploadStats(data.uploadedBytes, data.totalBytes);
            });

            // Register error event
            onEvent('error', (data) => {
                console.error('Chunked upload error:', data);

                // ADR-015: a machine-readable error_code from the assembly
                // worker gets a clear, purpose-specific message ahead of the
                // generic fallbacks below.
                let errorMessage;
                if (data.code === 'MALWARE_DETECTED') {
                    // Server message already reads "Upload rejected: malware detected (…)"
                    errorMessage = data.error;
                } else if (data.code === 'SCAN_UNAVAILABLE') {
                    errorMessage = 'Malware scanning is temporarily unavailable. Please try again shortly.';
                } else if (knownErrorMessage(data.code)) {
                    errorMessage = knownErrorMessage(data.code);
                } else if (data.error && data.error.includes('Failed to fetch')) {
                    // Detect file change errors (ERR_UPLOAD_FILE_CHANGED)
                    errorMessage = 'The file changed while uploading. Please ensure the file isn\'t being modified and try again.';
                } else {
                    errorMessage = `Upload failed at ${data.stage}: ${data.error}`;
                }

                // Explanations get long enough on screen to be read.
                showToast(errorMessage, 'error', knownErrorMessage(data.code) ? 7000 : 4000);
                resetProgress();
                // Stop the chunks still on their way. After the reset, so that
                // the 'cancelled' event is no longer this page's concern.
                uploader.abort();
            });

            // Register complete event
            onEvent('complete', (data) => {
                console.log('Chunked upload complete:', data);
                showResults(data, encryptionKey);
            });

            // Register cancelled event
            onEvent('cancelled', (data) => {
                console.log('Chunked upload cancelled:', data);
                showToast('Upload cancelled', 'info', 3000);
                resetProgress();
            });

            // Register assembling event (when file assembly starts)
            onEvent('assembling', (data) => {
                console.log('File assembly started:', data);
                // ADR-015: assembly now includes a synchronous malware scan
                // before the file is stored.
                progressText.textContent = serverConfig.malware_scan_enabled
                    ? 'Processing and scanning file... This may take a moment for large files.'
                    : 'Assembling file... This may take a moment for large files.';
                // Keep progress bar at 100% (chunks are uploaded)
                setProgress(progressFill, 100);
            });

            // Register assembling progress event (polling updates)
            onEvent('assembling_progress', (data) => {
                console.log('Assembly progress:', data);
                // Update UI with polling status
                const verb = serverConfig.malware_scan_enabled ? 'Processing and scanning' : 'Assembling file';
                const elapsed = Math.round((data.attempts * 2) / 60); // Rough estimate in minutes
                if (elapsed > 0) {
                    progressText.textContent = `${verb}... (~${elapsed} min elapsed)`;
                } else {
                    progressText.textContent = `${verb}... Please wait.`;
                }
            });

            // Execute upload flow
            console.log('Initializing chunked upload...');
            await uploader.init();

            progressText.textContent = 'Starting upload...';
            await uploader.uploadAllChunks();

            progressText.textContent = 'Completing upload...';
            const result = await uploader.complete();

            console.log('Chunked upload successful:', result);

        } catch (error) {
            // The 'error' and 'cancelled' events have already reset the page
            if (!isCurrent()) return;

            // Don't show error toast (or log an error) for user-initiated
            // cancellation, or for a failure the uploader's 'error' event
            // already reported (it's marked error.reported).
            if (error.message !== 'Upload cancelled' && !error.reported) {
                console.error('Chunked upload error:', error);
                // Detect file change errors (ERR_UPLOAD_FILE_CHANGED)
                let errorMessage;
                if (error.message && error.message.includes('Failed to fetch')) {
                    errorMessage = 'The file changed while uploading. Please ensure the file isn\'t being modified and try again.';
                } else {
                    errorMessage = error.message;
                }

                showToast(`Upload failed: ${errorMessage}`, 'error', 4000);
            }
            resetProgress();
        }
    }

    // Show results. encryptionKey: this upload's own key, if it was encrypted
    function showResults(data, encryptionKey) {
        try {
            // If E2E encrypted, construct URL with key fragment
            let displayUrl = data.download_url;
            const isE2E = !!encryptionKey;
            if (isE2E) {
                const baseUrl = window.location.origin;
                displayUrl = SafeShareCrypto.buildEncryptedUrl(baseUrl, data.claim_code, encryptionKey);
            }

            // Store data for sharing (override download_url and filename if E2E)
            currentShareData = Object.assign({}, data);
            if (isE2E) {
                currentShareData.download_url = displayUrl;
                if (selectedFile) {
                    currentShareData.original_filename = selectedFile.name;
                    currentShareData.file_size = selectedFile.size; // real size, not the padded stored size
                }
            }

            // Show/hide E2E badge and warning
            const e2eBadge = document.getElementById('e2eBadge');
            const e2eWarning = document.getElementById('e2eWarning');
            if (e2eBadge) e2eBadge.classList.toggle('hidden', !isE2E);
            if (e2eWarning) e2eWarning.classList.toggle('hidden', !isE2E);

            document.getElementById('bundleFilesInfo')?.classList.add('hidden');

            // Populate results
            document.getElementById('claimCode').textContent = data.claim_code;
            document.getElementById('downloadUrl').value = displayUrl;
            const fileNameElement = document.getElementById('fileName');
            // For E2E uploads we always know the real name locally — prefer it so the
            // result panel shows the original name even when the server stored 'encrypted.bin'.
            const displayFilename = isE2E && selectedFile ? selectedFile.name : data.original_filename;
            fileNameElement.textContent = displayFilename;
            fileNameElement.title = displayFilename; // Show full name on hover
            // For E2E uploads show the real size; data.file_size is the stored (possibly padded) size
            document.getElementById('fileSize').textContent = formatFileSize(isE2E && selectedFile ? selectedFile.size : data.file_size);
            document.getElementById('expiresAt').textContent = formatDate(data.expires_at);
            // Display downloads in "X / Y" format to match Pickup/Dashboard pages
            const downloadsText = data.max_downloads
                ? `${data.completed_downloads} / ${data.max_downloads}`
                : `${data.completed_downloads} / Unlimited`;
            document.getElementById('maxDownloadsInfo').textContent = downloadsText;

            // The upload password is never stored, so say so while it's on screen
            const passwordInput = document.getElementById('uploadPassword');
            const passwordUsed = !!(passwordInput && passwordInput.value.trim());
            document.getElementById('resultPasswordNote')?.classList.toggle('hidden', !passwordUsed);

            // Signed-in users find every upload in My Uploads; anonymous uploads go
            // in this device's recent list (not E2E: the code alone can't decrypt)
            document.getElementById('resultDashboardLink')?.classList.toggle('hidden', !currentUser);
            if (!currentUser && !isE2E && !serverConfig.anonymous_mode) {
                ChunkedUploader.saveRecentUpload(data);
                renderRecentUploads();
            }

            // Generate QR code (optional - if library loaded)
            const qrcodeDiv = document.getElementById('qrcode');
            qrcodeDiv.innerHTML = ''; // Clear previous

            if (typeof QRCode !== 'undefined') {
                try {
                    new QRCode(qrcodeDiv, {
                        text: displayUrl,
                        width: 200,
                        height: 200,
                        colorDark: '#000000',
                        colorLight: '#ffffff',
                        correctLevel: QRCode.CorrectLevel.H
                    });
                } catch (qrError) {
                    console.error('QR Code generation failed:', qrError);
                    qrcodeDiv.innerHTML = '<p class="qr-unavailable">QR code unavailable</p>';
                }
            } else {
                console.warn('QRCode library not loaded');
                qrcodeDiv.innerHTML = '<p class="qr-unavailable">QR code unavailable (library not loaded)</p>';
            }

            // Hide upload section, show results
            uploadSection.classList.add('hidden');
            resultsSection.classList.remove('hidden');

            // Reset upload state to prevent beforeunload warning
            uploadState = 'idle';

            // Hide upload warning banner
            hideUploadWarning();

            // Show success toast
            showToast('File uploaded successfully', 'success', 3000);

            // Send browser notification (after E2E overrides so it shows real filename)
            sendUploadCompleteNotification(currentShareData);
        } catch (error) {
            console.error('Error showing results:', error);
            showToast('Upload successful but error displaying results', 'warning', 4000);
            // Hide warning banner even if there's an error displaying results
            hideUploadWarning();
        }
    }

    // Clear selected file
    function clearSelectedFile() {
        selectedFile = null;
        selectedFiles = [];
        hideBundleSelection();
        fileInput.value = '';
        uploadButton.disabled = true;
        uploadState = 'idle';
        filePreparationState = 'idle';
        updateRemoveButtonState();
        resetDropZoneDisplay();
    }

    // Handle remove file or cancel upload based on current state
    function handleRemoveOrCancel() {
        if (uploadState === 'uploading') {
            // Cancel the upload
            cancelUpload();
        } else {
            // Remove the selected file
            clearSelectedFile();
        }
    }

    // Cancel current upload (simple or chunked)
    function cancelUpload() {
        if (currentUploadXhr) {
            // Cancel simple upload
            currentUploadXhr.abort();
            currentUploadXhr = null;
        } else if (currentChunkedUploader) {
            // Cancel chunked upload
            currentChunkedUploader.abort();
            currentChunkedUploader = null;
        }
        // resetProgress() will be called by the abort/cancelled event handlers
    }

    // Update remove button state based on upload state
    function updateRemoveButtonState() {
        if (bundleUploading) {
            // A bundle upload can't be cancelled midway from here; on failure
            // the draft is deleted anyway.
            removeFileButton.classList.add('hidden');
        } else if (selectedFiles.length > 1) {
            removeFileButton.textContent = 'Remove Files';
            removeFileButton.classList.add('btn-remove-file');
            removeFileButton.classList.remove('btn-cancel');
            removeFileButton.classList.remove('hidden');
        } else if (uploadState === 'uploading') {
            // Show as cancel button
            removeFileButton.textContent = 'Cancel Upload';
            removeFileButton.classList.remove('btn-remove-file');
            removeFileButton.classList.add('btn-cancel');
            removeFileButton.classList.remove('hidden');
        } else if (selectedFile) {
            // Show as remove button
            removeFileButton.textContent = 'Remove File';
            removeFileButton.classList.add('btn-remove-file');
            removeFileButton.classList.remove('btn-cancel');
            removeFileButton.classList.remove('hidden');
        } else {
            // Hide button
            removeFileButton.classList.add('hidden');
        }
    }

    // Disable/enable upload settings during upload
    function setUploadSettingsDisabled(disabled) {
        const uploadSettingsToggle = document.getElementById('uploadSettingsToggle');
        const uploadSettingsContent = document.getElementById('uploadSettingsContent');

        if (uploadSettingsToggle) {
            if (disabled) {
                uploadSettingsToggle.classList.add('disabled');
                uploadSettingsToggle.setAttribute('aria-disabled', 'true');
            } else {
                uploadSettingsToggle.classList.remove('disabled');
                uploadSettingsToggle.setAttribute('aria-disabled', 'false');
            }
        }

        if (uploadSettingsContent) {
            // Disable all form inputs
            uploadSettingsContent.querySelectorAll('input').forEach(input => {
                // The E2E toggle stays locked when the server requires encryption
                const locked = input.id === 'e2eEncryptionToggle' && serverConfig.client_encryption_required;
                input.disabled = disabled || !!locked;
            });

            // Disable all buttons (quick select and password toggles)
            uploadSettingsContent.querySelectorAll('button').forEach(button => {
                button.disabled = disabled;
            });
        }
    }

    // Disable/enable drop zone, and every other way to change the files, during upload
    function setDropZoneDisabled(disabled) {
        selectionLocked = disabled;
        const list = document.getElementById('bundleFileList');
        if (list) {
            list.querySelectorAll('.bundle-file-remove').forEach((button) => { button.disabled = disabled; });
            // With its buttons off, a long list needs the focus itself to scroll by keyboard
            if (disabled) list.setAttribute('tabindex', '0');
            else list.removeAttribute('tabindex');
        }

        if (dropZone) {
            if (disabled) {
                dropZone.classList.add('disabled');
            } else {
                dropZone.classList.remove('disabled');
            }
        }

        if (fileInput) {
            fileInput.disabled = disabled;
        }

        // Keep the keyboard route in step with the zone
        const browseBtn = document.getElementById('browseButton');
        if (browseBtn) browseBtn.disabled = disabled;
    }

    // Reset form
    function resetForm() {
        clearSelectedFile();
        expirationHours.value = 24;
        maxDownloads.value = '';
        document.getElementById('uploadPassword').value = '';
        const e2eToggle = document.getElementById('e2eEncryptionToggle');
        if (e2eToggle && !serverConfig.client_encryption_required) e2eToggle.checked = false;
        const hideToggle = document.getElementById('e2eHideFilenameToggle');
        if (hideToggle) hideToggle.checked = false;
        applyE2EDefaults(); // Re-assert forced / Ghost defaults after the reset

        resetProgress();

        resultsSection.classList.add('hidden');
        uploadSection.classList.remove('hidden');
    }

    // Upload speed/ETA tracking (exponential moving average over progress events)
    let uploadStatsState = null;

    // extraSeconds: time still needed besides sending, added to the time left
    function updateUploadStats(loadedBytes, totalBytes, extraSeconds = 0) {
        if (!uploadSpeedEl || !uploadETAEl) return;
        const now = Date.now();
        if (!uploadStatsState) {
            uploadStatsState = { lastTime: now, lastLoaded: loadedBytes, speed: 0 };
            return;
        }
        const elapsed = (now - uploadStatsState.lastTime) / 1000;
        if (elapsed < 0.5) return;

        const instantSpeed = (loadedBytes - uploadStatsState.lastLoaded) / elapsed;
        uploadStatsState.lastTime = now;
        uploadStatsState.lastLoaded = loadedBytes;

        // Progress can move backwards on connection resets/retries; skip those samples
        if (instantSpeed < 0) return;

        uploadStatsState.speed = uploadStatsState.speed > 0
            ? uploadStatsState.speed * 0.7 + instantSpeed * 0.3
            : instantSpeed;

        showUploadStats(loadedBytes, totalBytes, extraSeconds);
    }

    function showUploadStats(loadedBytes, totalBytes, extraSeconds) {
        if (!uploadSpeedEl || !uploadETAEl || !(uploadStatsState?.speed > 0)) return;
        // Rounded: formatFileSize has no unit for a fraction of a byte
        uploadSpeedEl.textContent = `${formatFileSize(Math.round(uploadStatsState.speed))}/s`;
        const remainingSeconds = (totalBytes - loadedBytes) / uploadStatsState.speed + extraSeconds;
        uploadETAEl.textContent = `${formatTimeRemaining(remainingSeconds)} remaining`;
    }

    function blankUploadSpeed() {
        if (uploadSpeedEl) uploadSpeedEl.textContent = '';
    }

    function blankUploadStats() {
        blankUploadSpeed();
        if (uploadETAEl) uploadETAEl.textContent = '';
    }

    // Leaves a pause in sending, such as encrypting the next file, out of the speed
    function skipUploadStatsTime(ms) {
        if (uploadStatsState) uploadStatsState.lastTime += ms;
    }

    function resetUploadStats() {
        uploadStatsState = null;
        blankUploadStats();
    }

    function resetProgress() {
        uploadProgress.classList.add('hidden');
        setProgress(progressFill, 0);
        progressText.textContent = 'Uploading...';
        resetUploadStats();
        uploadButton.disabled = uploadBlocked;
        setUploadSettingsDisabled(false);
        setDropZoneDisabled(false);

        // Reset upload state
        uploadState = 'idle';
        currentUploadXhr = null;
        currentChunkedUploader = null;
        updateRemoveButtonState();
        hideUploadWarning();
    }

    // Toggle theme
    function toggleTheme() {
        const currentTheme = document.documentElement.getAttribute('data-theme');
        const newTheme = currentTheme === 'dark' ? 'light' : 'dark';

        document.documentElement.setAttribute('data-theme', newTheme);
        try { localStorage.setItem('theme', newTheme); } catch (e) { /* storage blocked */ }
        updateThemeIcon(newTheme);
    }

    // Copy text to clipboard with toast notification
    async function copyToClipboard(text, successMessage = 'Copied to clipboard') {
        try {
            await navigator.clipboard.writeText(text);
            showToast(successMessage, 'success', 3000);
            return true;
        } catch (error) {
            // Fallback for older browsers
            const textarea = document.createElement('textarea');
            textarea.value = text;
            textarea.style.position = 'fixed';
            textarea.style.opacity = '0';
            document.body.appendChild(textarea);
            textarea.select();

            try {
                const success = document.execCommand('copy');
                document.body.removeChild(textarea);

                if (success) {
                    showToast(successMessage, 'success', 3000);
                    return true;
                } else {
                    showToast('Failed to copy to clipboard', 'error', 3000);
                    return false;
                }
            } catch (fallbackError) {
                document.body.removeChild(textarea);
                showToast('Failed to copy to clipboard', 'error', 3000);
                return false;
            }
        }
    }

    // Handle copy to clipboard
    async function handleCopy(e) {
        const copyId = e.currentTarget.dataset.copy;
        const element = document.getElementById(copyId);

        // Defensive null check: element might not exist if results section is hidden/cleared
        if (!element) {
            console.error(`Copy failed: Element with ID '${copyId}' not found in DOM`);
            return;
        }

        // Additional defensive check: ensure element has text content or value
        const text = element.tagName === 'INPUT' ? element.value : element.textContent;
        if (!text || text.trim() === '') {
            console.error(`Copy failed: Element with ID '${copyId}' has no text content`);
            showToast('Nothing to copy', 'error', 3000);
            return;
        }

        // Context-specific toast messages
        let successMessage = 'Copied to clipboard';
        if (copyId === 'claimCode') {
            successMessage = 'Claim code copied!';
        } else if (copyId === 'downloadUrl') {
            successMessage = 'Download link copied to clipboard';
        }

        const success = await copyToClipboard(text, successMessage);

        if (success) {
            // Visual feedback on button
            const btn = e.currentTarget;
            // Keep the icon from before the first click, so a second click
            // within the 2s window doesn't capture the checkmark as "original"
            if (!btn.dataset.originalHtml) btn.dataset.originalHtml = btn.innerHTML;
            clearTimeout(btn._copiedTimer);
            btn.innerHTML = '<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><polyline points="20 6 9 17 4 12"></polyline></svg>';
            btn.classList.add('copied');

            btn._copiedTimer = setTimeout(() => {
                btn.innerHTML = btn.dataset.originalHtml;
                delete btn.dataset.originalHtml;
                btn.classList.remove('copied');
            }, 2000);

        }
    }

    // ========== Share Functions ==========

    // Handle share button click
    async function handleShareClick() {
        if (!currentShareData) {
            showToast('No file data available to share', 'error', 3000);
            return;
        }

        // Check if Web Share API is supported
        if (navigator.share) {
            try {
                const shareText = generateShareMessage(currentShareData);
                await navigator.share({
                    title: `File shared: ${currentShareData.original_filename}`,
                    text: shareText,
                    url: currentShareData.download_url
                });
                // User completed share (or cancelled, which is fine)
                // Don't show toast on cancellation as it's expected behavior
            } catch (error) {
                // Only show error if it's not a user cancellation
                if (error.name !== 'AbortError') {
                    console.error('Share error:', error);
                    // Fallback to modal
                    showShareModal();
                }
            }
        } else {
            // Web Share API not supported, show modal
            showShareModal();
        }
    }

    // Show share modal
    function showShareModal() {
        if (shareModal) {
            shareModal.classList.remove('hidden');
        }
    }

    // Close share modal
    function closeShareModal() {
        if (shareModal) {
            shareModal.classList.add('hidden');
        }
    }

    // Handle download QR code
    function handleDownloadQR() {
        try {
            const qrcodeDiv = document.getElementById('qrcode');
            const canvas = qrcodeDiv.querySelector('canvas');

            if (!canvas) {
                showToast('QR code not available', 'error', 3000);
                return;
            }

            // Convert canvas to blob and download
            canvas.toBlob((blob) => {
                const url = URL.createObjectURL(blob);
                const link = document.createElement('a');
                const filename = currentShareData
                    ? `safeshare-${currentShareData.claim_code}.png`
                    : 'safeshare-qr.png';

                link.download = filename;
                link.href = url;
                document.body.appendChild(link);
                link.click();
                document.body.removeChild(link);
                URL.revokeObjectURL(url);

                showToast('QR code downloaded!', 'success', 3000);
            }, 'image/png');
        } catch (error) {
            console.error('QR download error:', error);
            showToast('Failed to download QR code', 'error', 3000);
        }
    }

    // Handle share via email
    function handleShareViaEmail() {
        if (!currentShareData) {
            showToast('No file data available to share', 'error', 3000);
            return;
        }

        const subject = encodeURIComponent(`File shared: ${currentShareData.original_filename}`);
        const body = encodeURIComponent(generateEmailBody(currentShareData));
        const mailtoUrl = `mailto:?subject=${subject}&body=${body}`;

        // Open email client
        window.location.href = mailtoUrl;

        // Close modal and show feedback
        closeShareModal();
        showToast('Opening email client...', 'info', 2000);
    }

    // Handle copy link
    async function handleShareCopyLink() {
        if (!currentShareData) {
            showToast('No file data available to share', 'error', 3000);
            return;
        }

        const success = await copyToClipboard(currentShareData.download_url, 'Download link copied!');
        if (success) {
            closeShareModal();
        }
    }

    // Handle copy details
    async function handleShareCopyDetails() {
        if (!currentShareData) {
            showToast('No file data available to share', 'error', 3000);
            return;
        }

        const message = generateShareMessage(currentShareData);
        const success = await copyToClipboard(message, 'File details copied!');
        if (success) {
            closeShareModal();
        }
    }

    // Generate share message
    function generateShareMessage(data) {
        const expiresDate = new Date(data.expires_at);
        const formattedExpires = expiresDate.toLocaleString('en-US', {
            month: 'long',
            day: 'numeric',
            year: 'numeric',
            hour: 'numeric',
            minute: '2-digit',
            hour12: true
        });

        let message = `Hi! I've shared a file with you via SafeShare.\n\n`;
        message += `File: ${data.original_filename}\n`;
        message += `Size: ${formatFileSize(data.file_size)}\n`;
        message += `Expires: ${formattedExpires}\n\n`;
        message += `Download link:\n${data.download_url}\n\n`;
        message += `Alternatively, you can go to ${window.location.origin} and enter this claim code: ${data.claim_code}\n\n`;

        if (data.max_downloads) {
            message += `Note: This link can be used ${data.max_downloads} time(s).\n`;
        }

        message += `This file will be automatically deleted after expiration.`;

        return message;
    }

    // Generate email body
    function generateEmailBody(data) {
        const expiresDate = new Date(data.expires_at);
        const formattedExpires = expiresDate.toLocaleString('en-US', {
            month: 'long',
            day: 'numeric',
            year: 'numeric',
            hour: 'numeric',
            minute: '2-digit',
            hour12: true
        });

        let body = `Hi,\n\n`;
        body += `I've shared a file with you using SafeShare:\n\n`;
        body += `File: ${data.original_filename}\n`;
        body += `Size: ${formatFileSize(data.file_size)}\n`;
        body += `Expires: ${formattedExpires}\n\n`;
        body += `Download link:\n${data.download_url}\n\n`;
        body += `Alternatively, you can go to ${window.location.origin} and enter this claim code:\n${data.claim_code}\n\n`;

        if (data.max_downloads) {
            body += `Note: This file can be downloaded ${data.max_downloads} time(s).\n\n`;
        }

        body += `This file will be automatically deleted after expiration.\n\n`;
        body += `SafeShare is a secure temporary file sharing service with automatic expiration.`;

        return body;
    }

    // ========== End Share Functions ==========

    // Format file size
    function formatFileSize(bytes) {
        if (bytes === 0) return '0 Bytes';
        if (bytes === 1) return '1 Byte';

        const k = 1024;
        const sizes = ['Bytes', 'KB', 'MB', 'GB'];
        const i = Math.floor(Math.log(bytes) / Math.log(k));

        return Math.round((bytes / Math.pow(k, i)) * 100) / 100 + ' ' + sizes[i];
    }

    // Format time remaining (seconds to human-readable)
    function formatTimeRemaining(seconds) {
        if (seconds == null || seconds < 0 || !isFinite(seconds)) {
            return 'calculating...';
        }

        if (seconds < 60) {
            return `${Math.round(seconds)} sec`;
        } else if (seconds < 3600) {
            const minutes = Math.floor(seconds / 60);
            return `${minutes} min`;
        } else {
            const hours = Math.floor(seconds / 3600);
            const minutes = Math.floor((seconds % 3600) / 60);
            return minutes > 0 ? `${hours}h ${minutes}m` : `${hours}h`;
        }
    }

    // Format date
    function formatDate(dateString) {
        const date = new Date(dateString);
        const now = new Date();
        const diff = date - now;

        // Check if expiration is far in the future (>90 years = "never expire")
        const ninetyYearsInMs = 90 * 365 * 24 * 60 * 60 * 1000;
        if (diff > ninetyYearsInMs) {
            return 'Never';
        }

        // Show relative time if within 7 days
        if (diff > 0 && diff < 7 * 24 * 60 * 60 * 1000) {
            const hours = Math.floor(diff / (1000 * 60 * 60));
            const minutes = Math.floor((diff % (1000 * 60 * 60)) / (1000 * 60));

            if (hours > 24) {
                const days = Math.floor(hours / 24);
                return `in ${days} day${days > 1 ? 's' : ''}`;
            } else if (hours > 0) {
                return `in ${hours} hour${hours > 1 ? 's' : ''} ${minutes} min`;
            } else {
                return `in ${minutes} minute${minutes > 1 ? 's' : ''}`;
            }
        }

        // Otherwise show full date
        return date.toLocaleString();
    }

    // ===== TAB SWITCHING =====

    // Handle tab switching
    function handleTabSwitch(e) {
        const targetTab = e.target.dataset.tab;

        // Check if user is trying to access Dropoff tab without authentication
        // Only enforce if server requires authentication for uploads
        if (targetTab === 'dropoff' && serverConfig.require_auth_for_upload && !currentUser) {
            // Redirect to login page
            window.location.href = '/login';
            return;
        }

        // Update tab buttons
        document.querySelectorAll('.tab-button').forEach(btn => {
            btn.classList.remove('active');
            if (btn.dataset.tab) {
                btn.setAttribute('aria-selected', 'false');
                btn.setAttribute('tabindex', '-1');
            }
        });
        e.target.classList.add('active');
        e.target.setAttribute('aria-selected', 'true');
        e.target.setAttribute('tabindex', '0');

        // Update tab content
        document.querySelectorAll('.tab-content').forEach(content => {
            content.classList.remove('active');
        });
        document.getElementById(targetTab + 'Tab').classList.add('active');
    }

    // ===== PICKUP TAB HANDLERS =====

    // Handle retrieve file info
    async function handleRetrieve() {
        const claimCode = claimCodeInput.value.trim();

        if (!claimCode) {
            showToast('Please enter a claim code', 'warning', 3000);
            return;
        }

        // Disable button during request
        retrieveButton.disabled = true;
        retrieveButton.textContent = 'Retrieving...';

        try {
            const response = await fetch(`/api/claim/${encodeURIComponent(claimCode)}/info`);

            if (!response.ok) {
                const error = await response.json();
                showToast(`Error: ${error.error || 'File not found or expired'}`, 'error', 4000);
                retrieveButton.disabled = false;
                retrieveButton.textContent = 'Retrieve File';
                return;
            }

            const data = await response.json();
            currentFileInfo = data;
            displayFileInfo(data);

        } catch (error) {
            showToast('Failed to retrieve file info: ' + error.message, 'error', 4000);
            retrieveButton.disabled = false;
            retrieveButton.textContent = 'Retrieve File';
        }
    }

    // Display file info
    function displayFileInfo(data) {
        // Populate file details
        document.getElementById('pickupFileName').textContent = data.original_filename;
        document.getElementById('pickupFileSize').textContent = formatFileSize(data.file_size);
        document.getElementById('pickupMimeType').textContent = data.mime_type;
        document.getElementById('pickupExpiresAt').textContent = formatDate(data.expires_at);

        // Downloads info
        const downloadsText = data.max_downloads
            ? `${data.completed_downloads} / ${data.max_downloads}`
            : `${data.completed_downloads} / Unlimited`;
        document.getElementById('pickupDownloads').textContent = downloadsText;

        // SHA256 hash display with copy functionality
        const sha256Element = document.getElementById('pickupSHA256');
        const copySHA256Btn = document.getElementById('copySHA256Btn');
        const sha256DetailRow = sha256Element.closest('.detail-sha256');
        
        if (data.sha256_hash) {
            sha256Element.textContent = data.sha256_hash;
            sha256Element.title = data.sha256_hash; // Show full hash on hover
            sha256DetailRow.classList.remove('hidden');
            
            // Setup copy button (remove old listeners by cloning)
            const newCopyBtn = copySHA256Btn.cloneNode(true);
            copySHA256Btn.parentNode.replaceChild(newCopyBtn, copySHA256Btn);
            
            newCopyBtn.addEventListener('click', async function() {
                try {
                    // Modern clipboard API with fallback for HTTP contexts
                    if (navigator.clipboard && window.isSecureContext) {
                        await navigator.clipboard.writeText(data.sha256_hash);
                    } else {
                        // Fallback for HTTP contexts
                        const textArea = document.createElement('textarea');
                        textArea.value = data.sha256_hash;
                        textArea.style.position = 'fixed';
                        textArea.style.left = '-999999px';
                        document.body.appendChild(textArea);
                        textArea.select();
                        try {
                            document.execCommand('copy');
                        } finally {
                            document.body.removeChild(textArea);
                        }
                    }
                    
                    // Visual feedback
                    const originalHTML = this.innerHTML;
                    this.innerHTML = '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><polyline points="20 6 9 17 4 12"></polyline></svg>';
                    this.classList.add('copied');
                    
                    setTimeout(() => {
                        this.innerHTML = originalHTML;
                        this.classList.remove('copied');
                    }, 2000);
                } catch (err) {
                    console.error('Failed to copy SHA256:', err);
                    alert('Failed to copy to clipboard. Please copy manually.');
                }
            });
        } else {
            sha256Element.textContent = 'Not available';
            sha256DetailRow.classList.add('hidden');
        }

        // Show/hide warning if download limit reached
        if (data.download_limit_reached) {
            limitWarning.classList.remove('hidden');
            downloadButton.disabled = true;
        } else {
            limitWarning.classList.add('hidden');
            downloadButton.disabled = false;
        }

        // Show/hide password prompt if password is required
        if (data.password_required) {
            passwordPrompt.classList.remove('hidden');
        } else {
            passwordPrompt.classList.add('hidden');
        }

        // Detect E2E encrypted file and show key prompt
        if (e2eKeyPrompt) {
            if (isE2EEncryptedFile(data)) {
                e2eKeyPrompt.classList.remove('hidden');
                if (e2eKeyInput) e2eKeyInput.value = '';
            } else {
                e2eKeyPrompt.classList.add('hidden');
            }
        }

        // Check for resumable download
        // Show file info section
        fileInfoSection.classList.remove('hidden');
        retrieveButton.disabled = false;
        retrieveButton.textContent = 'Retrieve File';
    }

    // Handle download
    async function handleDownload() {
        if (!currentFileInfo) return;

        // If E2E encrypted, require key before downloading
        if (isE2EEncryptedFile(currentFileInfo)) {
            const keyValue = e2eKeyInput ? e2eKeyInput.value.trim() : '';
            if (keyValue) {
                const encryptionKey = extractE2EKeyFromInput(keyValue);
                if (encryptionKey) {
                    handleEncryptedDownload({ claimCode: claimCodeInput.value.trim(), encryptionKey: encryptionKey });
                    return;
                } else {
                    showToast('Invalid encryption key format. Please paste the full share link or key.', 'warning', 4000);
                    return;
                }
            } else {
                showToast('Please paste the share link or encryption key to decrypt this file.', 'warning', 3000);
                return;
            }
        }

        let downloadPassword = null;
        if (currentFileInfo.password_required) {
            const password = document.getElementById('downloadPassword').value.trim();
            if (!password) {
                showToast('Please enter the password to download this file', 'warning', 3000);
                return;
            }
            downloadPassword = password;
        }

        // T31: hand the transfer to the browser's own download manager
        // instead of assembling the file in page memory (which needed about
        // twice the file size in RAM and failed outright for large files).
        // The browser streams it straight to disk with its own progress.
        // Accepted trade-off: the browser's resume can't continue an
        // interrupted download of a password-protected file (it re-requests
        // without the password) or reuse a capped file's download session
        // (it doesn't send X-Download-Session back), so those start over.
        //
        // Always use this page's origin: download_url is built from
        // PUBLIC_URL, which may not be the address this page was loaded from
        // (LAN IP, Tor), and the CSP only allows forms to post to 'self'.
        const claimPath = `/api/claim/${encodeURIComponent(currentFileInfo.claim_code)}`;

        downloadButton.disabled = true;
        try {
            if (downloadPassword) {
                // Catch a wrong password up front so it gets a clear message.
                // HEAD runs every check a download does (password, expiry,
                // download limit) without counting as a download (ADR-017).
                const check = await fetch(claimPath, {
                    method: 'HEAD',
                    headers: { 'X-File-Password': downloadPassword },
                });
                if (!check.ok) {
                    const messages = {
                        401: 'Incorrect password',
                        404: 'File not found or expired',
                        410: 'This file has reached its download limit',
                        429: 'Too many downloads right now. Please wait a moment and try again.',
                    };
                    showToast(messages[check.status] || `Download failed (HTTP ${check.status})`, 'error', 5000);
                    return;
                }
            }
            startNativeDownload(claimPath, downloadPassword);
            showToast("Starting download - check your browser's downloads", 'info', 4000);
        } catch (error) {
            console.error('Download failed:', error);
            showToast('Download failed. Please try again.', 'error', 5000);
        } finally {
            // Re-enable after a moment, so a double click can't start two
            // transfers (which would spend two downloads of a capped file).
            setTimeout(() => { downloadButton.disabled = false; }, 2000);
        }
    }

    /**
     * Start a download handled entirely by the browser (T31). It's submitted
     * into a hidden iframe: a file response just becomes a download and the
     * frame never loads, while an error response loads in the frame - out of
     * sight instead of replacing this page - and its load event reports the
     * failure. A password goes in a POST body (SH-1.5), never in the URL,
     * where it would end up in history and proxy logs.
     */
    function startNativeDownload(claimPath, password) {
        // The frame is in index.html, so its own initial about:blank load
        // has long happened by now and can't be mistaken for an error page.
        const frame = document.getElementById('downloadFrame');
        if (!frame.dataset.listening) {
            frame.dataset.listening = '1';
            frame.addEventListener('load', () => {
                if (!frame.dataset.pending) return;
                try {
                    // Still blank: not a response to our form.
                    if (frame.contentWindow.location.href === 'about:blank') return;
                } catch (error) {
                    // An error page blocked by X-Frame-Options can't be
                    // inspected - that is itself the failure we're watching for.
                }
                delete frame.dataset.pending;
                showToast("The download couldn't be started. Please try again.", 'error', 5000);
            });
        }

        const form = document.createElement('form');
        form.method = password ? 'POST' : 'GET';
        form.action = claimPath;
        form.target = 'downloadFrame';
        form.hidden = true;
        if (password) {
            const field = document.createElement('input');
            field.type = 'hidden';
            field.name = 'password';
            field.value = password;
            form.appendChild(field);
        }
        document.body.appendChild(form);
        frame.dataset.pending = '1';
        form.submit();
        document.body.removeChild(form);
    }

    // Reset pickup form
    function resetPickupForm() {
        claimCodeInput.value = '';
        document.getElementById('downloadPassword').value = '';
        fileInfoSection.classList.add('hidden');
        currentFileInfo = null;
        retrieveButton.disabled = false;
        retrieveButton.textContent = 'Retrieve File';
        // Clear E2E key prompt
        if (e2eKeyInput) e2eKeyInput.value = '';
        if (e2eKeyPrompt) e2eKeyPrompt.classList.add('hidden');
    }

    // ========================================
    // Upload Recovery & Protection Features
    // ========================================

    /**
     * Older versions showed a pop-up with every saved claim code on each
     * visit. Drop that list; keep a quiet recent-uploads list for anonymous
     * uploaders only (signed-in users have My Uploads).
     */
    function initRecentUploads() {
        if (typeof ChunkedUploader === 'undefined') return;
        ChunkedUploader.dropLegacyCompletions();
        if (currentUser || serverConfig.anonymous_mode) ChunkedUploader.clearRecentUploads();

        document.getElementById('clearRecentUploads')?.addEventListener('click', () => {
            ChunkedUploader.clearRecentUploads();
            renderRecentUploads();
            showToast('Recent uploads cleared from this device', 'success', 3000);
        });

        // Keep other open tabs in step (clear, remove, logout elsewhere)
        window.addEventListener('storage', (e) => {
            if (e.key === null || e.key === ChunkedUploader.RECENT_UPLOADS_KEY) renderRecentUploads();
        });
        renderRecentUploads();
    }

    function renderRecentUploads() {
        const section = document.getElementById('recentUploads');
        const list = document.getElementById('recentUploadsList');
        if (!section || !list || typeof ChunkedUploader === 'undefined') return;

        const uploads = (currentUser || serverConfig.anonymous_mode) ? [] : ChunkedUploader.getRecentUploads();
        section.classList.toggle('hidden', uploads.length === 0);
        list.replaceChildren(...uploads.map(buildRecentUploadItem));
    }

    // Built with DOM APIs (textContent), so stored values can't inject markup
    function buildRecentUploadItem(upload) {
        const filename = upload.filename || 'Untitled file';
        const item = document.createElement('li');
        item.className = 'recent-upload';

        const info = document.createElement('div');
        info.className = 'recent-upload-info';
        const name = document.createElement('span');
        name.className = 'recent-upload-name';
        name.textContent = filename;
        name.title = filename;
        const meta = document.createElement('span');
        meta.className = 'recent-upload-meta';
        meta.textContent = [
            upload.file_size ? formatFileSize(upload.file_size) : null,
            ChunkedUploader.recentUploadExpiry(upload) !== null
                ? `expires ${formatDate(upload.expires_at)}`
                : 'never expires'
        ].filter(Boolean).join(' · ');
        info.append(name, meta);

        const code = document.createElement('code');
        code.className = 'recent-upload-code';
        code.textContent = upload.claim_code;

        const actions = document.createElement('div');
        actions.className = 'recent-upload-actions';
        actions.append(
            recentUploadButton('Copy code', `Copy claim code for ${filename}`, ICON_COPY, () =>
                copyToClipboard(upload.claim_code, 'Claim code copied!')),
            recentUploadButton('Copy link', `Copy download link for ${filename}`, ICON_LINK, () =>
                copyToClipboard(upload.download_url, 'Download link copied!')),
            recentUploadButton('Remove', `Remove ${filename} from this list`, ICON_REMOVE, () => {
                ChunkedUploader.removeRecentUpload(upload.claim_code);
                renderRecentUploads();
                document.getElementById('recentUploadsHeading')?.focus();
            }, 'recent-upload-remove')
        );

        item.append(info, code, actions);
        return item;
    }

    const ICON_COPY = '<rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path>';
    const ICON_LINK = '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"></path><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"></path>';
    const ICON_REMOVE = '<line x1="18" y1="6" x2="6" y2="18"></line><line x1="6" y1="6" x2="18" y2="18"></line>';

    function recentUploadButton(label, ariaLabel, iconPaths, onClick, extraClass) {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'recent-upload-btn' + (extraClass ? ' ' + extraClass : '');
        btn.setAttribute('aria-label', ariaLabel);
        // Icon markup is a constant above; the label goes in as text
        btn.innerHTML = `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${iconPaths}</svg>`;
        const text = document.createElement('span');
        text.textContent = label;
        btn.append(text);
        btn.addEventListener('click', onClick);
        return btn;
    }

    /**
     * Setup beforeunload protection to prevent navigation during upload
     */
    function setupBeforeUnloadProtection() {
        window.addEventListener('beforeunload', (e) => {
            // Only show warning if upload is in progress
            if (uploadState === 'uploading') {
                e.preventDefault();
                e.returnValue = ''; // Chrome requires returnValue to be set
                return ''; // Some browsers show this message
            }
        });
    }

    /**
     * Request notification permission and send upload complete notification
     * @param {Object} data - Upload completion data
     */
    function sendUploadCompleteNotification(data) {
        try {
            // Check if Notification API is supported
            if (!('Notification' in window)) {
                console.log('Browser does not support notifications');
                return;
            }

            // Check permission
            if (Notification.permission === 'granted') {
                showNotification(data);
            } else if (Notification.permission !== 'denied') {
                // Request permission
                Notification.requestPermission().then(permission => {
                    if (permission === 'granted') {
                        showNotification(data);
                    }
                });
            }
        } catch (e) {
            console.warn('Failed to send notification:', e);
        }
    }

    /**
     * Show browser notification
     * @param {Object} data - Upload completion data
     */
    function showNotification(data) {
        try {
            const notification = new Notification('Upload Complete!', {
                body: serverConfig.anonymous_mode
                    ? 'Your upload is ready to share'
                    : `${data.original_filename} (${formatFileSize(data.file_size)}) is ready to download`,
                icon: '/assets/logo.svg',
                badge: '/assets/logo.svg',
                tag: 'safeshare-upload',
                requireInteraction: false
            });

            // Focus window when notification is clicked
            notification.onclick = () => {
                window.focus();
                notification.close();
            };

        } catch (e) {
            console.warn('Failed to show notification:', e);
        }
    }

    // ===== E2E ENCRYPTED DOWNLOAD =====

    // Reserved filename used for E2E uploads when "Hide filename from server" is on.
    // Pre-flag uploads (before client_encrypted was tracked server-side) used this
    // filename as the only signal — kept as a fallback for backward compatibility.
    // Once all pre-flag uploads have expired, the filename fallback in
    // isE2EEncryptedFile() can be dropped (the server-side flag is authoritative).
    const E2E_ENCRYPTED_FILENAME = 'encrypted.bin';

    /**
     * Check if a file info response indicates an E2E encrypted file.
     * @param {Object} fileInfo - File info from /api/claim/CODE/info
     * @returns {boolean}
     */
    function isE2EEncryptedFile(fileInfo) {
        if (!fileInfo || !window.SafeShareCrypto) return false;
        if (fileInfo.client_encrypted === true) return true;
        // Backward compat: files uploaded before client_encrypted existed
        return fileInfo.original_filename === E2E_ENCRYPTED_FILENAME;
    }

    /**
     * Extract E2E encryption key from user input.
     * Accepts a full share URL, a URL fragment, or a raw base64url key.
     * @param {string} input - User-provided string
     * @returns {string|null} base64url key or null if invalid
     */
    function extractE2EKeyFromInput(input) {
        if (!input) return null;
        input = input.trim();

        // Try to extract key from full share URL or fragment: .../key/KEY
        const keyMatch = input.match(/\/key\/([A-Za-z0-9_-]+)$/);
        if (keyMatch) return keyMatch[1];

        // Try as hash fragment: #/claim/CODE/key/KEY
        const hashMatch = input.match(/#\/claim\/[^/]+\/key\/([A-Za-z0-9_-]+)/);
        if (hashMatch) return hashMatch[1];

        // Assume raw base64url key (AES-256 = 32 bytes = 43 base64url chars)
        if (/^[A-Za-z0-9_-]+$/.test(input) && input.length >= 20) {
            return input;
        }

        return null;
    }

    /**
     * Handle an encrypted download triggered by URL fragment.
     * Downloads the file, decrypts in browser, and triggers a save.
     * @param {{ claimCode: string, encryptionKey: string }} fragment
     */
    async function handleEncryptedDownload(fragment) {
        const overlay = document.getElementById('e2eDecryptOverlay');
        const title = document.getElementById('e2eDecryptTitle');
        const status = document.getElementById('e2eDecryptStatus');
        const progressFillEl = document.getElementById('e2eDecryptProgressFill');
        const errorEl = document.getElementById('e2eDecryptError');
        const retryBtn = document.getElementById('e2eDecryptRetry');
        const closeBtn = document.getElementById('e2eDecryptClose');
        const iconEl = document.getElementById('e2eDecryptIcon');
        const passwordSection = document.getElementById('e2eDecryptPasswordSection');
        const passwordInput = document.getElementById('e2eDecryptPassword');
        const passwordSubmit = document.getElementById('e2eDecryptPasswordSubmit');

        if (!overlay) return;

        function resetOverlayUI() {
            errorEl.classList.add('hidden');
            retryBtn.classList.add('hidden');
            closeBtn.classList.add('hidden');
            passwordSection.classList.add('hidden');
            iconEl.className = 'e2e-decrypt-icon';
            setProgress(progressFillEl, 0);
        }

        // Show overlay
        overlay.classList.remove('hidden');
        resetOverlayUI();

        /**
         * Request password from user via the overlay UI.
         * Returns a Promise that resolves with the password or null if cancelled.
         */
        function requestPassword() {
            return new Promise((resolve) => {
                title.textContent = 'Password required';
                status.textContent = 'This file is password-protected';
                passwordSection.classList.remove('hidden');
                passwordInput.value = '';
                passwordInput.focus();

                function onSubmit() {
                    cleanup();
                    const pw = passwordInput.value.trim();
                    resolve(pw || null);
                }

                function onKeydown(e) {
                    if (e.key === 'Enter') {
                        e.preventDefault();
                        onSubmit();
                    }
                }

                function cleanup() {
                    passwordSubmit.removeEventListener('click', onSubmit);
                    passwordInput.removeEventListener('keydown', onKeydown);
                    passwordSection.classList.add('hidden');
                }

                passwordSubmit.addEventListener('click', onSubmit);
                passwordInput.addEventListener('keydown', onKeydown);
            });
        }

        const doDecrypt = async () => {
            window.SafeShareWakeLock?.hold();
            try {
                // Step 1: Get file info (check password, get filename)
                title.textContent = 'Checking file...';
                status.textContent = 'Retrieving file information';
                setProgress(progressFillEl, 10);

                const infoResponse = await fetch(`/api/claim/${encodeURIComponent(fragment.claimCode)}/info`);
                if (!infoResponse.ok) {
                    const err = await infoResponse.json().catch(() => ({}));
                    throw new Error(err.error || 'File not found or expired');
                }
                const fileInfo = await infoResponse.json();

                // Step 2: Handle password if required.
                // SH-1.5: password goes in the X-File-Password header, not the URL.
                let passwordHeader = null;
                if (fileInfo.password_required) {
                    // The screen may turn off while waiting for the password
                    window.SafeShareWakeLock?.release();
                    const password = await requestPassword();
                    window.SafeShareWakeLock?.hold();
                    if (!password) {
                        // User cancelled — close overlay and clean URL
                        overlay.classList.add('hidden');
                        history.replaceState(null, '', window.location.pathname);
                        return;
                    }
                    passwordHeader = password;
                }

                // Step 3: Download encrypted file
                title.textContent = 'Downloading encrypted file...';
                status.textContent = formatFileSize(fileInfo.file_size);
                setProgress(progressFillEl, 30);

                const downloadHeaders = passwordHeader ? { 'X-File-Password': passwordHeader } : undefined;
                const downloadResponse = await fetch(`/api/claim/${encodeURIComponent(fragment.claimCode)}`, downloadHeaders ? { headers: downloadHeaders } : undefined);
                if (!downloadResponse.ok) {
                    if (downloadResponse.status === 401) {
                        throw new Error('Incorrect password');
                    }
                    const err = await downloadResponse.json().catch(() => ({}));
                    throw new Error(err.error || 'Download failed');
                }

                setProgress(progressFillEl, 60);
                const encryptedData = await downloadResponse.arrayBuffer();

                // Step 4: Decrypt
                title.textContent = 'Decrypting...';
                status.textContent = 'Using key from URL';
                setProgress(progressFillEl, 80);

                const cryptoKey = await SafeShareCrypto.importKey(fragment.encryptionKey);
                const decryptedData = await SafeShareCrypto.decryptFile(cryptoKey, encryptedData);

                // Uploads stored as 'encrypted.bin' were framed (SF01 or SF02), so unwrap them.
                // A padded (SF02) upload with a visible filename is stored under its real name:
                // unwrap it only if the SF02 header is valid. A legacy plaintext file that merely
                // starts with the SF01 magic must not be truncated, see crypto.js:unwrapPayload.
                const wasWrapped = fileInfo.original_filename === E2E_ENCRYPTED_FILENAME;
                let unwrapped = { filename: null, data: decryptedData };
                if (wasWrapped) {
                    unwrapped = SafeShareCrypto.unwrapPayload(decryptedData);
                } else if (SafeShareCrypto.hasPaddedPayloadMagic(decryptedData)) {
                    try {
                        // The server-visible name is authoritative here; ignore any embedded name
                        const inner = SafeShareCrypto.unwrapPayload(decryptedData);
                        unwrapped = { filename: null, data: inner.data };
                    } catch (e) {
                        unwrapped = { filename: null, data: decryptedData };
                    }
                }
                const downloadFilename = unwrapped.filename || fileInfo.original_filename;
                const downloadData = unwrapped.data;

                setProgress(progressFillEl, 100);

                // Step 5: Trigger download
                title.textContent = 'Download complete';
                status.textContent = downloadFilename;
                iconEl.className = 'e2e-decrypt-icon success';

                const blob = new Blob([downloadData]);
                const url = URL.createObjectURL(blob);
                const a = document.createElement('a');
                a.href = url;
                a.download = downloadFilename;
                document.body.appendChild(a);
                a.click();
                document.body.removeChild(a);
                URL.revokeObjectURL(url);

                // Auto-hide overlay after a moment
                setTimeout(() => {
                    overlay.classList.add('hidden');
                    // Clean the fragment from URL without reload
                    history.replaceState(null, '', window.location.pathname);
                }, 2000);

            } catch (error) {
                console.error('E2E decrypt error:', error);
                iconEl.className = 'e2e-decrypt-icon error';
                title.textContent = 'Decryption failed';
                status.textContent = '';
                setProgress(progressFillEl, 0);
                errorEl.textContent = error.message || 'The link may be incorrect or corrupted.';
                errorEl.classList.remove('hidden');
                retryBtn.classList.remove('hidden');
                closeBtn.classList.remove('hidden');
            } finally {
                window.SafeShareWakeLock?.release();
            }
        };

        // onclick, not addEventListener: opening the overlay for another file
        // must replace the previous file's handlers
        retryBtn.onclick = () => {
            resetOverlayUI();
            doDecrypt();
        };
        closeBtn.onclick = () => {
            overlay.classList.add('hidden');
            history.replaceState(null, '', window.location.pathname);
        };

        await doDecrypt();
    }

    /**
     * Escape HTML to prevent XSS in dynamically created content
     * @param {string} str - String to escape
     * @returns {string} - Escaped string
     */
    function escapeHtml(str) {
        const div = document.createElement('div');
        div.textContent = str;
        return div.innerHTML.replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    // Initialize when DOM is ready
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
