// The receive page for a bundle link: #/bundle/CODE, or #/bundle/CODE/key/KEY
// for an end-to-end encrypted bundle.
//
// A bundle with no download limit is fetched as soon as the page opens, so
// thumbnails appear and Save all is a single tap. A bundle with a limit waits
// for "Get files", so opening the link by accident spends nothing. Files are
// held in memory; Save all hands them to the phone's share sheet (one more
// tap saves them all to Photos) or, without file sharing, downloads each one.
// Chrome, on Android too, goes straight to downloads above 10 files or 50 MB.
// Thumbnails come only from files already fetched, never from the file URL.
// An encrypted bundle's files are checked against its encrypted file list;
// if anything differs, nothing is offered for saving.
(function () {
    'use strict';

    // Same ceiling as the E2E large-file warning: above it, files are not
    // held in memory together; each is saved only when its button is pressed.
    // (window.SafeShareBundleMemoryCeiling lowers it for browser tests.)
    function memoryCeiling() {
        var override = window.SafeShareBundleMemoryCeiling;
        return (typeof override === 'number' && override > 0) ? override : 500 * 1024 * 1024;
    }

    var MSG_NOT_FOUND = 'These files were not found or have expired. Files are deleted automatically after their expiration time. Ask the sender for a new link if you still need them.';
    var MSG_TAMPERED = 'These files don\'t match what the sender uploaded: something changed them after they were sent. Nothing was saved. Ask the sender to send them again.';
    var MSG_TAMPERED_AFTER_SAVE = 'These files don\'t match what the sender uploaded: something changed them after they were sent. Don\'t rely on any file you already saved from this link. Ask the sender to send them again.';
    var MSG_FILE_GONE = 'A file has reached its download limit or is no longer available.';
    var MSG_KEY_BUT_PLAIN = 'This link has a decryption key, but the server says these files are not encrypted. That doesn\'t match what the sender made, so nothing was downloaded.';
    var MSG_MISSING_KEY = 'This link is missing its decryption key (the part after /key/). Ask the sender for the full link.';
    var MSG_HOURLY_LIMIT = 'The hourly download limit for your connection was reached. Try again in about an hour.';

    // A busy server is asked again, but only if it says the wait is short.
    var MAX_RETRIES = 3;
    var MAX_RETRY_WAIT_SECONDS = 10;

    // Chrome refuses to share more than this at once. (Chrome on iPhone calls
    // itself CriOS and is Safari underneath, which has no such limit.)
    var CHROMIUM = /\bChrom(e|ium)\//;
    var CHROMIUM_SHARE_FILES = 10;
    var CHROMIUM_SHARE_BYTES = 50 * 1024 * 1024;

    // Types the page will give a file it hands over (share sheet, download,
    // thumbnail). Anything else - SVG, HTML, XML, scripts - becomes plain
    // bytes, so an uploader can't get an active document onto this origin.
    var EXT_TYPES = {
        png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp', avif: 'image/avif',
        heic: 'image/heic', heif: 'image/heif', bmp: 'image/bmp',
        mp4: 'video/mp4', m4v: 'video/mp4', mov: 'video/quicktime', webm: 'video/webm',
        pdf: 'application/pdf', txt: 'text/plain'
    };
    var SAFE_TYPES = {};
    Object.keys(EXT_TYPES).forEach(function (k) { SAFE_TYPES[EXT_TYPES[k]] = true; });

    var state = null;

    function el(id) { return document.getElementById(id); }

    function formatSize(bytes) {
        if (bytes < 1024) return bytes + ' B';
        var units = ['KB', 'MB', 'GB'];
        var v = bytes / 1024;
        var i = 0;
        while (v >= 1024 && i < units.length - 1) { v /= 1024; i++; }
        return (v < 10 ? v.toFixed(1) : Math.round(v)) + ' ' + units[i];
    }

    function typeFor(name, serverType) {
        var base = (serverType || '').split(';')[0].trim().toLowerCase();
        if (SAFE_TYPES[base]) return base;
        var m = /\.([A-Za-z0-9]+)$/.exec(name || '');
        return (m && EXT_TYPES[m[1].toLowerCase()]) || 'application/octet-stream';
    }

    function base64ToBuffer(b64) {
        var binary = atob(b64);
        var bytes = new Uint8Array(binary.length);
        for (var i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
        return bytes.buffer;
    }

    function fetchedCount() {
        return state.entries.filter(function (e) { return e.file; }).length;
    }

    function setStatus(text) { el('bundleStatus').textContent = text || ''; }

    function fail(message) {
        state.failed = true;
        var err = el('bundleError');
        err.textContent = message;
        err.classList.remove('hidden');
        setStatus('');
        el('bundleSaveAllButton').disabled = true;
        el('bundleGetFilesButton').classList.add('hidden');
        el('bundlePasswordForm').classList.add('hidden');
        state.entries.forEach(function (e) {
            if (e.saveButton) e.saveButton.disabled = true;
            if (e.url) { URL.revokeObjectURL(e.url); e.url = null; }
            e.file = null;
        });
    }

    function failTampered() {
        fail(state.handedOver ? MSG_TAMPERED_AFTER_SAVE : MSG_TAMPERED);
    }

    // A file could not be fetched for an ordinary reason (network, server
    // busy, limit reached). Keep the files already fetched - their downloads
    // are spent - and offer to try the rest again.
    function softFail(err) {
        var message = err.userMessage || 'A file could not be downloaded.';
        if (fetchedCount() > 0) {
            message += err.noRetryHint ? ' Files already downloaded are kept while this page stays open.'
                : ' Files already downloaded are kept; try again to get the rest.';
        }
        var box = el('bundleError');
        box.textContent = message;
        box.classList.remove('hidden');
        setStatus('');
        var retry = el('bundleGetFilesButton');
        retry.textContent = 'Try again';
        retry.classList.remove('hidden');
    }

    function showView() {
        var tabs = document.querySelector('.tabs');
        if (tabs) tabs.classList.add('hidden');
        document.querySelectorAll('.tab-content').forEach(function (t) {
            t.classList.remove('active');
            t.classList.add('hidden');
        });
        el('bundleView').classList.remove('hidden');
    }

    function renderList() {
        var list = el('bundleReceiveList');
        list.innerHTML = '';
        state.entries.forEach(function (entry) {
            var li = document.createElement('li');
            li.dataset.position = String(entry.position);
            var thumb = document.createElement('span');
            thumb.className = 'bundle-thumb-placeholder';
            thumb.setAttribute('aria-hidden', 'true');
            thumb.textContent = /^video\//.test(entry.type) ? '▶' : (/^image\//.test(entry.type) ? '' : '📄');
            var info = document.createElement('span');
            info.className = 'bundle-receive-info';
            var name = document.createElement('span');
            name.className = 'bundle-receive-name';
            name.textContent = entry.name;
            name.title = entry.name;
            var size = document.createElement('span');
            size.className = 'bundle-receive-size';
            size.textContent = formatSize(entry.size);
            info.append(name, size);
            var save = document.createElement('button');
            save.type = 'button';
            save.className = 'bundle-save btn-small';
            save.textContent = 'Save';
            save.disabled = true;
            save.setAttribute('aria-label', 'Save ' + entry.name);
            save.addEventListener('click', function () { saveOne(entry); });
            li.append(thumb, info, save);
            list.appendChild(li);
            entry.li = li;
            entry.thumb = thumb;
            entry.saveButton = save;
        });
    }

    async function open(fragment) {
        state = { code: fragment.bundleCode, keyText: fragment.encryptionKey, cryptoKey: null, password: '', entries: [], failed: false, busy: false, saving: false, handedOver: false };
        showView();
        setStatus('Loading...');
        bindOnce();

        var info;
        try {
            var res = await fetch('/api/bundle/' + encodeURIComponent(state.code) + '/info');
            if (res.status === 404) { fail(MSG_NOT_FOUND); return; }
            if (!res.ok) { fail('These files could not be loaded right now. Try again later.'); return; }
            info = await res.json();
        } catch (e) {
            fail('These files could not be loaded. Check your connection and try again.');
            return;
        }
        state.info = info;

        if (state.keyText && !info.client_encrypted) { fail(MSG_KEY_BUT_PLAIN); return; }
        if (info.client_encrypted && !state.keyText) { fail(MSG_MISSING_KEY); return; }

        if (info.client_encrypted) {
            try {
                state.cryptoKey = await SafeShareCrypto.importKey(state.keyText);
                state.manifest = await SafeShareCrypto.openManifest(state.cryptoKey, base64ToBuffer(info.encrypted_manifest || ''));
            } catch (e) {
                fail(MSG_TAMPERED);
                return;
            }
            if (state.manifest.files.length !== info.files.length) { fail(MSG_TAMPERED); return; }
        }

        state.entries = info.files.map(function (f, i) {
            var m = state.manifest ? state.manifest.files[i] : null;
            var name = m ? m.name : f.original_filename;
            return { position: i, name: name, size: m ? m.size : f.file_size, storedName: f.original_filename,
                storedSize: f.file_size, type: typeFor(name, m ? '' : f.mime_type), file: null, url: null };
        });
        renderList();
        state.storedTotal = info.files.reduce(function (s, f) { return s + f.file_size; }, 0);
        el('bundleTitle').textContent = info.files.length === 1 ? '1 file shared with you' : info.files.length + ' files shared with you';
        el('bundleSummary').textContent = formatSize(state.entries.reduce(function (s, e) { return s + e.size; }, 0)) +
            (info.max_downloads ? ' • each file can be downloaded ' + info.max_downloads + (info.max_downloads === 1 ? ' time' : ' times') : '');

        if (info.password_required) {
            showPasswordForm(false);
            return;
        }
        proceed();
    }

    function proceed() {
        if (state.failed) return;
        if (state.storedTotal > memoryCeiling()) {
            // Too much to hold at once: save each file on its own.
            setStatus('These files are too large to prepare all at once. Save them one at a time.');
            el('bundleSaveAllButton').classList.add('hidden');
            state.entries.forEach(function (e) { e.saveButton.disabled = !!(e.fetching || e.unavailable); e.onDemand = true; });
            return;
        }
        if (state.info.max_downloads == null) {
            fetchAll();
        } else {
            setStatus('Downloading uses up one of each file\'s downloads.');
            el('bundleGetFilesButton').classList.remove('hidden');
        }
    }

    function showPasswordForm(wrong) {
        var form = el('bundlePasswordForm');
        // Two files can be refused one after the other: keep what is being typed
        var alreadyOpen = !form.classList.contains('hidden');
        form.classList.remove('hidden');
        el('bundlePasswordError').classList.toggle('hidden', !wrong);
        el('bundleGetFilesButton').classList.add('hidden');
        setStatus('');
        if (alreadyOpen) return;
        var input = el('bundlePassword');
        input.value = '';
        input.focus();
    }

    function discardBody(res) {
        if (res.body) res.body.cancel().catch(function () {});
    }

    // Seconds to wait before asking again, or 0 if it isn't worth retrying.
    function retryWait(res) {
        if (res.status !== 429 && res.status !== 503) return 0;
        var header = res.headers.get('Retry-After') || '';
        var seconds = /^\d+$/.test(header) ? Number(header) : 0;
        return seconds <= MAX_RETRY_WAIT_SECONDS ? seconds : 0;
    }

    async function errorCode(res) {
        try {
            return (await res.json()).code;
        } catch (e) {
            return ''; // not JSON: a proxy's error page, or cut off
        }
    }

    // Files saved one by one can overlap: once one turns out to be tampered
    // with, the others must not go on.
    function stopIfFailed() {
        if (state.failed) throw new Error('bundle refused');
    }

    async function requestFile(entry) {
        var url = '/api/bundle/' + encodeURIComponent(state.code) + '/files/' + entry.position;
        for (var retries = 0; ;) {
            var sent = state.password;
            var headers = sent ? { 'X-File-Password': sent } : {};
            var res = await fetch(url, { headers: headers });
            // Refused for a password that has been replaced since: use the new one
            if (res.status === 401 && !state.failed && state.password && state.password !== sent) {
                discardBody(res);
                continue;
            }
            var wait = retries < MAX_RETRIES ? retryWait(res) : 0;
            if (!wait) return res;
            discardBody(res);
            await new Promise(function (resolve) { setTimeout(resolve, wait * 1000); });
            stopIfFailed();
            retries++;
        }
    }

    // Fetch, decrypt and check one file. Returns 'password' if the password
    // was refused; throws an Error on anything else, with .tampered if the
    // content is wrong, .gone if this one file can't be downloaded any more.
    async function fetchFile(entry) {
        var res = await requestFile(entry);
        if (state.failed || res.status === 401) discardBody(res);
        stopIfFailed();
        if (res.status === 401) return 'password';
        if (!res.ok) {
            var e = new Error('fetch failed');
            var hourlyLimit = false;
            if (res.status === 429) {
                hourlyLimit = await errorCode(res) === 'RATE_LIMIT_EXCEEDED';
            } else {
                discardBody(res);
            }
            // The server answers 410 for one file (its download limit, or
            // malware found in it) and 404 once the whole link has expired.
            e.gone = res.status === 410;
            e.noRetryHint = hourlyLimit || e.gone || res.status === 404;
            e.userMessage = hourlyLimit ? MSG_HOURLY_LIMIT
                : (e.gone ? MSG_FILE_GONE
                    : (res.status === 404 ? MSG_NOT_FOUND : 'A file could not be downloaded right now.'));
            throw e;
        }
        var buf = await res.arrayBuffer();
        var data = buf;
        var name = entry.name;
        if (state.cryptoKey) {
            var plain;
            try {
                plain = await SafeShareCrypto.decryptFile(state.cryptoKey, buf);
            } catch (err) {
                err.tampered = true;
                throw err;
            }
            var payloadName = null;
            if (entry.storedName === 'encrypted.bin' || SafeShareCrypto.hasPaddedPayloadMagic(plain)) {
                var unwrapped;
                try {
                    unwrapped = SafeShareCrypto.unwrapPayload(plain);
                } catch (err2) {
                    err2.tampered = true;
                    throw err2;
                }
                payloadName = unwrapped.filename;
                data = unwrapped.data;
            } else {
                data = plain;
            }
            // The name is checked only when it travelled inside the encrypted
            // payload. A name left visible was cleaned up by the server; the
            // encrypted file list holds the real one. Content is always
            // checked by size and SHA-256.
            var want = state.manifest.files[entry.position];
            var sha = await SafeShareCrypto.sha256Hex(data);
            if ((payloadName && payloadName !== want.name) || data.byteLength !== want.size || sha !== want.sha256) {
                var t = new Error('manifest mismatch');
                t.tampered = true;
                throw t;
            }
            name = want.name;
        }
        stopIfFailed();
        entry.file = new File([data], name, { type: entry.type });
        return 'ok';
    }

    function showThumbnail(entry) {
        if (!entry.file) return;
        if (entry.url) URL.revokeObjectURL(entry.url);
        entry.url = URL.createObjectURL(entry.file);
        if (/^image\//.test(entry.type)) {
            var img = document.createElement('img');
            img.className = 'bundle-thumb';
            img.alt = '';
            img.src = entry.url;
            entry.thumb.replaceWith(img);
            entry.thumb = img;
        }
    }

    function markUnavailable(entry) {
        entry.unavailable = true;
        entry.li.querySelector('.bundle-receive-size').textContent = formatSize(entry.size) + ' • No longer available';
    }

    // " 2 files are no longer available.", or nothing if none are missing.
    function goneNote() {
        var gone = state.entries.filter(function (e) { return e.unavailable; }).length;
        return gone === 0 ? '' : ' ' + gone + (gone === 1 ? ' file is' : ' files are') + ' no longer available.';
    }

    function finishFetching() {
        if (state.entries.every(function (e) { return e.unavailable; })) {
            fail(MSG_FILE_GONE);
            el('bundleSaveAllButton').classList.add('hidden');
            return;
        }
        setStatus('Ready to save.' + goneNote());
        el('bundleSaveAllButton').disabled = false;
    }

    async function fetchAll() {
        if (state.busy || state.failed) return;
        state.busy = true;
        el('bundleGetFilesButton').classList.add('hidden');
        el('bundleError').classList.add('hidden');
        if (window.SafeShareWakeLock) window.SafeShareWakeLock.hold();
        try {
            for (var i = 0; i < state.entries.length; i++) {
                var entry = state.entries[i];
                if (entry.file || entry.unavailable) continue;
                setStatus('Got ' + fetchedCount() + ' of ' + state.entries.length + ' files...');
                var result;
                try {
                    result = await fetchFile(entry);
                } catch (fileErr) {
                    if (!fileErr.gone) throw fileErr;
                    markUnavailable(entry);
                    continue;
                }
                if (result === 'password') {
                    state.password = '';
                    showPasswordForm(true);
                    return;
                }
                showThumbnail(entry);
                entry.saveButton.disabled = false;
            }
            finishFetching();
        } catch (err) {
            if (err.tampered) {
                failTampered();
            } else {
                softFail(err);
            }
        } finally {
            state.busy = false;
            if (window.SafeShareWakeLock) window.SafeShareWakeLock.release();
        }
    }

    function download(file) {
        state.handedOver = true;
        var url = URL.createObjectURL(file);
        var a = document.createElement('a');
        a.href = url;
        a.download = file.name;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(function () { URL.revokeObjectURL(url); }, 60000);
    }

    // A file that isn't end-to-end encrypted needs no checking in the page,
    // so the browser downloads it straight to disk (never into memory).
    function nativeDownload(entry) {
        var url = '/api/bundle/' + encodeURIComponent(state.code) + '/files/' + entry.position;
        if (!state.password) {
            var a = document.createElement('a');
            a.href = url;
            a.download = entry.name;
            document.body.appendChild(a);
            a.click();
            a.remove();
            return;
        }
        // The password goes in a POST body, never in the URL.
        var frame = document.getElementById('bundleDownloadFrame');
        if (!frame) {
            frame = document.createElement('iframe');
            frame.id = 'bundleDownloadFrame';
            frame.name = 'bundleDownloadFrame';
            frame.hidden = true;
            document.body.appendChild(frame);
        }
        var form = document.createElement('form');
        form.method = 'POST';
        form.action = url;
        form.target = 'bundleDownloadFrame';
        form.hidden = true;
        var field = document.createElement('input');
        field.type = 'hidden';
        field.name = 'password';
        field.value = state.password;
        form.appendChild(field);
        document.body.appendChild(form);
        form.submit();
        form.remove();
    }

    async function saveOne(entry) {
        if (state.failed) return;
        if (entry.onDemand && !state.cryptoKey) {
            nativeDownload(entry);
            return;
        }
        if (entry.onDemand && !entry.file) {
            entry.saveButton.disabled = true;
            entry.fetching = true;
            el('bundleError').classList.add('hidden');
            if (window.SafeShareWakeLock) window.SafeShareWakeLock.hold();
            try {
                if (await fetchFile(entry) === 'password') { showPasswordForm(true); return; }
            } catch (err) {
                if (state.failed) return;
                if (err.tampered) {
                    failTampered();
                } else {
                    el('bundleError').textContent = (err.userMessage || 'This file could not be downloaded.') +
                        (err.noRetryHint ? '' : ' Try its Save button again.');
                    el('bundleError').classList.remove('hidden');
                    if (err.gone) markUnavailable(entry);
                    else entry.saveButton.disabled = false;
                }
                return;
            } finally {
                entry.fetching = false;
                if (window.SafeShareWakeLock) window.SafeShareWakeLock.release();
            }
            download(entry.file);
            entry.file = null; // don't keep large files in memory
            entry.saveButton.disabled = false;
            return;
        }
        if (entry.file) download(entry.file);
    }

    function tooMuchToShare(files) {
        return CHROMIUM.test(navigator.userAgent) && (files.length > CHROMIUM_SHARE_FILES ||
            files.reduce(function (s, f) { return s + f.size; }, 0) > CHROMIUM_SHARE_BYTES);
    }

    // Must run straight from the click: the share sheet only opens on a fresh tap.
    function saveAll() {
        if (state.failed || state.saving) return;
        var files = state.entries.filter(function (e) { return !e.unavailable; }).map(function (e) { return e.file; });
        if (files.some(function (f) { return !f; })) return;
        if (!tooMuchToShare(files) && navigator.canShare && navigator.share && navigator.canShare({ files: files })) {
            navigator.share({ files: files }).then(function () { state.handedOver = true; }).catch(function (err) {
                // AbortError: closed without sharing. InvalidStateError: a
                // second tap, while the share sheet was already opening.
                if (err && err.name !== 'AbortError' && err.name !== 'InvalidStateError') downloadEach(files);
            });
            return;
        }
        downloadEach(files);
    }

    // One download every 400 ms: browsers drop some if they all start at once.
    // 100 files take 40 seconds, so Save all does nothing and the screen stays
    // awake until the last one has started. (aria-disabled, not disabled, so
    // the button keeps the keyboard focus.) Every file was fetched and checked
    // before Save all could be pressed, so nothing can turn out bad halfway.
    function downloadEach(files) {
        if (state.saving) return;
        var button = el('bundleSaveAllButton');
        var count = files.length + (files.length === 1 ? ' file' : ' files');
        state.saving = true;
        button.setAttribute('aria-disabled', 'true');
        setStatus('Saving ' + count + ' to your downloads');
        if (window.SafeShareWakeLock) window.SafeShareWakeLock.hold();

        function finish(text) {
            state.saving = false;
            button.removeAttribute('aria-disabled');
            setStatus(text + goneNote());
            if (window.SafeShareWakeLock) window.SafeShareWakeLock.release();
        }

        (function next(i) {
            if (i === files.length) {
                // The page can't see whether the browser finished them.
                finish(count + ' sent to your downloads.');
                return;
            }
            try {
                download(files[i]);
            } catch (e) {
                finish('Only ' + i + ' of ' + count + ' were sent to your downloads. Try again.');
                return;
            }
            setTimeout(function () { next(i + 1); }, 400);
        })(0);
    }

    var bound = false;
    function bindOnce() {
        if (bound) return;
        bound = true;
        el('bundleSaveAllButton').addEventListener('click', saveAll);
        el('bundleGetFilesButton').addEventListener('click', fetchAll);
        el('bundlePasswordForm').addEventListener('submit', function (e) {
            e.preventDefault();
            state.password = el('bundlePassword').value;
            el('bundlePasswordForm').classList.add('hidden');
            proceed();
        });
        window.addEventListener('pagehide', function () {
            if (!state) return;
            state.entries.forEach(function (e) { if (e.url) URL.revokeObjectURL(e.url); });
        });
    }

    window.SafeShareBundle = { open: open };
})();
