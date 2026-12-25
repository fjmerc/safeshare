// Times the same batch of files through an old and a new client, so a change
// to how bundles are transferred can be measured. Not a test: CI only runs
// *.test.js.
//
//   node tests/js/bundle-timing.js --target local --client web|cli \
//       --batch A|A-enc|A10|B|B10|C --old <ref-or-binary> --new <ref-or-binary> [--runs 3]
//   node tests/js/bundle-timing.js --check-proxy
//
// For the web client, --old and --new are git refs or "worktree"; for the CLI
// they are paths to safeshare-cli binaries.
//
// --target local starts a scratch server from safeshare:bundle-e2e (never
// built here) behind a proxy in this process that limits the link to
// 20 Mbit/s each way, shared by all connections, with 40 ms added each way.
// --target live uses SAFESHARE_URL and SAFESHARE_TOKEN and never prints them.
// It waits as needed so that no hour has more than --max-files-per-hour
// (default 45) files uploaded, or downloaded. The counts are kept in
// $TMPDIR/safeshare-bundle-timing-cap.json, so a later run with the same
// TMPDIR respects them.
//
// Batch files, server data and downloads go under the system temp directory
// (set TMPDIR to choose) and are removed on exit (the counts above stay).

const fs = require('fs');
const net = require('net');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { spawn, execFileSync } = require('child_process');
const { parseArgs } = require('util');
const H = require('./bundle-harness');

const MiB = 1024 * 1024;
const BATCHES = {
    'A': { count: 30, size: 3 * MiB },
    'A-enc': { count: 30, size: 3 * MiB, encrypt: true },
    'A10': { count: 10, size: 3 * MiB },
    'B': { count: 30, size: 100 * 1024 },
    'B10': { count: 10, size: 100 * 1024 },
    'C': { count: 4, size: 60 * MiB },
    // For trying the script itself out.
    'smoke': { count: 4, size: 20 * 1024 },
    'smoke-enc': { count: 4, size: 20 * 1024, encrypt: true },
};
const IMAGE = 'safeshare:bundle-e2e';
const LINK_BYTES_PER_SEC = 20e6 / 8;
const LINK_DELAY_MS = 40;
const CHUNKED_THRESHOLD = 50 * MiB;

// ---------------------------------------------------------------- output

const secrets = [];
let hideAddresses = false;

/** Keep the live address and token out of everything printed. */
function redact(text) {
    let out = String(text);
    for (const s of secrets) out = out.split(s).join('<redacted>');
    if (hideAddresses) {
        out = out.replace(/\b[a-z][a-z0-9+.-]*:\/\/[^\s"'<>]+/gi, '<url>')
            .replace(/\b\d{1,3}(\.\d{1,3}){3}(:\d+)?\b/g, '<address>')
            .replace(/\[?\b[0-9a-f]{0,4}(:[0-9a-f]{0,4}){3,7}\]?(:\d+)?/gi, '<address>');
    }
    return out;
}
const say = (text) => console.log(redact(text));

// ---------------------------------------------------------------- cleanup

const cleanups = [];
function cleanup() {
    while (cleanups.length) {
        try { cleanups.pop()(); } catch (e) { say('cleanup: ' + e.message); }
    }
}

// ---------------------------------------------------------------- the slow link

/**
 * A TCP proxy to 127.0.0.1:upstreamPort(). Each direction has one token
 * bucket shared by every connection (no burst), followed by a fixed delay.
 *
 * It adds no connection set-up delay (the handshake is answered locally) and
 * has no TCP slow start or loss, so several connections look slightly better
 * here than on a real link.
 */
function startProxy(upstreamPort) {
    const lane = () => ({ freeAt: 0, bytes: 0 });
    const lanes = { up: lane(), down: lane() };
    const sockets = new Set();

    function forward(src, dst, way) {
        const queue = []; // {due, data}; data null closes dst
        let timer = null;
        let lastDue = 0;
        let held = false; // waiting for the bucket to catch up

        const flush = () => {
            timer = null;
            while (queue.length && queue[0].due <= performance.now() + 0.5) {
                const { data } = queue.shift();
                if (data === null) { dst.end(); continue; }
                way.bytes += data.length;
                if (!dst.destroyed && !dst.write(data) && dst.writableLength > MiB) {
                    src.pause();
                    dst.once('drain', () => { if (!held) src.resume(); });
                }
            }
            arm();
        };
        const arm = () => {
            if (!timer && queue.length) timer = setTimeout(flush, Math.max(0, queue[0].due - performance.now()));
        };

        src.on('data', (chunk) => {
            for (let i = 0; i < chunk.length; i += 16 * 1024) {
                const data = chunk.subarray(i, i + 16 * 1024);
                way.freeAt = Math.max(performance.now(), way.freeAt) + data.length / LINK_BYTES_PER_SEC * 1000;
                lastDue = way.freeAt + LINK_DELAY_MS;
                queue.push({ due: lastDue, data });
            }
            // Don't read further ahead than the link can carry, or the sender
            // would see an infinitely fast network.
            const ahead = way.freeAt - performance.now();
            if (ahead > 50) {
                held = true;
                src.pause();
                setTimeout(() => { held = false; src.resume(); }, ahead - 25);
            }
            arm();
        });
        src.on('end', () => {
            queue.push({ due: Math.max(lastDue, performance.now() + LINK_DELAY_MS), data: null });
            arm();
        });
        src.on('error', () => dst.destroy());
    }

    const server = net.createServer({ allowHalfOpen: true }, (client) => {
        const upstream = net.connect({ host: '127.0.0.1', port: upstreamPort(), allowHalfOpen: true });
        for (const s of [client, upstream]) {
            sockets.add(s);
            s.on('close', () => sockets.delete(s));
        }
        forward(client, upstream, lanes.up);
        forward(upstream, client, lanes.down);
    });
    const close = () => { server.close(); for (const s of sockets) s.destroy(); };
    return new Promise((resolve, reject) => {
        server.on('error', reject);
        server.listen(0, '127.0.0.1', () => resolve({ port: server.address().port, lanes, close }));
    });
}

/** Send 10 MB each way through the proxy, on 1 connection and on 4. */
async function checkProxy() {
    const total = 10 * MiB;
    let ok = true;
    for (const direction of ['up', 'down']) {
        for (const connections of [1, 4]) {
            const share = total / connections;
            let received = 0;
            let done;
            const finished = new Promise((resolve) => { done = resolve; });
            const count = (chunk) => { received += chunk.length; if (received >= total) done(); };
            const sink = net.createServer((s) => {
                if (direction === 'up') s.on('data', count);
                else s.write(Buffer.alloc(share));
            });
            await new Promise((r) => sink.listen(0, '127.0.0.1', r));
            const proxy = await startProxy(() => sink.address().port);
            const started = performance.now();
            const clients = Array.from({ length: connections }, () => {
                const s = net.connect(proxy.port, '127.0.0.1');
                if (direction === 'up') s.write(Buffer.alloc(share));
                else s.on('data', count);
                return s;
            });
            await finished;
            const seconds = (performance.now() - started) / 1000;
            clients.forEach((s) => s.destroy());
            proxy.close();
            sink.close();
            const inRange = seconds >= 4.0 && seconds <= 5.0;
            ok = ok && inRange;
            say(`proxy ${direction}, ${connections} connection(s), 10 MB: ${seconds.toFixed(2)} s ${inRange ? 'OK' : 'OUT OF RANGE (4.0-5.0 s)'}`);
        }
    }
    return ok;
}

// ---------------------------------------------------------------- local server

async function startLocalServer(workDir) {
    try {
        execFileSync('docker', ['image', 'inspect', IMAGE], { stdio: 'ignore' });
    } catch (e) {
        throw new Error(`image ${IMAGE} is missing (it is built by the bundle browser tests)`);
    }
    let port = 0;
    const proxy = await startProxy(() => port);
    cleanups.push(proxy.close);
    port = await H.freePort();
    const baseURL = 'http://127.0.0.1:' + proxy.port;
    const directURL = 'http://127.0.0.1:' + port;
    const name = 'safeshare-bundle-timing-' + port;

    const vars = {
        ADMIN_USERNAME: 'admin',
        ADMIN_PASSWORD: crypto.randomBytes(18).toString('base64url') + 'a1!',
        PUBLIC_URL: baseURL,
        MAX_FILES_PER_BUNDLE: '100',
        CHUNKED_UPLOAD_THRESHOLD: String(CHUNKED_THRESHOLD),
        QUOTA_LIMIT_GB: '50',
        RATE_LIMIT_UPLOAD: '100000',
        RATE_LIMIT_DOWNLOAD: '100000',
    };
    const args = ['run', '-d', '--rm', '--name', name, '--user', process.getuid() + ':' + process.getgid(),
        '-p', '127.0.0.1:' + port + ':8080'];
    for (const dir of ['data', 'uploads']) {
        fs.mkdirSync(path.join(workDir, dir));
        args.push('-v', path.join(workDir, dir) + ':/app/' + dir);
    }
    for (const [k, v] of Object.entries(vars)) args.push('-e', k + '=' + v);
    args.push(IMAGE);
    cleanups.push(() => { try { execFileSync('docker', ['rm', '-f', name], { stdio: 'ignore' }); } catch (e) { /* gone */ } });
    execFileSync('docker', args, { stdio: 'ignore' });

    for (let i = 0; i < 120; i++) {
        try {
            const r = await fetch(directURL + '/api/config');
            if (r.ok) {
                const id = execFileSync('docker', ['image', 'inspect', IMAGE, '--format', '{{.Id}}']).toString().trim().slice(7, 19);
                say(`server: ${IMAGE} (${id}), version ${(await r.json()).version}`);
                return { baseURL, directURL, lanes: proxy.lanes };
            }
        } catch (e) { /* not up yet */ }
        await new Promise((r) => setTimeout(r, 500));
    }
    throw new Error('scratch server did not start');
}

// ---------------------------------------------------------------- guards

function liveSettings(env) {
    const url = (env.SAFESHARE_URL || '').replace(/\/+$/, '');
    const token = env.SAFESHARE_TOKEN || '';
    hideAddresses = true;
    if (!url || !token) throw new Error('--target live needs SAFESHARE_URL and SAFESHARE_TOKEN to be set');
    secrets.push(token, url);
    let parsed;
    try {
        parsed = new URL(url);
    } catch (e) {
        throw new Error('SAFESHARE_URL is not a URL');
    }
    secrets.push(parsed.host, parsed.hostname);
    if (parsed.pathname !== '/') throw new Error('SAFESHARE_URL must not have a path');
    return { url: parsed.origin, token };
}

const HOUR_MS = 3600 * 1000;

/** One name for a file however it is reached, also while it does not exist yet. */
function realPath(file) {
    try {
        return fs.realpathSync(file);
    } catch (e) {
        if (e.code !== 'ENOENT') throw e;
        return path.join(fs.realpathSync(path.dirname(file)), path.basename(file));
    }
}

/**
 * Counts live uploads and downloads in the last hour, each kind on its own,
 * in a file that holds only times and counts. take(kind, n) waits until n
 * more fit under max, records them, and returns a function to call when the
 * transfer has ended (the server may have counted them as late as that).
 * Call lock() first: it lets one run at a time use the file.
 */
function hourlyCap(max, {
    file = path.join(os.tmpdir(), 'safeshare-bundle-timing-cap.json'),
    now = Date.now,
    sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
} = {}) {
    file = realPath(file);
    const damaged = () => new Error(`cannot use ${file}; delete it if it is damaged`);
    const load = () => {
        let data;
        try {
            data = JSON.parse(fs.readFileSync(file, 'utf8'));
        } catch (e) {
            if (e.code === 'ENOENT') return { uploads: [], downloads: [] };
            throw damaged();
        }
        // An entry that cannot be counted must not be skipped, and one from
        // the future would mean an endless wait.
        const sound = (t) => !!t && Number.isFinite(t.at) && t.at <= now() + 60 * 1000 &&
            Number.isInteger(t.n) && t.n > 0;
        for (const kind of ['uploads', 'downloads']) {
            if (!data || !Array.isArray(data[kind]) || !data[kind].every(sound)) throw damaged();
        }
        return data;
    };
    const read = () => {
        const data = load();
        const since = now() - HOUR_MS;
        for (const kind of ['uploads', 'downloads']) data[kind] = data[kind].filter((t) => t.at > since);
        return data;
    };
    const write = (data) => {
        // A new name each time, so one left by a dead run is never in the way.
        const tmp = `${file}.${crypto.randomUUID()}.tmp`;
        fs.writeFileSync(tmp, JSON.stringify(data), { flag: 'wx', mode: 0o600 });
        fs.renameSync(tmp, file);
    };
    return {
        /**
         * Refuses if another run holds the file; returns a function that lets
         * go. The lock is a socket name, which the system frees when its
         * process dies, however it dies (Linux only).
         */
        async lock() {
            const holder = net.createServer();
            const name = '\0safeshare-bundle-timing-' + sha256(file).slice(0, 32);
            await new Promise((resolve, reject) => {
                holder.once('error', (e) => reject(e.code === 'EADDRINUSE'
                    ? new Error('another live run is using the hourly cap file; wait for it to finish') : e));
                holder.listen(name, resolve);
            });
            holder.unref();
            // A transfer still open here belonged to a run that was interrupted.
            // When it ended is unknown, so count it from now (one older than two
            // hours cannot still have been going within the last hour).
            try {
                const data = load();
                for (const t of [...data.uploads, ...data.downloads]) {
                    if (t.open && t.at > now() - 2 * HOUR_MS) t.at = now();
                    delete t.open;
                }
                write(data);
            } catch (e) {
                holder.close();
                throw e;
            }
            return () => holder.close();
        },
        async take(kind, n) {
            if (n > max) throw new Error(`${n} files are more than --max-files-per-hour ${max}`);
            for (;;) {
                const data = read();
                const used = data[kind].reduce((sum, t) => sum + t.n, 0);
                if (used + n <= max) {
                    const entry = { at: now(), n, open: true };
                    data[kind].push(entry);
                    write(data);
                    return () => {
                        const later = read();
                        const i = later[kind].findIndex((t) => t.open && t.at === entry.at && t.n === n);
                        if (i >= 0) later[kind].splice(i, 1);
                        later[kind].push({ at: now(), n });
                        write(later);
                    };
                }
                // Wait until enough of the oldest ones are an hour old.
                let excess = used + n - max;
                let until = 0;
                for (const t of data[kind].slice().sort((a, b) => a.at - b.at)) {
                    until = t.at + HOUR_MS;
                    excess -= t.n;
                    if (excess <= 0) break;
                }
                const ms = until - now() + 1000;
                const seconds = Math.ceil(ms / 1000);
                say(`hourly cap: ${used} of ${max} ${kind} used in the last hour, waiting ${Math.floor(seconds / 60)} min ${seconds % 60} s (Ctrl+C stops)`);
                await sleep(ms);
            }
        },
    };
}

/** got and expected are [name, sha256] pairs; every file must be there, unchanged. */
function verifyFiles(expected, got) {
    if (got.length !== expected.length) throw new Error(`${got.length} of ${expected.length} files arrived`);
    const byName = new Map(got);
    for (const [name, sha] of expected) {
        if (byName.get(name) !== sha) throw new Error(`${name} did not arrive intact (SHA-256 differs)`);
    }
}

// ---------------------------------------------------------------- batches

function makeBatch(workDir, name) {
    const { count, size } = BATCHES[name];
    const dir = path.join(workDir, 'batch');
    fs.mkdirSync(dir);
    const files = [];
    const data = Buffer.alloc(size);
    for (let i = 0; i < count; i++) {
        crypto.randomFillSync(data);
        const file = path.join(dir, 'file' + String(i).padStart(3, '0') + '.bin');
        fs.writeFileSync(file, data);
        files.push(file);
    }
    return { files, bytes: count * size, expected: files.map((f) => [path.basename(f), sha256(fs.readFileSync(f))]) };
}

const sha256 = (data) => crypto.createHash('sha256').update(data).digest('hex');

/** A link must point at the server being timed, or it would skip the proxy. */
function parseLink(link, baseURL) {
    const m = /^(.*?)\/#\/bundle\/([A-Za-z0-9_-]+)(\/key\/[A-Za-z0-9_-]+)?$/.exec(link);
    if (!m) throw new Error('the upload did not return a bundle link');
    if (m[1] !== baseURL) throw new Error('the bundle link points somewhere else than the server being timed');
    return { code: m[2], encrypted: !!m[3] };
}

/** What the server holds after an upload: the right number of files, expiring within an hour. */
async function checkUploaded(server, code, batch, encrypt) {
    const r = await fetch(server.directURL + '/api/bundle/' + code + '/info');
    if (!r.ok) throw new Error('bundle info: HTTP ' + r.status);
    const info = await r.json();
    if (info.files.length !== batch.files.length) throw new Error(`the server has ${info.files.length} of ${batch.files.length} files`);
    if (!!info.client_encrypted !== encrypt) throw new Error('the bundle\'s encryption is not what was asked for');
    const left = new Date(info.expires_at) - Date.now();
    if (!(left > 0 && left <= 65 * 60 * 1000)) throw new Error('the bundle does not expire within an hour');
    if (!encrypt) {
        const size = fs.statSync(batch.files[0]).size;
        if (info.files.some((f) => f.file_size !== size)) throw new Error('the server holds a file of the wrong size');
    }
}

/** Run fn, check the link carried the bytes (local only), and return seconds. */
async function timed(server, way, bytes, fn) {
    const before = server.lanes ? server.lanes[way].bytes : 0;
    const started = performance.now();
    await fn();
    const seconds = (performance.now() - started) / 1000;
    if (server.lanes && server.lanes[way].bytes - before < bytes) {
        throw new Error('the transfer did not go through the proxy');
    }
    return seconds;
}

// ---------------------------------------------------------------- web client

/** Run fn, then always after(). An error from fn wins over one from after(). */
async function thenAlways(fn, after) {
    let result;
    try {
        result = await fn();
    } catch (e) {
        try {
            await after();
        } catch (later) {
            say('also failed while finishing: ' + later.message);
        }
        throw e;
    }
    await after();
    return result;
}

function webRootFor(ref, workDir) {
    if (ref === 'worktree') return path.join(H.repoRoot, 'internal/static/web');
    const commit = execFileSync('git', ['-C', H.repoRoot, 'rev-parse', '--verify', '--end-of-options', ref + '^{commit}']).toString().trim();
    const dir = path.join(workDir, 'web-' + commit);
    if (!fs.existsSync(dir)) {
        fs.mkdirSync(dir);
        const tar = execFileSync('git', ['-C', H.repoRoot, 'archive', commit, 'internal/static/web'], { maxBuffer: 256 * MiB });
        execFileSync('tar', ['-x', '-C', dir], { input: tar });
    }
    return path.join(dir, 'internal/static/web');
}

/**
 * Runs in the page: adds the token to fetch and XHR calls to the page's own
 * origin, and nothing else. A header set this way is dropped by the browser
 * when a redirect leads to another origin; extraHTTPHeaders and
 * route.continue() headers would follow it there.
 */
function addToken({ origin, token }) {
    if (location.origin !== origin) return;
    const ours = (url) => new URL(url, location.href).origin === origin;
    const fetchAsIs = window.fetch.bind(window);
    window.fetch = (input, init) => {
        const request = new Request(input, init);
        if (ours(request.url)) request.headers.set('Authorization', 'Bearer ' + token);
        return fetchAsIs(request);
    };
    const { open, send } = XMLHttpRequest.prototype;
    const own = new WeakSet();
    XMLHttpRequest.prototype.open = function (method, url, ...rest) {
        open.call(this, method, url, ...rest);
        if (ours(url)) own.add(this);
        else own.delete(this);
    };
    XMLHttpRequest.prototype.send = function (body) {
        if (own.has(this)) this.setRequestHeader('Authorization', 'Bearer ' + token);
        return send.call(this, body);
    };
}

/**
 * A new context and page showing the upload page (or nothing yet, if blank),
 * served from root. Anything the page asks of another host is blocked and
 * fails the run (a redirect there can only be noticed, not blocked); call
 * check() after each step.
 */
async function openPage(browser, { baseURL, root, token, blank, initScript }) {
    const context = await browser.newContext({ serviceWorkers: 'block', acceptDownloads: true });
    try {
        let foreign = 0;
        const elsewhere = (u) => /^(https?|wss?):/.test(u) && new URL(u).origin !== baseURL;
        await H.routeWorkingTree(context, baseURL, root);
        // Registered last, so it sees every request first.
        await context.route('**/*', (route) => {
            if (!elsewhere(route.request().url())) return route.fallback();
            foreign++;
            return route.abort();
        });
        context.on('request', (r) => { if (r.redirectedFrom() && elsewhere(r.url())) foreign++; });
        const check = () => {
            if (foreign) throw new Error('refusing to run: the page tried to load something from another host');
        };
        if (token) await context.addInitScript(addToken, { origin: baseURL, token });
        if (initScript) await context.addInitScript(initScript);
        const page = await context.newPage();
        if (!blank) {
            // The page listens for files once it has read the server's settings and
            // asked who the visitor is, which shows one of these two controls.
            // (Waiting for an idle network never ends: a response is left unread.)
            await page.goto(baseURL + '/');
            const control = token ? 'userMenu' : 'accountLink';
            await page.waitForFunction((id) => !document.getElementById(id).classList.contains('hidden'), control);
        }
        check();
        return { context, page, check };
    } catch (e) {
        // The caller never gets the context, so it is closed here.
        await context.close().catch(() => {});
        throw e;
    }
}

async function webRun(browser, server, batch, encrypt, root) {
    const { baseURL, token } = server;
    const timeout = 120000 + batch.bytes / LINK_BYTES_PER_SEC * 3000;
    let link;
    let upload;
    {
        const uploaded = await server.take('uploads');
        let context;
        await thenAlways(async () => {
            let page;
            let check;
            ({ context, page, check } = await openPage(browser, { baseURL, root, token }));
            await page.evaluate((on) => {
                const t = document.getElementById('e2eEncryptionToggle');
                if (t && t.checked !== on) t.click();
                if (on && !(t && t.checked)) throw new Error('the page offers no encryption');
            }, encrypt);
            await page.setInputFiles('#fileInput', batch.files);
            await page.waitForSelector('#bundleFileList:not(.hidden)');
            await page.fill('#expirationHours', '1');
            await page.waitForFunction(() => !document.getElementById('uploadButton').disabled, null, { timeout: 30000 });
            upload = await timed(server, 'up', batch.bytes, async () => {
                await page.click('#uploadButton');
                const outcome = await page.waitForFunction(() => {
                    if (!document.getElementById('resultsSection').classList.contains('hidden')) return 'ok';
                    const toast = document.querySelector('.toast-error');
                    return toast ? toast.textContent : null;
                }, null, { timeout });
                const text = await outcome.jsonValue();
                check();
                if (text !== 'ok') throw new Error('upload failed: ' + text.trim());
            });
            link = await page.inputValue('#downloadUrl');
        }, async () => {
            try {
                if (context) await context.close();
            } finally {
                uploaded();
            }
        });
    }
    const { code, encrypted } = parseLink(link, baseURL);
    if (encrypted !== encrypt) throw new Error('the link\'s key is not what was asked for');
    await checkUploaded(server, code, batch, encrypt);

    const downloaded = await server.take('downloads');
    let context;
    let download;
    await thenAlways(async () => {
        // The context, routing and page are set up before the clock starts.
        let page;
        let check;
        ({ context, page, check } = await openPage(browser, {
            baseURL, root, token, blank: true,
            initScript: () => {
                window.__shared = null;
                navigator.canShare = () => true;
                navigator.share = async (data) => { window.__shared = data.files; };
            },
        }));
        download = await timed(server, 'down', batch.bytes, async () => {
            await page.goto(link);
            const outcome = await page.waitForFunction(() => {
                const button = document.getElementById('bundleSaveAllButton');
                if (button && !button.disabled) return 'ok';
                const error = document.querySelector('#bundleError:not(.hidden)');
                return error ? error.textContent : null;
            }, null, { timeout });
            const text = await outcome.jsonValue();
            check();
            if (text !== 'ok') throw new Error('download failed: ' + text);
        });
        await page.click('#bundleSaveAllButton');
        await page.waitForFunction(() => window.__shared !== null);
        verifyFiles(batch.expected, await page.evaluate(async () => {
            const out = [];
            for (const file of window.__shared) {
                const digest = await crypto.subtle.digest('SHA-256', await file.arrayBuffer());
                out.push([file.name, Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('')]);
            }
            return out;
        }));
        check();
    }, async () => {
        try {
            if (context) await context.close();
        } finally {
            downloaded();
        }
    });
    return { upload, download };
}

// ---------------------------------------------------------------- CLI client

/** The caller's environment without its server, token, key or proxy settings. */
function cliEnv(env, server) {
    const out = {};
    for (const [k, v] of Object.entries(env)) {
        // A proxy variable would also make the CLI encrypt on its own.
        if (!/^SAFESHARE_|_proxy$/i.test(k)) out[k] = v;
    }
    out.SAFESHARE_URL = server.baseURL;
    if (server.token) out.SAFESHARE_TOKEN = server.token;
    return out;
}

function runCLI(binary, args, env, input, timeout) {
    return new Promise((resolve, reject) => {
        const child = spawn(binary, args, { env, stdio: ['pipe', 'pipe', 'pipe'] });
        const kill = () => child.kill('SIGKILL');
        cleanups.push(kill);
        let stdout = '';
        let stderr = '';
        const timer = setTimeout(kill, timeout);
        child.stdout.on('data', (d) => { stdout += d; });
        child.stderr.on('data', (d) => { stderr += d; });
        child.stdin.on('error', () => { /* it exited without reading */ });
        child.stdin.end(input || '');
        const done = () => {
            clearTimeout(timer);
            const i = cleanups.indexOf(kill);
            if (i >= 0) cleanups.splice(i, 1);
        };
        child.on('error', (e) => { done(); reject(e); });
        child.on('close', (status, signal) => {
            done();
            if (status === 0) return resolve(stdout);
            // Not stdout: it may hold a link with its key.
            reject(new Error(`${args[0]} failed (${signal || 'exit ' + status}): ${redact(stderr).trim().slice(-600)}`));
        });
    });
}

/** The link from upload --json. The output holds its key, so errors never quote it. */
function uploadedLink(out) {
    try {
        return JSON.parse(out).url;
    } catch (e) {
        throw new Error(`the CLI's upload output is not the JSON expected (${out.length} characters)`);
    }
}

async function cliRun(env, server, batch, encrypt, binary, workDir) {
    const timeout = 120000 + batch.bytes / LINK_BYTES_PER_SEC * 3000;
    const childEnv = cliEnv(env, server);
    let link;
    const uploaded = await server.take('uploads');
    const upload = await thenAlways(() => timed(server, 'up', batch.bytes, async () => {
        const out = await runCLI(binary, ['upload', '--bundle', '--json', '--no-progress', '--expires', '1',
            encrypt ? '--encrypt' : '--no-encrypt', ...batch.files], childEnv, '', timeout);
        link = uploadedLink(out);
    }), uploaded);
    const { code, encrypted } = parseLink(link, server.baseURL);
    if (encrypted !== encrypt) throw new Error('the link\'s key is not what was asked for');
    await checkUploaded(server, code, batch, encrypt);

    const dir = fs.mkdtempSync(path.join(workDir, 'dl-'));
    try {
        const downloaded = await server.take('downloads');
        // The link goes in on stdin, so an encrypted bundle's key is not in the process list.
        const download = await thenAlways(() => timed(server, 'down', batch.bytes, () =>
            runCLI(binary, ['download', '--json', '--no-progress', '-', dir], childEnv, link + '\n', timeout)), downloaded);
        verifyFiles(batch.expected, fs.readdirSync(dir).map((n) => [n, sha256(fs.readFileSync(path.join(dir, n)))]));
        return { upload, download };
    } finally {
        fs.rmSync(dir, { recursive: true, force: true });
    }
}

// ---------------------------------------------------------------- main

const median = (values) => {
    const s = values.slice().sort((a, b) => a - b);
    const mid = s.length >> 1;
    return s.length % 2 ? s[mid] : (s[mid - 1] + s[mid]) / 2;
};
const spread = (values) => Math.max(...values) - Math.min(...values);

function printTable(batch, client, times) {
    say(`\nRuns: old ${times.old.length}, new ${times.new.length}. Spread is slowest minus fastest (old / new); ratio is old / new, above 1 means new is faster.\n`);
    say('| Batch | Direction | Client | Median old (s) | Median new (s) | Spread (s) | Ratio |');
    say('|---|---|---|---|---|---|---|');
    for (const direction of ['upload', 'download']) {
        const old = times.old.map((t) => t[direction]);
        const next = times.new.map((t) => t[direction]);
        const cells = [median(old).toFixed(2), median(next).toFixed(2),
            spread(old).toFixed(2) + ' / ' + spread(next).toFixed(2), (median(old) / median(next)).toFixed(2)];
        say(`| ${batch} | ${direction} | ${client} | ${cells.join(' | ')} |`);
    }
}

async function main(argv, env) {
    const { values } = parseArgs({
        args: argv,
        options: {
            'target': { type: 'string' },
            'client': { type: 'string' },
            'batch': { type: 'string' },
            'old': { type: 'string' },
            'new': { type: 'string' },
            'runs': { type: 'string', default: '3' },
            'max-files-per-hour': { type: 'string', default: '45' },
            'check-proxy': { type: 'boolean', default: false },
        },
    });
    if (values['check-proxy']) return await checkProxy() ? 0 : 1;

    const { target, client, batch: batchName } = values;
    if (!['local', 'live'].includes(target)) throw new Error('--target must be local or live');
    if (!['web', 'cli'].includes(client)) throw new Error('--client must be web or cli');
    if (!Object.hasOwn(BATCHES, batchName || '')) throw new Error('--batch must be A, A-enc, A10, B, B10 or C');
    if (!values.old || !values.new) throw new Error('--old and --new are required');
    const runs = Number(values.runs);
    const maxFiles = Number(values['max-files-per-hour']);
    if (!Number.isInteger(runs) || runs < 1) throw new Error('--runs must be a positive whole number');
    if (!Number.isInteger(maxFiles) || maxFiles < 1) throw new Error('--max-files-per-hour must be a positive whole number');
    const live = target === 'live' ? liveSettings(env) : null;
    const { count, encrypt = false } = BATCHES[batchName];
    const cap = live ? hourlyCap(maxFiles) : null;
    if (live && count > maxFiles) throw new Error(`batch ${batchName} has ${count} files, more than --max-files-per-hour ${maxFiles}`);

    if (cap) cleanups.push(await cap.lock());

    const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bundle-timing-'));
    cleanups.push(() => fs.rmSync(workDir, { recursive: true, force: true, maxRetries: 5 }));

    const clients = {};
    for (const side of ['old', 'new']) {
        if (client === 'web') {
            clients[side] = webRootFor(values[side], workDir);
        } else {
            clients[side] = path.resolve(values[side]);
            const version = execFileSync(clients[side], ['--version'], { env: {} }).toString().trim();
            say(`${side}: ${version}`);
        }
    }

    let server;
    if (live) {
        server = { baseURL: live.url, directURL: live.url, token: live.token, lanes: null };
        const r = await fetch(server.directURL + '/api/config', { redirect: 'error' });
        if (!r.ok) throw new Error('server config: HTTP ' + r.status);
        const config = await r.json();
        say(`server: live, version ${config.version}`);
        if (count > (config.max_files_per_bundle || 10)) {
            throw new Error(`the server allows ${config.max_files_per_bundle || 10} files per bundle, batch ${batchName} has ${count}`);
        }
    } else {
        server = await startLocalServer(workDir);
    }
    // Before each transfer; only live counts and may wait.
    server.take = cap ? (kind) => cap.take(kind, count) : async () => () => {};

    let browser = null;
    if (client === 'web') {
        const { chromium } = H.loadPlaywright();
        // Playwright's and Chromium's temp files go in the work directory, so
        // they are removed with it even when interrupted during start-up.
        const tmp = process.env.TMPDIR;
        process.env.TMPDIR = workDir;
        try {
            // Signals are handled here, so that cleanup also runs.
            browser = await chromium.launch({ chromiumSandbox: false, handleSIGINT: false, handleSIGTERM: false, handleSIGHUP: false });
        } finally {
            if (tmp === undefined) delete process.env.TMPDIR;
            else process.env.TMPDIR = tmp;
        }
    }

    const batch = makeBatch(workDir, batchName);
    say(`batch ${batchName}: ${count} files, ${(batch.bytes / MiB).toFixed(1)} MB${encrypt ? ', encrypted' : ''}, ${client}, ${runs} run(s) per side`);
    const times = { old: [], new: [] };
    try {
        for (let run = 1; run <= runs; run++) {
            // Alternate which side goes first, so neither always follows the
            // other. With an odd number of runs old still goes first once more.
            for (const side of run % 2 ? ['old', 'new'] : ['new', 'old']) {
                say(`run ${run}/${runs} ${side} ...`);
                const t = client === 'web'
                    ? await webRun(browser, server, batch, encrypt, clients[side])
                    : await cliRun(env, server, batch, encrypt, clients[side], workDir);
                times[side].push(t);
                say(`run ${run}/${runs} ${side}: upload ${t.upload.toFixed(2)} s, download ${t.download.toFixed(2)} s, ${count} files intact`);
            }
        }
    } finally {
        if (browser) await browser.close();
    }
    printTable(batchName, client, times);
    return 0;
}

if (require.main === module) {
    const fail = (e) => {
        say('FAILED: ' + (e && e.message || e));
        process.exit(1);
    };
    process.on('exit', cleanup);
    for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(signal, () => process.exit(130));
    process.on('uncaughtException', fail);
    process.on('unhandledRejection', fail);
    main(process.argv.slice(2), process.env).then((status) => process.exit(status), fail);
}
