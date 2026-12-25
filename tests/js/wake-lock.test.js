// Browser test: the screen is kept awake during transfers, and only then.
// Run with SAFESHARE_BROWSER_TESTS=1 (see bundle-harness.js).

const H = require('./bundle-harness');
H.requireBrowserTests('wake-lock.test.js');

// Runs in the page before its scripts. Counts screen locks; like a browser,
// drops them when the page is hidden. mode: 'grant', 'reject' or 'missing'.
function stubWakeLock(mode) {
    const w = window.__wake = { requests: 0, releases: 0, active: 0, holds: 0, letGos: 0, defer: false, pending: [] };
    const locks = new Set();
    let visibility = 'visible';
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => visibility });
    w.setVisibility = (value) => {
        visibility = value;
        if (value === 'hidden') Array.from(locks).forEach((lock) => lock.drop());
        document.dispatchEvent(new Event('visibilitychange'));
    };

    const makeLock = () => {
        const lock = new EventTarget();
        lock.released = false;
        lock.drop = () => {
            if (lock.released) return;
            lock.released = true;
            locks.delete(lock);
            w.active--;
            lock.dispatchEvent(new Event('release'));
        };
        lock.release = async () => { w.releases++; lock.drop(); };
        locks.add(lock);
        w.active++;
        return lock;
    };
    const wakeLock = {
        request: () => {
            w.requests++;
            if (mode === 'reject') return Promise.reject(new DOMException('refused', 'NotAllowedError'));
            if (w.defer) return new Promise((resolve, reject) => w.pending.push({ grant: () => resolve(makeLock()), refuse: () => reject(new DOMException('hidden', 'NotAllowedError')) }));
            return Promise.resolve(makeLock());
        },
    };
    // Count the page's own calls too: an extra release never reaches the browser.
    let counted;
    Object.defineProperty(window, 'SafeShareWakeLock', {
        configurable: true,
        get: () => counted,
        set: (api) => {
            counted = {
                hold: () => { w.holds++; api.hold(); },
                release: () => { w.letGos++; api.release(); },
            };
        },
    });
    Object.defineProperty(navigator, 'wakeLock', { configurable: true, value: mode === 'missing' ? undefined : wakeLock });
}

async function openPage(browser, url, { mode = 'grant', ceiling = 0, setup } = {}) {
    const context = await H.newBrowserContext(browser, new URL(url).origin);
    await context.addInitScript(stubWakeLock, mode);
    if (ceiling) await context.addInitScript((n) => { window.SafeShareBundleMemoryCeiling = n; }, ceiling);
    if (setup) await setup(context);
    const page = await context.newPage();
    const problems = [];
    page.on('console', (m) => { if (m.type() === 'error' && !m.text().startsWith('Failed to load resource')) problems.push(m.text()); });
    page.on('pageerror', (e) => problems.push(String(e)));
    await page.goto(url);
    return { context, page, problems };
}

const wake = (page) => page.evaluate(() => ({ requests: window.__wake.requests, releases: window.__wake.releases, active: window.__wake.active, holds: window.__wake.holds, letGos: window.__wake.letGos }));
const settle = (page) => page.evaluate(() => new Promise((resolve) => setTimeout(resolve, 50)));

async function waitFor(page, fn) {
    return page.waitForFunction(fn, null, { timeout: 15000 }).then(() => true, () => false);
}

async function checkReleased(page, name, requests = 1) {
    await waitFor(page, () => window.__wake.active === 0);
    await settle(page);
    const w = await wake(page);
    H.check(name + ': released after, one hold in all', w.active === 0 && w.requests === requests && w.releases === requests, JSON.stringify(w));
    H.check(name + ': every hold has one release', w.holds > 0 && w.holds === w.letGos, JSON.stringify(w));
}

// Records whether the lock was held while the matching requests were in flight.
async function recordHeld(page, url, respond = (route) => route.continue()) {
    const held = [];
    await page.route(url, async (route) => {
        await settle(page);
        held.push((await wake(page)).active);
        await respond(route, held.length);
    });
    return held;
}

function checkHeld(name, held) {
    H.check(name + ': held during', held.length > 0 && held.every((n) => n === 1), JSON.stringify(held));
}

async function chooseFiles(page, paths, e2e = false) {
    await page.evaluate((e2e) => {
        const toggle = document.getElementById('e2eEncryptionToggle');
        if (toggle && toggle.checked !== e2e) toggle.click();
    }, e2e);
    await page.setInputFiles('#fileInput', paths);
    await page.waitForFunction(() => !document.getElementById('uploadButton').disabled);
}

async function uploadedLink(page) {
    await page.waitForSelector('#resultsSection:not(.hidden)', { timeout: 30000 });
    return page.inputValue('#downloadUrl');
}

async function makeLink(browser, baseURL, paths, password = '') {
    const { context, page } = await openPage(browser, baseURL + '/');
    await chooseFiles(page, paths, true);
    await page.evaluate((pw) => { document.getElementById('uploadPassword').value = pw; }, password);
    await page.click('#uploadButton');
    const link = await uploadedLink(page);
    await context.close();
    return link;
}

async function testCounting(browser, base) {
    const { context, page, problems } = await openPage(browser, base + '/');
    const present = await page.evaluate(() => !!window.SafeShareWakeLock);
    H.check('SafeShareWakeLock is loaded', present);
    if (!present) { await context.close(); return; }
    const call = async (...names) => {
        await page.evaluate((names) => names.forEach((n) => window.SafeShareWakeLock[n]()), names);
        await settle(page);
        return wake(page);
    };
    const show = async (...values) => {
        for (const value of values) {
            await page.evaluate((v) => window.__wake.setVisibility(v), value);
            await settle(page);
        }
        return wake(page);
    };

    let w = await call('release');
    H.check('release below zero does nothing', w.requests === 0 && w.releases === 0, JSON.stringify(w));
    w = await call('hold', 'hold');
    H.check('two holds make one request', w.requests === 1 && w.active === 1, JSON.stringify(w));
    w = await call('release');
    H.check('the first release keeps the lock', w.active === 1 && w.releases === 0, JSON.stringify(w));

    w = await show('hidden');
    H.check('hidden: no request while hidden', w.requests === 1 && w.active === 0, JSON.stringify(w));
    w = await show('visible');
    H.check('visible again while held: exactly one new request', w.requests === 2 && w.active === 1, JSON.stringify(w));
    w = await call('release');
    H.check('the last release lets go', w.active === 0 && w.releases === 1, JSON.stringify(w));
    w = await show('hidden', 'visible');
    H.check('visible again after release: no request', w.requests === 2, JSON.stringify(w));

    await show('hidden');
    w = await call('hold');
    H.check('held while hidden: waits', w.requests === 2, JSON.stringify(w));
    w = await show('visible');
    H.check('held while hidden: requested once visible', w.requests === 3 && w.active === 1, JSON.stringify(w));
    await call('release');

    await page.evaluate(() => { window.__wake.defer = true; });
    await call('hold', 'release');
    await page.evaluate(() => window.__wake.pending.shift().grant());
    await settle(page);
    w = await wake(page);
    H.check('released while pending: let go on arrival', w.requests === 4 && w.active === 0 && w.releases === 3, JSON.stringify(w));

    await call('hold', 'release', 'hold');
    await page.evaluate(() => window.__wake.pending.shift().grant());
    await settle(page);
    w = await wake(page);
    H.check('held again while pending: one request, lock kept', w.requests === 5 && w.active === 1, JSON.stringify(w));
    await call('release');

    await call('hold');
    await show('hidden', 'visible');
    w = await page.evaluate(() => {
        window.__wake.defer = false;
        window.__wake.pending.shift().refuse();
    }).then(() => settle(page)).then(() => wake(page));
    H.check('shown again while pending, then refused: asked once more', w.requests === 7 && w.active === 1, JSON.stringify(w));
    await call('release');
    H.check('counting: no errors', problems.length === 0, JSON.stringify(problems));
    await context.close();
}

async function testUploads(browser, base, chunkedBase, files) {
    {
        const { context, page } = await openPage(browser, base + '/');
        await page.evaluate(() => {
            const button = document.getElementById('uploadButton');
            button.disabled = false;
            button.click();
        });
        await settle(page);
        H.check('nothing selected: no lock taken', (await wake(page)).requests === 0);
        await context.close();
    }

    for (const e2e of [false, true]) {
        const name = 'simple upload (e2e=' + e2e + ')';
        const { context, page } = await openPage(browser, base + '/');
        const held = await recordHeld(page, '**/api/upload');
        await chooseFiles(page, files.small, e2e);
        await page.click('#uploadButton');
        await uploadedLink(page);
        checkHeld(name, held);
        await checkReleased(page, name);
        await context.close();
    }

    {
        const { context, page } = await openPage(browser, base + '/');
        await chooseFiles(page, files.small, true);
        await page.evaluate(() => { window.SafeShareCrypto.encryptFile = async () => { throw new Error('boom'); }; });
        await page.click('#uploadButton');
        await page.waitForSelector('.toast-error');
        await checkReleased(page, 'encryption failed');
        await context.close();
    }

    const failures = {
        'JSON error': (route) => route.fulfill({ status: 500, contentType: 'application/json', body: '{"error":"boom"}' }),
        'non-JSON error page': (route) => route.fulfill({ status: 502, contentType: 'text/html', body: '<h1>Bad gateway</h1>' }),
        'unreadable 201': (route) => route.fulfill({ status: 201, contentType: 'text/html', body: '<h1>hi</h1>' }),
        'network error': (route) => route.abort(),
    };
    for (const [kind, respond] of Object.entries(failures)) {
        const name = 'failed upload, ' + kind;
        const { context, page } = await openPage(browser, base + '/');
        const held = await recordHeld(page, '**/api/upload', respond);
        await chooseFiles(page, files.small);
        await page.click('#uploadButton');
        await waitFor(page, () => window.__wake.requests > 0);
        await waitFor(page, () => window.__wake.active === 0);
        checkHeld(name, held);
        await checkReleased(page, name);
        const toasts = await page.$$eval('.toast-error', (els) => els.map((e) => e.textContent));
        const message = kind === 'JSON error' ? 'boom' : 'Upload failed. Please try again.';
        H.check(name + ': explained once', toasts.length === 1 && toasts[0].includes(message), JSON.stringify(toasts));
        H.check(name + ': the upload button works again', await page.isEnabled('#uploadButton'));
        if (await page.isEnabled('#uploadButton')) {
            await page.unroute('**/api/upload');
            await page.click('#uploadButton');
            await uploadedLink(page);
        }
        await context.close();
    }

    {
        const name = 'result that cannot be displayed';
        const { context, page } = await openPage(browser, base + '/');
        await chooseFiles(page, files.small);
        await page.evaluate(() => document.getElementById('claimCode').remove());
        await page.click('#uploadButton');
        await page.waitForSelector('.toast-warning');
        await checkReleased(page, name);
        H.check(name + ': not reported as a failed upload', (await page.$$('.toast-error')).length === 0);
        await context.close();
    }

    for (const [kind, url, baseURL, path] of [
        ['simple', '**/api/upload', base, files.small],
        ['chunked', '**/api/upload/chunk/**', chunkedBase, files.big],
        ['chunked, while the server assembles', '**/api/upload/status/**', chunkedBase, files.big],
    ]) {
        const name = 'cancelled upload, ' + kind;
        const { context, page } = await openPage(browser, baseURL + '/');
        const held = await recordHeld(page, url, () => { /* never answered */ });
        const inFlight = page.waitForRequest(url, { timeout: 15000 });
        await chooseFiles(page, path);
        await page.click('#uploadButton');
        await inFlight;
        for (let i = 0; i < 100 && held.length === 0; i++) await settle(page);
        checkHeld(name, held);
        await page.click('#removeFileButton');
        await checkReleased(page, name);
        await context.close();
    }

    {
        const name = 'chunked upload';
        const { context, page } = await openPage(browser, chunkedBase + '/');
        const chunks = await recordHeld(page, '**/api/upload/chunk/**');
        const polls = await recordHeld(page, '**/api/upload/status/**', (route, n) => (n === 1
            ? route.fulfill({ status: 200, contentType: 'application/json', body: '{"status":"processing"}' })
            : route.continue()));
        await chooseFiles(page, files.big);
        await page.click('#uploadButton');
        await uploadedLink(page);
        checkHeld(name + ', sending', chunks);
        checkHeld(name + ', server assembling', polls);
        H.check(name + ': polled more than once', polls.length > 1, polls.length + ' polls');
        await checkReleased(page, name);
        await context.close();
    }

    {
        const name = 'bundle upload';
        const { context, page } = await openPage(browser, base + '/');
        const held = await recordHeld(page, '**/api/upload');
        const publish = await recordHeld(page, '**/api/bundles/*/publish');
        await chooseFiles(page, files.pair);
        await page.click('#uploadButton');
        await uploadedLink(page);
        checkHeld(name, held.concat(publish));
        await checkReleased(page, name);
        await context.close();
    }

    {
        const name = 'bundle upload, unreadable success page';
        const { context, page } = await openPage(browser, base + '/');
        await page.route('**/api/upload', (route) => route.fulfill({ status: 201, contentType: 'text/html', body: '<h1>hi</h1>' }));
        await chooseFiles(page, files.pair);
        await page.click('#uploadButton');
        await waitFor(page, () => document.querySelector('.toast-error'));
        await checkReleased(page, name);
        await context.close();
    }
}

async function testWithoutLock(browser, base, files) {
    const blockScript = (context) => context.route('**/assets/wake-lock.js', (route) => route.abort());
    for (const [name, options] of [
        ['lock refused', { mode: 'reject' }],
        ['lock not supported', { mode: 'missing' }],
        ['wake-lock.js failed to load', { setup: blockScript }],
    ]) {
        const { context, page, problems } = await openPage(browser, base + '/', options);
        await chooseFiles(page, files.small);
        await page.click('#uploadButton');
        const link = await uploadedLink(page);
        H.check(name + ': the upload completes', /\/api\/claim\//.test(link) || link.includes('/claim'), link);
        await settle(page);
        const warnings = await page.$$eval('.toast-error, .toast-warning, .toast-info', (els) => els.map((e) => e.textContent));
        H.check(name + ': no message', warnings.length === 0, JSON.stringify(warnings));
        H.check(name + ': no console error', problems.length === 0, JSON.stringify(problems));
        if (options.mode === 'reject') H.check(name + ': it was asked for', (await wake(page)).requests === 1);
        await context.close();
    }
}

async function testDownloads(browser, base, files) {
    {
        const name = 'encrypted single download';
        const link = await makeLink(browser, base, files.small);
        const { context, page } = await openPage(browser, base + '/');
        const held = await recordHeld(page, /\/api\/claim\/[^/]+$/);
        const download = page.waitForEvent('download', { timeout: 15000 });
        await page.goto('about:blank');
        await page.goto(link);
        await download;
        checkHeld(name, held);
        await checkReleased(page, name);
        await context.close();
    }

    {
        const name = 'encrypted download with a password';
        const link = await makeLink(browser, base, files.small, 'pw');
        const { context, page } = await openPage(browser, base + '/');
        const held = await recordHeld(page, /\/api\/claim\/[^/]+$/);
        await page.goto('about:blank');
        await page.goto(link);
        await page.waitForSelector('#e2eDecryptPasswordSection:not(.hidden)');
        await settle(page);
        H.check(name + ': not held while waiting for the password', (await wake(page)).active === 0, JSON.stringify(await wake(page)));
        await page.fill('#e2eDecryptPassword', 'wrong');
        await page.click('#e2eDecryptPasswordSubmit');
        await page.waitForSelector('#e2eDecryptRetry:not(.hidden)');
        checkHeld(name, held);
        await checkReleased(page, name + ' (refused)', 2);
        await context.close();
    }

    {
        const name = 'one file saved from a large encrypted bundle';
        const link = await makeLink(browser, base, files.pair);
        const { context, page } = await openPage(browser, link, { ceiling: 1 });
        const held = await recordHeld(page, '**/api/bundle/*/files/*');
        const save = '#bundleReceiveList li[data-position="0"] button.bundle-save';
        await page.waitForSelector(save + ':not([disabled])');
        H.check(name + ': nothing held before Save', (await wake(page)).requests === 0);
        const download = page.waitForEvent('download', { timeout: 15000 });
        await page.click(save);
        await download;
        checkHeld(name, held);
        await checkReleased(page, name);

        await page.unroute('**/api/bundle/*/files/*');
        await page.route('**/api/bundle/*/files/*', (route) => route.fulfill({ status: 503, body: 'busy' }));
        await page.click(save);
        await page.waitForSelector('#bundleError:not(.hidden)');
        await checkReleased(page, name + ', then one that fails', 2);
        await context.close();
    }
}

async function testDecryptOverlay(browser, base, files) {
    const infoOf = (page) => {
        const codes = [];
        page.on('request', (r) => {
            const m = /\/api\/claim\/([^/]+)\/info$/.exec(r.url());
            if (m) codes.push(m[1]);
        });
        return codes;
    };
    const claimOf = (link) => /#\/claim\/([^/]+)\/key\//.exec(link)[1];
    const fileRequest = /\/api\/claim\/[^/]+$/;
    const refuse = (route) => route.fulfill({ status: 503, contentType: 'application/json', body: '{"error":"busy"}' });
    const failed = (page) => page.waitForSelector('#e2eDecryptRetry:not(.hidden)', { timeout: 10000 }).then(() => true, () => false);

    const protectedLink = await makeLink(browser, base, files.small, 'pw');
    for (const [name, password] of [['password prompt cancelled', ''], ['correct password', 'pw']]) {
        const { context, page } = await openPage(browser, protectedLink);
        await page.waitForSelector('#e2eDecryptPasswordSection:not(.hidden)');
        const download = password && page.waitForEvent('download', { timeout: 15000 });
        await page.fill('#e2eDecryptPassword', password);
        await page.click('#e2eDecryptPasswordSubmit');
        await download;
        await page.waitForSelector('#e2eDecryptOverlay', { state: 'hidden' });
        await checkReleased(page, name, 2);
        await context.close();
    }

    const links = [await makeLink(browser, base, files.small), await makeLink(browser, base, files.small)];
    {
        const name = 'Try Again after two failures';
        let left = 2;
        const { context, page } = await openPage(browser, base + '/');
        const infos = infoOf(page);
        await page.route(fileRequest, (route) => (left-- > 0 ? refuse(route) : route.continue()));
        await page.goto('about:blank');
        await page.goto(links[0]);
        await failed(page);
        await page.click('#e2eDecryptRetry');
        H.check(name + ': offered again after the second failure', await failed(page));
        const download = page.waitForEvent('download', { timeout: 10000 }).then(() => true, () => false);
        await page.click('#e2eDecryptRetry');
        H.check(name + ': the third attempt downloads the file', await download);
        H.check(name + ': one info request per attempt', infos.length === 3, infos.length + ' requests');
        await checkReleased(page, name, 3);
        await context.close();
    }

    {
        const name = 'overlay opened again';
        const { context, page } = await openPage(browser, base + '/');
        const infos = infoOf(page);
        await page.route(fileRequest, refuse);
        await page.evaluate(() => {
            const original = history.replaceState;
            window.__replaced = 0;
            history.replaceState = function () { window.__replaced++; return original.apply(this, arguments); };
        });
        const open = async (link) => {
            await page.click('#pickupTabButton');
            await page.fill('#claimCodeInput', claimOf(link));
            await page.click('#retrieveButton');
            await page.waitForSelector('#e2eKeyPrompt:not(.hidden)');
            await page.fill('#e2eKeyInput', link);
            await page.click('#downloadButton');
            await failed(page);
        };
        const closeOnce = async (label) => {
            await page.evaluate(() => { window.__replaced = 0; });
            await page.click('#e2eDecryptClose');
            H.check(name + ': ' + label, await page.isHidden('#e2eDecryptOverlay') && await page.evaluate(() => window.__replaced) === 1,
                await page.evaluate(() => window.__replaced) + ' runs');
        };

        await open(links[0]);
        await closeOnce('Close runs once');
        await open(links[1]);
        infos.length = 0;
        await page.click('#e2eDecryptRetry');
        await settle(page);
        await failed(page);
        H.check(name + ': Try Again fetches only the new file', JSON.stringify(infos) === JSON.stringify([claimOf(links[1])]), JSON.stringify(infos));

        await page.unroute(fileRequest);
        const download = page.waitForEvent('download', { timeout: 10000 }).catch(() => {});
        await page.click('#e2eDecryptRetry', { timeout: 5000 }).catch(() => {});
        await download;
        await page.waitForSelector('#e2eDecryptOverlay', { state: 'hidden', timeout: 5000 }).catch(() => {});
        if (await page.isHidden('#e2eDecryptOverlay')) {
            await page.route(fileRequest, refuse);
            await open(links[0]);
            await closeOnce('Close runs once after an overlay that was never closed');
        } else {
            H.check(name + ': the overlay closes itself after the download', false);
        }
        await context.close();
    }
}

(async () => {
    const { chromium } = H.loadPlaywright();
    const server = await H.startServer();
    const chunked = await H.startServer({ CHUNKED_UPLOAD_THRESHOLD: '1024' });
    const browser = await chromium.launch({ chromiumSandbox: false });
    const [one, two, big] = H.makeFiles([['one.png', H.PNG_1PX], ['two.txt', 'second file'], ['big.bin', Buffer.alloc(300 * 1024, 7)]]);
    const files = { small: [one], pair: [one, two], big: [big] };

    try {
        await testCounting(browser, server.baseURL);
        await testUploads(browser, server.baseURL, chunked.baseURL, files);
        await testWithoutLock(browser, server.baseURL, files);
        await testDownloads(browser, server.baseURL, files);
        await testDecryptOverlay(browser, server.baseURL, files);
    } finally {
        await browser.close();
        chunked.stop();
        server.stop();
    }
    H.finish();
})().catch((e) => { console.log('FAIL ' + (e && e.stack || e)); process.exit(1); });
