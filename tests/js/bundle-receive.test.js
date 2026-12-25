// Browser test: the bundle receive page (#/bundle/CODE[/key/KEY]).
// Run with SAFESHARE_BROWSER_TESTS=1 (see bundle-harness.js).

const H = require('./bundle-harness');
H.requireBrowserTests('bundle-receive.test.js');

// Create and publish a plain bundle through the API.
async function apiBundle(baseURL, files, settings = {}) {
    const create = await fetch(baseURL + '/api/bundles', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(Object.assign({ file_count: files.length }, settings)),
    });
    const draft = await create.json();
    for (let i = 0; i < files.length; i++) {
        const form = new FormData();
        form.append('file', new Blob([files[i][1]]), files[i][0]);
        form.append('bundle_id', String(draft.bundle_id));
        form.append('bundle_position', String(i));
        const r = await fetch(baseURL + '/api/upload', { method: 'POST', headers: { 'X-Bundle-Upload-Token': draft.upload_token }, body: form });
        if (r.status !== 201) throw new Error('member upload: ' + r.status + ' ' + await r.text());
    }
    const pub = await fetch(baseURL + '/api/bundles/' + draft.bundle_id + '/publish', {
        method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Bundle-Upload-Token': draft.upload_token }, body: '{}',
    });
    if (!pub.ok) throw new Error('publish: ' + pub.status);
    return draft.bundle_code;
}

// Create an encrypted bundle through the upload page; returns its link.
async function e2eBundleViaPage(browser, baseURL, paths, hideFilename = true) {
    const context = await H.newBrowserContext(browser, baseURL);
    const page = await context.newPage();
    await page.goto(baseURL + '/');
    await page.evaluate((hideFilename) => {
        const t = document.getElementById('e2eEncryptionToggle');
        if (t && !t.checked) t.click();
        const h = document.getElementById('e2eHideFilenameToggle');
        if (h && h.checked !== hideFilename) h.click();
    }, hideFilename);
    await page.setInputFiles('#fileInput', paths);
    await page.waitForFunction(() => !document.getElementById('uploadButton').disabled);
    await page.click('#uploadButton');
    await page.waitForSelector('#resultsSection:not(.hidden)', { timeout: 30000 });
    const link = await page.inputValue('#downloadUrl');
    await context.close();
    return link;
}

// Open a link with navigator.share stubbed; returns page, file request log and context.
async function openReceive(browser, baseURL, link) {
    const context = await H.newBrowserContext(browser, baseURL);
    await context.addInitScript(() => {
        window.__shared = null;
        navigator.canShare = () => true;
        navigator.share = async (data) => { window.__shared = data.files.map((f) => f.name + ':' + f.size); };
    });
    const page = await context.newPage();
    const fileRequests = [];
    page.on('request', (r) => { if (/\/api\/bundle\/[^/]+\/files\/\d+/.test(r.url())) fileRequests.push(r.url()); });
    await page.goto(link);
    await page.waitForSelector('#bundleView:not(.hidden)');
    return { context, page, fileRequests };
}

const FILE_URL = /\/api\/bundle\/[^/]+\/files\/(\d+)$/;
const positionOf = (url) => Number(FILE_URL.exec(url)[1]);
const saveButton = (position) => '#bundleReceiveList li[data-position="' + position + '"] button.bundle-save';
const HOURLY = 'The hourly download limit for your connection was reached. Try again in about an hour.';
const NOT_FOUND = 'These files were not found or have expired. Files are deleted automatically after their expiration time. Ask the sender for a new link if you still need them.';
const LIMIT_REACHED = 'A file has reached its download limit or is no longer available.';
const KEPT = ' Files already downloaded are kept while this page stays open.';

function busy(route, status, code, retryAfter) {
    const headers = retryAfter === undefined ? {} : { 'Retry-After': String(retryAfter) };
    return route.fulfill({ status, contentType: 'application/json', headers, body: JSON.stringify({ error: 'busy', code }) });
}

// Open a link with file requests answered by respond(route, position, attempt)
// and counted, every status text recorded, and screen locks counted.
// fastTimers: the receive page's own waits are recorded, then cut short.
async function openWatched(browser, baseURL, link, { respond, ceiling, fastTimers } = {}) {
    const context = await H.newBrowserContext(browser, baseURL);
    if (fastTimers) {
        await context.addInitScript(() => {
            window.__waits = [];
            const original = window.setTimeout;
            window.setTimeout = (fn, ms, ...args) => {
                if (!/bundle-receive\.js/.test(new Error().stack)) return original(fn, ms, ...args);
                window.__waits.push(ms);
                return original(fn, 10, ...args);
            };
        });
    }
    await context.addInitScript((ceiling) => {
        if (ceiling) window.SafeShareBundleMemoryCeiling = ceiling;
        window.__shared = null;
        navigator.canShare = () => true;
        navigator.share = async (data) => { window.__shared = data.files.map((f) => f.name); };
        const wake = window.__wake = { active: 0, requests: 0 };
        Object.defineProperty(navigator, 'wakeLock', { configurable: true, value: {
            request: async () => {
                wake.requests++;
                wake.active++;
                const lock = { released: false, release: async () => { if (!lock.released) { lock.released = true; wake.active--; } } };
                return lock;
            },
        } });
        window.__statuses = [];
        document.addEventListener('DOMContentLoaded', () => {
            const status = document.getElementById('bundleStatus');
            if (!status) return; // the blank page before the link opens
            new MutationObserver(() => window.__statuses.push(status.textContent)).observe(status, { childList: true, characterData: true, subtree: true });
        });
    }, ceiling);
    const page = await context.newPage();
    const requests = [];
    const times = [];
    const held = [];
    const problems = [];
    const downloads = [];
    page.on('pageerror', (e) => problems.push(String(e)));
    page.on('download', (d) => downloads.push(d.suggestedFilename()));
    await context.route(FILE_URL, async (route) => {
        const position = positionOf(route.request().url());
        requests.push(position);
        times.push(Date.now());
        const attempt = requests.filter((p) => p === position).length;
        await page.waitForTimeout(20);
        held.push(await wakeActive(page));
        return respond ? respond(route, position, attempt) : route.continue();
    });
    await page.goto(link);
    await page.waitForSelector('#bundleView:not(.hidden)');
    return { context, page, requests, times, held, problems, downloads };
}

const wakeActive = (page) => page.evaluate(() => window.__wake.active);
const allReady = (page) => page.waitForFunction(() => !document.getElementById('bundleSaveAllButton').disabled, null, { timeout: 15000 }).then(() => true, () => false);
const errorShown = async (page) => {
    await page.waitForSelector('#bundleError:not(.hidden)', { timeout: 15000 });
    return page.textContent('#bundleError');
};
const savesEnabled = async (page) => (await page.$$('#bundleReceiveList button.bundle-save:not([disabled])')).length;

async function checkLock(page, name, held) {
    await page.waitForTimeout(50);
    const wake = await page.evaluate(() => window.__wake);
    H.check(name + ': screen kept awake while fetching', held.length > 0 && held.every((n) => n === 1), JSON.stringify(held));
    H.check(name + ': screen lock released after', wake.active === 0 && wake.requests > 0, JSON.stringify(wake));
}

async function testFetching(browser, base) {
    const eight = [];
    for (let i = 0; i < 8; i++) eight.push(['f' + i + '.txt', 'file ' + i]);
    const three = eight.slice(0, 3);

    {
        const code = await apiBundle(base, eight);
        const { context, page, requests, held } = await openWatched(browser, base, base + '/#/bundle/' + code);
        await allReady(page);
        const counts = (await page.evaluate(() => window.__statuses)).filter((t) => /^Got /.test(t));
        const want = eight.map((f, i) => 'Got ' + i + ' of 8 files...');
        H.check('status counts the files fetched', JSON.stringify(counts) === JSON.stringify(want), JSON.stringify(counts));
        H.check('eight files: each requested once', requests.length === 8, JSON.stringify(requests));
        await page.click('#bundleSaveAllButton');
        await page.waitForFunction(() => window.__shared !== null);
        const shared = await page.evaluate(() => window.__shared);
        H.check('eight files: Save all keeps the bundle order', JSON.stringify(shared) === JSON.stringify(eight.map((f) => f[0])), JSON.stringify(shared));
        await checkLock(page, 'success', held);
        await context.close();
    }

    for (const [status, errorCode] of [[429, 'TOO_MANY_INFLIGHT'], [503, 'SERVER_BUSY']]) {
        const name = 'busy once (' + status + ')';
        const code = await apiBundle(base, three);
        const { context, page, requests, times, held } = await openWatched(browser, base, base + '/#/bundle/' + code, {
            respond: (route, position, attempt) => (position === 1 && attempt === 1 ? busy(route, status, errorCode, 1) : route.continue()),
        });
        H.check(name + ': finishes', await allReady(page));
        H.check(name + ': only the busy file is asked for again', JSON.stringify(requests) === JSON.stringify([0, 1, 1, 2]), JSON.stringify(requests));
        H.check(name + ': waits as long as the server asked', times[2] - times[1] >= 1000, (times[2] - times[1]) + ' ms');
        H.check(name + ': no error shown', await page.isHidden('#bundleError'));
        await checkLock(page, name, held);
        await context.close();
    }

    {
        const code = await apiBundle(base, three);
        let answer = (route) => busy(route, 503, 'SERVER_BUSY', 1);
        const { context, page, requests, held } = await openWatched(browser, base, base + '/#/bundle/' + code, {
            respond: (route, position) => (position === 1 ? answer(route) : route.continue()),
        });
        const text = await errorShown(page);
        H.check('always busy: gives up after three retries', JSON.stringify(requests) === JSON.stringify([0, 1, 1, 1, 1]), JSON.stringify(requests));
        H.check('always busy: general message', text === 'A file could not be downloaded right now. Files already downloaded are kept; try again to get the rest.', text);
        await checkLock(page, 'failure', held);
        answer = (route) => route.continue();
        await page.evaluate(() => { window.__statuses.length = 0; });
        await page.click('#bundleGetFilesButton');
        await allReady(page);
        const statuses = await page.evaluate(() => window.__statuses);
        H.check('status counts files kept from an earlier try', statuses[0] === 'Got 1 of 3 files...', JSON.stringify(statuses));
        await context.close();
    }

    for (const [name, position, respond, want] of [
        ['hourly limit', 1, (route) => busy(route, 429, 'RATE_LIMIT_EXCEEDED', 3600), HOURLY + KEPT],
        ['hourly limit on the first file', 0, (route) => busy(route, 429, 'RATE_LIMIT_EXCEEDED', 3600), HOURLY],
        ['too many downloads of one file', 1, (route) => busy(route, 429, 'TOO_MANY_INFLIGHT', 120), 'A file could not be downloaded right now. Files already downloaded are kept; try again to get the rest.'],
        ['429 that is not JSON', 1, (route) => route.fulfill({ status: 429, contentType: 'text/html', headers: { 'Retry-After': '3600' }, body: '<h1>Slow down</h1>' }), 'A file could not be downloaded right now. Files already downloaded are kept; try again to get the rest.'],
        ['404', 1, (route) => busy(route, 404, 'NOT_FOUND'), NOT_FOUND + KEPT],
        ['503 on the first file', 0, (route) => busy(route, 503, 'SERVER_BUSY'), 'A file could not be downloaded right now.'],
        ['Retry-After as a date', 1, (route) => busy(route, 503, 'SERVER_BUSY', new Date(Date.now() + 2000).toUTCString()), 'A file could not be downloaded right now. Files already downloaded are kept; try again to get the rest.'],
    ]) {
        const code = await apiBundle(base, three);
        const { context, page, requests, problems } = await openWatched(browser, base, base + '/#/bundle/' + code, {
            respond: (route, p) => (p === position ? respond(route) : route.continue()),
        });
        const text = await errorShown(page);
        await page.waitForTimeout(1500);
        H.check(name + ': message', text === want, text);
        H.check(name + ': asked for once', requests.filter((p) => p === position).length === 1, JSON.stringify(requests));
        H.check(name + ': can be tried again', await page.isVisible('#bundleGetFilesButton'));
        H.check(name + ': no script error', problems.length === 0, JSON.stringify(problems));
        await context.close();
    }

    for (const [seconds, retried] of [[2, true], [5, true], [10, true], [11, false]]) {
        const name = 'Retry-After: ' + seconds;
        const code = await apiBundle(base, three);
        const { context, page, requests } = await openWatched(browser, base, base + '/#/bundle/' + code, {
            fastTimers: true,
            respond: (route, position, attempt) => (position === 1 && attempt === 1 ? busy(route, 503, 'SERVER_BUSY', seconds) : route.continue()),
        });
        if (retried) await allReady(page); else await errorShown(page);
        await page.waitForTimeout(200);
        const waits = await page.evaluate(() => window.__waits);
        H.check(name + (retried ? ': asked again' : ': not asked again'), JSON.stringify(requests) === JSON.stringify(retried ? [0, 1, 1, 2] : [0, 1]), JSON.stringify(requests));
        H.check(name + ': the wait asked for', JSON.stringify(waits) === JSON.stringify(retried ? [seconds * 1000] : []), JSON.stringify(waits));
        await context.close();
    }

    // A finished file can be saved while the next one is still on its way.
    {
        const code = await apiBundle(base, three);
        let letGo;
        const gate = new Promise((resolve) => { letGo = resolve; });
        const { context, page, requests } = await openWatched(browser, base, base + '/#/bundle/' + code, {
            respond: async (route, position) => { if (position === 1) await gate; return route.continue(); },
        });
        await page.waitForSelector(saveButton(0) + ':not([disabled])');
        const download = page.waitForEvent('download', { timeout: 10000 });
        await page.click(saveButton(0));
        H.check('saved early: the finished file downloads', (await download).suggestedFilename() === 'f0.txt');
        letGo();
        H.check('saved early: the rest still complete', await allReady(page));
        H.check('saved early: no second request', JSON.stringify(requests) === JSON.stringify([0, 1, 2]), JSON.stringify(requests));
        await context.close();
    }

    {
        const code = await apiBundle(base, three, { password: 'pw' });
        const { context, page, held } = await openWatched(browser, base, base + '/#/bundle/' + code);
        await page.waitForSelector('#bundlePasswordForm:not(.hidden)');
        H.check('password: screen lock not taken before it is entered', await page.evaluate(() => window.__wake.requests) === 0);
        await page.fill('#bundlePassword', 'wrong');
        await page.press('#bundlePassword', 'Enter');
        await page.waitForSelector('#bundlePasswordError:not(.hidden)');
        await checkLock(page, 'refused password', held);
        await context.close();
    }
}

// Each file has its own download limit, so one can be used up on its own.
async function testUnavailable(browser, base) {
    const four = [0, 1, 2, 3].map((i) => ['u' + i + '.txt', 'file ' + i]);
    const spend = async (code, position) => (await fetch(base + '/api/bundle/' + code + '/files/' + position)).arrayBuffer();
    const rowText = (page, position) => page.textContent('#bundleReceiveList li[data-position="' + position + '"]');
    const savedNames = async (page) => {
        await page.click('#bundleSaveAllButton', { timeout: 5000 }).catch(() => {});
        await page.waitForTimeout(100);
        return JSON.stringify(await page.evaluate(() => window.__shared));
    };

    for (const [spent, status] of [[[0], 'Ready to save. 1 file is no longer available.'], [[0, 1, 3], 'Ready to save. 3 files are no longer available.']]) {
        const name = spent.length + ' of 4 used up';
        const code = await apiBundle(base, four, { max_downloads: 1 });
        for (const position of spent) await spend(code, position);
        const { context, page, requests, held } = await openWatched(browser, base, base + '/#/bundle/' + code);
        await page.click('#bundleGetFilesButton');
        H.check(name + ': the rest can be saved', await allReady(page));
        H.check(name + ': status', await page.textContent('#bundleStatus') === status, await page.textContent('#bundleStatus'));
        H.check(name + ': each asked for once', JSON.stringify(requests) === JSON.stringify([0, 1, 2, 3]), JSON.stringify(requests));
        H.check(name + ': no error, no Try again', await page.isHidden('#bundleError') && await page.isHidden('#bundleGetFilesButton'));
        const marked = [];
        const disabled = [];
        for (let i = 0; i < 4; i++) {
            if ((await rowText(page, i)).includes('No longer available')) marked.push(i);
            if (await page.isDisabled(saveButton(i))) disabled.push(i);
        }
        H.check(name + ': those rows say so', JSON.stringify(marked) === JSON.stringify(spent), JSON.stringify(marked));
        H.check(name + ': only their Save buttons are disabled', JSON.stringify(disabled) === JSON.stringify(spent), JSON.stringify(disabled));
        const want = JSON.stringify(four.map((f) => f[0]).filter((n, i) => !spent.includes(i)));
        const saved = await savedNames(page);
        H.check(name + ': Save all gives the others in order', saved === want, saved);
        await checkLock(page, name, held);
        await context.close();
    }

    {
        const name = 'used up, then a busy file';
        const code = await apiBundle(base, four);
        const { context, page, requests } = await openWatched(browser, base, base + '/#/bundle/' + code, {
            respond: (route, position, attempt) => {
                if (position === 1) return busy(route, 410, 'DOWNLOAD_LIMIT_REACHED');
                return position === 2 && attempt === 1 ? busy(route, 503, 'SERVER_BUSY') : route.continue();
            },
        });
        await errorShown(page);
        await page.click('#bundleGetFilesButton');
        await allReady(page);
        H.check(name + ': Try again leaves the used up file alone', JSON.stringify(requests) === JSON.stringify([0, 1, 2, 2, 3]), JSON.stringify(requests));
        const status = await page.textContent('#bundleStatus');
        H.check(name + ': status', status === 'Ready to save. 1 file is no longer available.', status);
        await context.close();
    }

    {
        const name = 'all used up';
        const code = await apiBundle(base, four, { max_downloads: 1 });
        for (let i = 0; i < 4; i++) await spend(code, i);
        const { context, page, requests } = await openWatched(browser, base, base + '/#/bundle/' + code);
        await page.click('#bundleGetFilesButton');
        const text = await errorShown(page);
        H.check(name + ': message', text === LIMIT_REACHED, text);
        H.check(name + ': each asked for once', JSON.stringify(requests) === JSON.stringify([0, 1, 2, 3]), JSON.stringify(requests));
        H.check(name + ': no Save all, no Try again', await page.isHidden('#bundleSaveAllButton') && await page.isHidden('#bundleGetFilesButton'));
        H.check(name + ': status empty, no Save button enabled', await page.textContent('#bundleStatus') === '' && await savesEnabled(page) === 0);
        await context.close();
    }
}

async function testTampering(browser, base) {
    const texts = ['zero', 'one', 'two', 'three'].map((t, i) => ['t' + i + '.txt', t]);
    const link = await e2eBundleViaPage(browser, base, H.makeFiles(texts));
    const code = /#\/bundle\/([^/]+)/.exec(link)[1];
    const wrong = Buffer.from(await (await fetch(base + '/api/bundle/' + code + '/files/3')).arrayBuffer());
    const swapped = (route) => route.fulfill({ status: 200, contentType: 'application/octet-stream', body: wrong });
    const checkRefused = async (page, name) => {
        const text = await errorShown(page);
        await page.waitForTimeout(2000);
        H.check(name + ': tamper message stays', /don't match what the sender uploaded/.test(text) && await page.textContent('#bundleError') === text, await page.textContent('#bundleError'));
        H.check(name + ': says nothing was saved', text.includes('Nothing was saved.'), text);
        H.check(name + ': no Try again', await page.isHidden('#bundleGetFilesButton'));
        H.check(name + ': every Save button disabled', await savesEnabled(page) === 0 && await page.isDisabled('#bundleSaveAllButton'));
    };

    {
        const { context, page, held } = await openWatched(browser, base, link, {
            respond: (route, position) => (position === 2 ? swapped(route) : route.continue()),
        });
        await checkRefused(page, 'tampered third file');
        await checkLock(page, 'tampered third file', held);
        await context.close();
    }

    const NOTHING_SAVED = 'Nothing was saved.';
    const ALREADY_SAVED = 'Don\'t rely on any file you already saved from this link.';
    for (const [name, ceiling] of [['tampered after a Save', 0], ['tampered after an on-demand Save', 1]]) {
        let letGo;
        const gate = new Promise((resolve) => { letGo = resolve; });
        const { context, page } = await openWatched(browser, base, link, {
            ceiling,
            respond: async (route, position) => {
                if (position !== 1) return route.continue();
                await gate;
                return swapped(route);
            },
        });
        await page.waitForSelector(saveButton(0) + ':not([disabled])');
        const download = page.waitForEvent('download', { timeout: 10000 });
        await page.click(saveButton(0));
        await download;
        if (ceiling) await page.click(saveButton(1));
        letGo();
        const text = await errorShown(page);
        H.check(name + ': warns about the saved file', text.includes(ALREADY_SAVED) && !text.includes(NOTHING_SAVED), text);
        await context.close();
    }

    // Over the memory ceiling, files are saved one by one and can overlap.
    for (const [name, late, slowDecrypt] of [
        ['tampering while another file waits to retry', (route, attempt) => (attempt === 1 ? busy(route, 429, 'TOO_MANY_INFLIGHT', 1) : route.continue())],
        ['tampering while another file is on its way', (route) => new Promise((resolve) => setTimeout(resolve, 1000)).then(() => route.continue())],
        ['tampering while another file is decrypted', (route) => route.continue(), true],
        ['tampering, then another file fails', (route) => new Promise((resolve) => setTimeout(resolve, 1000)).then(() => busy(route, 500, 'INTERNAL_ERROR'))],
        ['tampering, then the password is refused', (route) => new Promise((resolve) => setTimeout(resolve, 1000)).then(() => busy(route, 401, 'INCORRECT_PASSWORD'))],
    ]) {
        const { context, page, requests, downloads } = await openWatched(browser, base, link, {
            ceiling: 1,
            respond: (route, position, attempt) => (position === 0 ? late(route, attempt) : swapped(route)),
        });
        await page.waitForSelector(saveButton(0) + ':not([disabled])');
        if (slowDecrypt) {
            await page.evaluate(() => {
                const decrypt = window.SafeShareCrypto.decryptFile;
                let calls = 0;
                window.SafeShareCrypto.decryptFile = async (...args) => {
                    if (++calls === 1) await new Promise((resolve) => setTimeout(resolve, 1000));
                    return decrypt(...args);
                };
            });
        }
        await page.click(saveButton(0));
        await page.waitForTimeout(200);
        await page.click(saveButton(1));
        await checkRefused(page, name);
        H.check(name + ': nothing downloaded', downloads.length === 0, JSON.stringify(downloads));
        H.check(name + ': no request after the failure', JSON.stringify(requests) === JSON.stringify([0, 1]), JSON.stringify(requests));
        H.check(name + ': no password form', await page.isHidden('#bundlePasswordForm'));
        H.check(name + ': screen lock released', await wakeActive(page) === 0);
        await context.close();
    }

    {
        const passwords = [];
        const { context, page, requests, downloads } = await openWatched(browser, base, link, {
            ceiling: 1,
            respond: (route, position, attempt) => {
                passwords.push(route.request().headers()['x-file-password']);
                return attempt === 1 ? busy(route, 429, 'TOO_MANY_INFLIGHT', 1) : route.continue();
            },
        });
        await page.waitForSelector(saveButton(0) + ':not([disabled])');
        await page.click(saveButton(0));
        await page.waitForTimeout(200);
        // Entering a password again enables every Save button.
        await page.evaluate(() => {
            document.getElementById('bundlePassword').value = 'new';
            document.getElementById('bundlePasswordForm').dispatchEvent(new Event('submit', { cancelable: true }));
        });
        await page.evaluate((selector) => document.querySelector(selector).click(), saveButton(0));
        await page.waitForTimeout(2500);
        H.check('one file, busy once: a second tap starts no second fetch', JSON.stringify(requests) === JSON.stringify([0, 0]), JSON.stringify(requests));
        H.check('one file, busy once: the retry uses the current password', JSON.stringify(passwords) === JSON.stringify([undefined, 'new']), JSON.stringify(passwords));
        H.check('one file, busy once: downloaded once', JSON.stringify(downloads) === JSON.stringify(['t0.txt']), JSON.stringify(downloads));
        H.check('one file, busy once: no error shown', await page.isHidden('#bundleError'));
        await context.close();
    }

    for (const [name, status, errorCode, want] of [
        ['hourly limit', 429, 'RATE_LIMIT_EXCEEDED', HOURLY],
        ['404', 404, 'NOT_FOUND', NOT_FOUND],
        ['503', 503, 'SERVER_BUSY', 'A file could not be downloaded right now. Try its Save button again.'],
    ]) {
        const { context, page } = await openWatched(browser, base, link, {
            ceiling: 1,
            respond: (route, position, attempt) => (attempt === 1 ? busy(route, status, errorCode, 3600) : route.continue()),
        });
        await page.waitForSelector(saveButton(0) + ':not([disabled])');
        await page.click(saveButton(0));
        const text = await errorShown(page);
        H.check('one file, ' + name + ': message', text === want, text);
        const download = page.waitForEvent('download', { timeout: 10000 }).then(() => true, () => false);
        await page.click(saveButton(0));
        H.check('one file, ' + name + ': Save works again', await download);
        H.check('one file, ' + name + ': error gone after a Save that works', await page.isHidden('#bundleError'));
        await context.close();
    }

    {
        const { context, page, requests } = await openWatched(browser, base, link, {
            ceiling: 1,
            respond: (route) => busy(route, 410, 'DOWNLOAD_LIMIT_REACHED'),
        });
        await page.waitForSelector(saveButton(0) + ':not([disabled])');
        await page.click(saveButton(0));
        const text = await errorShown(page);
        H.check('one file, 410: message', text === LIMIT_REACHED, text);
        const row = await page.textContent('#bundleReceiveList li[data-position="0"]');
        H.check('one file, 410: the row says so', row.includes('No longer available'), row);
        H.check('one file, 410: its Save stays off', await page.isDisabled(saveButton(0)) && await page.isEnabled(saveButton(1)));
        // Entering a password again enables the Save buttons of the others only.
        await page.evaluate((selector) => {
            document.querySelector(selector).disabled = true;
            document.getElementById('bundlePassword').value = 'new';
            document.getElementById('bundlePasswordForm').dispatchEvent(new Event('submit', { cancelable: true }));
        }, saveButton(1));
        H.check('one file, 410: still off after a password', await page.isDisabled(saveButton(0)) && await page.isEnabled(saveButton(1)));
        H.check('one file, 410: asked for once', requests.length === 1, JSON.stringify(requests));
        await context.close();
    }

    // Two files refused for the same wrong password, one after the other.
    {
        const second = [];
        const passwords = [];
        let allow = false;
        const { context, page, requests, downloads } = await openWatched(browser, base, link, {
            ceiling: 1,
            respond: async (route, position) => {
                passwords.push(route.request().headers()['x-file-password']);
                if (allow && passwords[passwords.length - 1] === 'right') return route.continue();
                if (position === 1) await new Promise((resolve) => second.push(resolve));
                return busy(route, 401, 'INCORRECT_PASSWORD');
            },
        });
        const submit = (value) => page.evaluate((value) => {
            document.getElementById('bundlePassword').value = value;
            document.getElementById('bundlePasswordForm').dispatchEvent(new Event('submit', { cancelable: true }));
        }, value);
        await page.waitForSelector(saveButton(0) + ':not([disabled])');
        await submit('wrong');
        await page.click(saveButton(1));
        await page.click(saveButton(0));
        await page.waitForSelector('#bundlePasswordForm:not(.hidden)');
        H.check('wrong password: the field is cleared and the error shown',
            await page.inputValue('#bundlePassword') === '' && await page.isVisible('#bundlePasswordError'));
        await page.type('#bundlePassword', 'half-ty');
        while (second.length === 0) await page.waitForTimeout(20);
        const refused = page.waitForResponse((r) => /\/files\/1$/.test(r.url()));
        second.shift()();
        await refused;
        await page.waitForTimeout(200);
        const typed = await page.inputValue('#bundlePassword');
        H.check('refused again while typing: the text is kept', typed === 'half-ty', JSON.stringify(typed));
        H.check('refused again while typing: the form stays open', await page.isVisible('#bundlePasswordForm') && await page.isVisible('#bundlePasswordError'));
        await submit('wrong too');
        await page.click(saveButton(0));
        await page.waitForSelector('#bundlePasswordForm:not(.hidden)');
        H.check('another wrong password: cleared again',
            await page.inputValue('#bundlePassword') === '' && await page.isVisible('#bundlePasswordError'));

        // The right password goes in while file 1 is still waiting for its refusal.
        await page.click(saveButton(1));
        while (second.length === 0) await page.waitForTimeout(20);
        await submit('right');
        allow = true;
        requests.length = 0;
        passwords.length = 0;
        const download = page.waitForEvent('download', { timeout: 5000 }).catch(() => {});
        second.shift()();
        await download;
        await page.waitForTimeout(200);
        H.check('late refusal of a replaced password: the form stays closed', await page.isHidden('#bundlePasswordForm'));
        H.check('late refusal of a replaced password: asked once more, with the new one',
            JSON.stringify([requests, passwords]) === JSON.stringify([[1], ['right']]), JSON.stringify([requests, passwords]));
        H.check('late refusal of a replaced password: the file is saved', JSON.stringify(downloads) === JSON.stringify(['t1.txt']), JSON.stringify(downloads));

        // Replaced by nothing: there is no password to ask again with.
        allow = false;
        await submit('wrong');
        await page.click(saveButton(1));
        while (second.length === 0) await page.waitForTimeout(20);
        await submit('');
        requests.length = 0;
        second.shift()();
        await page.waitForSelector('#bundlePasswordForm:not(.hidden)');
        await page.waitForTimeout(200);
        H.check('late refusal with no password left: not asked again', requests.length === 0, JSON.stringify(requests));
        await context.close();
    }
}

(async () => {
    const { chromium } = H.loadPlaywright();
    const server = await H.startServer();
    const base = server.baseURL;
    const browser = await chromium.launch({ chromiumSandbox: false });

    try {
        // Unlimited plain bundle: everything loads on open, thumbnails appear, Save all shares N files.
        {
            const code = await apiBundle(base, [['a.png', H.PNG_1PX], ['b.txt', 'hello'], ['c.png', H.PNG_1PX]]);
            const { context, page, fileRequests } = await openReceive(browser, base, base + '/#/bundle/' + code);
            await page.waitForFunction(() => !document.getElementById('bundleSaveAllButton').disabled, null, { timeout: 30000 });
            H.check('unlimited: fetched each file once on open', fileRequests.length === 3, fileRequests.length + ' requests');
            const thumbs = await page.$$eval('#bundleReceiveList img.bundle-thumb', (imgs) => imgs.map((i) => i.src.startsWith('blob:')));
            H.check('unlimited: image thumbnails from blobs', thumbs.length === 2 && thumbs.every(Boolean), JSON.stringify(thumbs));
            H.check('unlimited: no Get files button', await page.isHidden('#bundleGetFilesButton'));
            H.check('fragment scrubbed from the address bar', !page.url().includes('#'), page.url());
            await page.click('#bundleSaveAllButton');
            await page.waitForFunction(() => window.__shared !== null);
            const shared = await page.evaluate(() => window.__shared);
            H.check('Save all shares every file with its name', JSON.stringify(shared) === JSON.stringify(['a.png:' + H.PNG_1PX.length, 'b.txt:5', 'c.png:' + H.PNG_1PX.length]), JSON.stringify(shared));
            await context.close();
        }

        // Limited bundle: nothing is fetched until Get files.
        {
            const code = await apiBundle(base, [['a.txt', 'one'], ['b.txt', 'two']], { max_downloads: 1 });
            const { context, page, fileRequests } = await openReceive(browser, base, base + '/#/bundle/' + code);
            await page.waitForSelector('#bundleGetFilesButton:not(.hidden)');
            await page.waitForTimeout(1000);
            H.check('limited: zero file requests on open', fileRequests.length === 0, fileRequests.length + ' requests');
            H.check('limited: names shown before fetching', (await page.textContent('#bundleReceiveList')).includes('a.txt'));
            H.check('limited: Save all disabled before Get files', await page.isDisabled('#bundleSaveAllButton'));
            await page.click('#bundleGetFilesButton');
            await page.waitForFunction(() => !document.getElementById('bundleSaveAllButton').disabled, null, { timeout: 30000 });
            H.check('limited: Get files fetched each file once', fileRequests.length === 2, fileRequests.length + ' requests');
            await context.close();
        }

        // A transient error on one file of a limited bundle keeps the files
        // already fetched (their downloads are spent) and offers a retry.
        {
            const code = await apiBundle(base, [['r0.txt', 'zero'], ['r1.txt', 'one'], ['r2.txt', 'two']], { max_downloads: 1 });
            const context = await H.newBrowserContext(browser, base);
            let failedOnce = false;
            await context.route(/\/api\/bundle\/[^/]+\/files\/2$/, (route) => {
                if (!failedOnce) {
                    failedOnce = true;
                    return route.fulfill({ status: 503, contentType: 'application/json', body: '{"error":"busy","code":"SERVICE_UNAVAILABLE"}' });
                }
                return route.continue();
            });
            const page = await context.newPage();
            const fileRequests = [];
            page.on('request', (r) => { if (/\/files\/\d+$/.test(r.url())) fileRequests.push(r.url().slice(-1)); });
            await page.goto(base + '/#/bundle/' + code);
            await page.waitForSelector('#bundleGetFilesButton:not(.hidden)');
            await page.click('#bundleGetFilesButton');
            await page.waitForSelector('#bundleError:not(.hidden)', { timeout: 15000 });
            H.check('transient error: retry offered', await page.isVisible('#bundleGetFilesButton'));
            H.check('transient error: fetched files still saveable',
                await page.isEnabled('#bundleReceiveList li[data-position="0"] button.bundle-save') &&
                await page.isEnabled('#bundleReceiveList li[data-position="1"] button.bundle-save'));
            await page.click('#bundleGetFilesButton');
            await page.waitForFunction(() => !document.getElementById('bundleSaveAllButton').disabled, null, { timeout: 15000 });
            H.check('transient error: retry fetches only the missing file', JSON.stringify(fileRequests) === JSON.stringify(['0', '1', '2', '2']), JSON.stringify(fileRequests));
            H.check('transient error: error cleared after the retry', await page.isHidden('#bundleError'));
            await context.close();
        }

        // Encrypted bundle: names come from the manifest, files decrypt.
        const pngs = H.makeFiles([['first.png', H.PNG_1PX], ['second.txt', 'second file']]);
        const e2eLink = await e2eBundleViaPage(browser, base, pngs);
        {
            const { context, page } = await openReceive(browser, base, e2eLink);
            await page.waitForFunction(() => !document.getElementById('bundleSaveAllButton').disabled, null, { timeout: 30000 });
            const text = await page.textContent('#bundleReceiveList');
            H.check('e2e: real names from the manifest', text.includes('first.png') && text.includes('second.txt') && !text.includes('encrypted.bin'), text);
            await page.click('#bundleSaveAllButton');
            await page.waitForFunction(() => window.__shared !== null);
            const shared = await page.evaluate(() => window.__shared);
            H.check('e2e: Save all shares the decrypted files', JSON.stringify(shared) === JSON.stringify(['first.png:' + H.PNG_1PX.length, 'second.txt:11']), JSON.stringify(shared));
            await context.close();
        }

        // Encrypted bundle with the names left visible: the server cleans up
        // "photo (1)&co.png"; the encrypted file list's real name must win.
        {
            const odd = H.makeFiles([['photo (1)&co.png', H.PNG_1PX], ['notes+draft.txt', 'abc']]);
            const link = await e2eBundleViaPage(browser, base, odd, false);
            const { context, page } = await openReceive(browser, base, link);
            await page.waitForFunction(() => !document.getElementById('bundleSaveAllButton').disabled ||
                !document.getElementById('bundleError').classList.contains('hidden'), null, { timeout: 30000 });
            H.check('visible names with special characters: no false tamper alarm', await page.isHidden('#bundleError'),
                await page.textContent('#bundleError'));
            await page.click('#bundleSaveAllButton').catch(() => {});
            await page.waitForFunction(() => window.__shared !== null, null, { timeout: 5000 }).catch(() => {});
            const shared = await page.evaluate(() => window.__shared);
            H.check('visible names with special characters: saved under the real names',
                JSON.stringify(shared) === JSON.stringify(['photo (1)&co.png:' + H.PNG_1PX.length, 'notes+draft.txt:3']), JSON.stringify(shared));
            await context.close();
        }

        // Tampered encrypted bundle: the server swaps the two files.
        {
            const code = /#\/bundle\/([^/]+)/.exec(e2eLink)[1];
            const bodies = await Promise.all([0, 1].map(async (i) => Buffer.from(await (await fetch(base + '/api/bundle/' + code + '/files/' + i)).arrayBuffer())));
            const context = await H.newBrowserContext(browser, base);
            await context.route(/\/api\/bundle\/[^/]+\/files\/(\d+)$/, (route) => {
                const i = Number(/files\/(\d+)$/.exec(route.request().url())[1]);
                return route.fulfill({ status: 200, contentType: 'application/octet-stream', body: bodies[1 - i] });
            });
            const page = await context.newPage();
            await page.goto(e2eLink);
            await page.waitForSelector('#bundleError:not(.hidden)', { timeout: 30000 });
            H.check('tampered: error shown', /changed|match/i.test(await page.textContent('#bundleError')), await page.textContent('#bundleError'));
            H.check('tampered: Save all disabled', await page.isDisabled('#bundleSaveAllButton'));
            H.check('tampered: no file offered for saving', (await page.$$('#bundleReceiveList button.bundle-save:not([disabled])')).length === 0);
            await context.close();
        }

        // A link with a key for a bundle the server says is not encrypted.
        {
            const code = await apiBundle(base, [['x.txt', 'plain']]);
            const key = 'A'.repeat(43);
            const { context, page, fileRequests } = await openReceive(browser, base, base + '/#/bundle/' + code + '/key/' + key);
            await page.waitForSelector('#bundleError:not(.hidden)', { timeout: 10000 });
            H.check('keyed link to an unencrypted bundle: refused', fileRequests.length === 0 && await page.isDisabled('#bundleSaveAllButton'), fileRequests.length + ' requests');
            await context.close();
        }

        // Password: asked first; a wrong one asks again; the right one loads the files.
        {
            const code = await apiBundle(base, [['p.txt', 'protected']], { password: 'pw' });
            const { context, page, fileRequests } = await openReceive(browser, base, base + '/#/bundle/' + code);
            await page.waitForSelector('#bundlePasswordForm:not(.hidden)');
            H.check('password: nothing fetched before the password', fileRequests.length === 0);
            await page.fill('#bundlePassword', 'wrong');
            await page.press('#bundlePassword', 'Enter');
            await page.waitForSelector('#bundlePasswordError:not(.hidden)', { timeout: 10000 });
            H.check('password: wrong one asks again', await page.isVisible('#bundlePasswordForm'));
            await page.fill('#bundlePassword', 'pw');
            await page.press('#bundlePassword', 'Enter');
            await page.waitForFunction(() => !document.getElementById('bundleSaveAllButton').disabled, null, { timeout: 30000 });
            H.check('password: right one loads the files', await page.isHidden('#bundlePasswordForm'));
            await context.close();
        }

        // Unknown code: the same not-found message the single-file page uses.
        {
            const { context, page } = await openReceive(browser, base, base + '/#/bundle/NoSuchCode123');
            await page.waitForSelector('#bundleError:not(.hidden)', { timeout: 10000 });
            H.check('unknown code: not found or expired', /not found|expired/i.test(await page.textContent('#bundleError')));
            await context.close();
        }

        // Uploader-chosen types: an SVG gets no preview and is handed over as
        // plain bytes, never as an active document type on this origin.
        {
            const svg = '<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"><rect width="1" height="1"/></svg>';
            const code = await apiBundle(base, [['pic.svg', svg], ['ok.png', H.PNG_1PX]]);
            const context = await H.newBrowserContext(browser, base);
            await context.addInitScript(() => {
                window.__types = null;
                navigator.canShare = () => true;
                navigator.share = async (data) => { window.__types = data.files.map((f) => f.type); };
            });
            const page = await context.newPage();
            await page.goto(base + '/#/bundle/' + code);
            await page.waitForFunction(() => !document.getElementById('bundleSaveAllButton').disabled, null, { timeout: 30000 });
            H.check('svg: no preview', (await page.$$('#bundleReceiveList li[data-position="0"] img')).length === 0);
            H.check('png: preview', (await page.$$('#bundleReceiveList li[data-position="1"] img')).length === 1);
            await page.click('#bundleSaveAllButton');
            await page.waitForFunction(() => window.__types !== null);
            const types = await page.evaluate(() => window.__types);
            H.check('svg handed over as plain bytes', JSON.stringify(types) === JSON.stringify(['application/octet-stream', 'image/png']), JSON.stringify(types));
            await context.close();
        }

        // Over the memory ceiling (lowered for the test): an unencrypted file is
        // downloaded by the browser directly, not read into the page first.
        {
            const code = await apiBundle(base, [['big1.bin', Buffer.alloc(3000, 1)], ['big2.bin', Buffer.alloc(3000, 2)]], { password: 'pw' });
            const context = await H.newBrowserContext(browser, base);
            await context.addInitScript(() => { window.SafeShareBundleMemoryCeiling = 1024; });
            const page = await context.newPage();
            const fetches = [];
            page.on('request', (r) => {
                if (/\/files\/\d+$/.test(r.url()) && (r.resourceType() === 'fetch' || r.resourceType() === 'xhr')) fetches.push(r.url());
            });
            await page.goto(base + '/#/bundle/' + code);
            await page.waitForSelector('#bundlePasswordForm:not(.hidden)');
            await page.fill('#bundlePassword', 'pw');
            await page.press('#bundlePassword', 'Enter');
            await page.waitForFunction(() => !document.querySelector('#bundleReceiveList li[data-position="0"] button.bundle-save').disabled, null, { timeout: 10000 });
            const download = page.waitForEvent('download', { timeout: 15000 });
            await page.click('#bundleReceiveList li[data-position="0"] button.bundle-save');
            const d = await download;
            const size = require('fs').statSync(await d.path()).size;
            H.check('over the ceiling: browser downloads the file itself', d.suggestedFilename() === 'big1.bin' && size === 3000, d.suggestedFilename() + ' ' + size);
            H.check('over the ceiling: the page never read the file', fetches.length === 0, JSON.stringify(fetches));
            await context.close();
        }

        // Desktop: no file sharing, so Save all downloads each file.
        {
            const code = await apiBundle(base, [['d1.txt', 'one'], ['d2.txt', 'two']]);
            const context = await H.newBrowserContext(browser, base);
            const page = await context.newPage();
            await page.goto(base + '/#/bundle/' + code);
            await page.waitForFunction(() => !document.getElementById('bundleSaveAllButton').disabled, null, { timeout: 30000 });
            const names = [];
            page.on('download', (d) => names.push(d.suggestedFilename()));
            await page.click('#bundleSaveAllButton');
            await page.waitForTimeout(2500);
            H.check('desktop: Save all downloads each file', JSON.stringify(names.sort()) === JSON.stringify(['d1.txt', 'd2.txt']), JSON.stringify(names));
            await context.close();
        }

        await testFetching(browser, base);
        await testUnavailable(browser, base);
        await testTampering(browser, base);
    } finally {
        await browser.close();
        server.stop();
    }
    H.finish();
})().catch((e) => { console.log('FAIL ' + (e && e.stack || e)); process.exit(1); });
