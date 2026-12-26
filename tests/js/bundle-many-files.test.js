// Browser test: links with many files (up to 100). Long file lists scroll
// inside themselves so the main buttons stay in reach, and Save all goes
// straight to downloads where Chrome would refuse to share that much.
// Run with SAFESHARE_BROWSER_TESTS=1 (see bundle-harness.js).

const fs = require('fs');
const path = require('path');
const H = require('./bundle-harness');
H.requireBrowserTests('bundle-many-files.test.js');

const MAX_LIST = 320;
const GONE = ' 1 file is no longer available.';
const MB = 1024 * 1024;
const PHONE = { width: 390, height: 844 };
// Headless Chromium calls itself HeadlessChrome, which no real visitor does.
const UA = {
    chrome: 'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36',
    iphone: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.4 Mobile/15E148 Safari/604.1',
    iphoneChrome: 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/143.0.0.0 Mobile/15E148 Safari/604.1',
};

// Size of a scrolling list, and whether the page itself scrolls sideways.
const listBox = (page, selector) => page.$eval(selector, (e) => ({
    height: e.getBoundingClientRect().height, scrolls: e.scrollHeight > e.clientHeight + 1,
    sideways: e.scrollWidth > e.clientWidth, pageSideways: document.documentElement.scrollWidth > window.innerWidth,
    overflow: getComputedStyle(e).overflowY,
    // How much of the last row in view is showing, and how much is cut off
    cut: [...e.children].map((row) => [e.getBoundingClientRect().bottom - row.getBoundingClientRect().top, row.getBoundingClientRect().bottom - e.getBoundingClientRect().bottom])
        .find(([shown, hidden]) => shown > 0 && hidden > 0),
}));

function checkList(name, box) {
    H.check(name + ': no taller than 320px and scrolls inside itself',
        box.height <= MAX_LIST && box.scrolls && box.overflow === 'auto', JSON.stringify(box));
    H.check(name + ': a row is visibly cut, so there is clearly more', !!box.cut && box.cut.every((px) => px >= 8), JSON.stringify(box.cut));
    H.check(name + ': no sideways scrolling', !box.sideways && !box.pageSideways, JSON.stringify(box));
}

// The button is on screen together with the end of the list above it.
async function checkReachable(name, page, list, button) {
    const gap = await page.evaluate(([list, button]) => {
        const l = document.querySelector(list);
        const b = document.querySelector(button);
        b.scrollIntoView({ block: 'end' });
        const r = b.getBoundingClientRect();
        const hit = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2);
        return { hit: hit === b, listTop: l.getBoundingClientRect().top };
    }, [list, button]);
    H.check(name + ': button in reach with the list still on screen', gap.hit && gap.listTop >= 0, JSON.stringify(gap));
}

// Focus the list and scroll it with the keyboard.
async function checkKeyboard(name, page, selector) {
    const info = await page.$eval(selector, (e) => {
        e.scrollTop = 0;
        e.focus();
        return { attr: e.getAttribute('tabindex'), focused: document.activeElement === e, label: e.getAttribute('aria-label') };
    });
    await page.keyboard.press('PageDown');
    const moved = await page.waitForFunction((s) => document.querySelector(s).scrollTop > 50, selector, { timeout: 2000 }).then(() => true, () => false);
    H.check(name + ': can be focused, has a name and scrolls by keyboard', info.attr === '0' && info.focused && !!info.label && moved, JSON.stringify({ info, moved }));
}

// Open a link with sharing stubbed. share: 'ok' or 'fails'. Status texts and
// the page's own timers are recorded; its timers are cut short, but not to
// under 100 ms: Chromium drops downloads that start faster than ten a second.
async function openLink(browser, baseURL, link, { userAgent, share = 'ok', files, viewport, tapTwice, info, breakAt, ready } = {}) {
    const context = await H.newBrowserContext(browser, baseURL, Object.assign({}, userAgent && { userAgent }, viewport && { viewport }));
    await context.addInitScript(([share, tapTwice, breakAt]) => {
        const wake = window.__wake = { active: 0, during: [] };
        Object.defineProperty(navigator, 'wakeLock', { configurable: true, value: { request: async () => {
            wake.active++;
            const lock = new EventTarget();
            lock.release = async () => { wake.active--; };
            return lock;
        } } });
        const click = HTMLAnchorElement.prototype.click;
        let clicks = 0;
        HTMLAnchorElement.prototype.click = function () {
            if (++clicks === breakAt) throw new Error('blocked');
            return click.call(this);
        };
        window.__shared = [];
        window.__waits = [];
        window.__statuses = [];
        navigator.canShare = () => true;
        navigator.share = (data) => {
            window.__shared.push(data.files.length);
            window.__sharedOnTap = !!window.event && window.event.type === 'click';
            // The sheet stays open, and a second one can't be opened beside it
            if (share === 'pending') return window.__shared.length === 1 ? new Promise(() => {}) : Promise.reject(new DOMException('busy', 'InvalidStateError'));
            return share === 'ok' ? Promise.resolve() : Promise.reject(new DOMException('no', 'NotAllowedError'));
        };
        const original = window.setTimeout;
        window.setTimeout = (fn, ms, ...args) => {
            if (ms !== 400 || !/bundle-receive\.js/.test(new Error().stack)) return original(fn, ms, ...args);
            window.__waits.push(ms);
            wake.during.push(wake.active);
            return original(fn, 150, ...args);
        };
        document.addEventListener('DOMContentLoaded', () => {
            const status = document.getElementById('bundleStatus');
            if (!status) return;
            new MutationObserver(() => window.__statuses.push(status.textContent)).observe(status, { childList: true });
            // Tap Save all again while its files are still being handed over
            document.addEventListener('click', (e) => {
                if (!tapTwice || window.__offMeanwhile !== undefined || e.target.id !== 'bundleSaveAllButton') return;
                e.target.style.transition = 'none'; // read the final look, not a fade
                const off = e.target.getAttribute('aria-disabled');
                e.target.removeAttribute('aria-disabled');
                const normal = getComputedStyle(e.target).backgroundColor;
                if (off) e.target.setAttribute('aria-disabled', off);
                window.__offMeanwhile = e.target.getAttribute('aria-disabled') === 'true' && getComputedStyle(e.target).backgroundColor !== normal && getComputedStyle(e.target).opacity === '1';
                e.target.click();
            });
        });
    }, [share, tapTwice, breakAt]);
    if (files) {
        // Made-up answers: files is a list of bodies, or null for a used-up file.
        await context.route(/\/api\/bundle\/[^/]+\/info$/, (route) => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(Object.assign({
            bundle_code: 'x', client_encrypted: false, password_required: false, max_downloads: null,
            files: files.map((b, i) => ({ original_filename: 'f' + i + '.txt', file_size: b ? b.length : 1, mime_type: 'text/plain' })),
        }, info)) }));
        await context.route(/\/api\/bundle\/[^/]+\/files\/\d+$/, (route) => {
            const body = files[Number(/(\d+)$/.exec(route.request().url())[1])];
            return body ? route.fulfill({ status: 200, contentType: 'text/plain', body })
                : route.fulfill({ status: 410, contentType: 'application/json', body: '{"error":"gone"}' });
        });
    }
    const page = await context.newPage();
    const downloads = [];
    page.on('download', (d) => downloads.push(d.suggestedFilename()));
    await page.goto(link);
    if (ready) await page.waitForSelector(ready, { timeout: 30000 });
    else await page.waitForFunction(() => !document.getElementById('bundleSaveAllButton').disabled, null, { timeout: 30000 });
    return { context, page, downloads };
}

async function waitDownloads(page, downloads, n) {
    for (let i = 0; i < 300 && downloads.length < n; i++) await page.waitForTimeout(100);
    await page.waitForTimeout(150); // one too many would show up here
    return new Set(downloads).size === n && downloads.length === n;
}

const dashboardBundle = (id, count, extra) => Object.assign({
    id, bundle_code: 'BundleMany0' + id, created_at: '2026-12-01T10:00:00Z', expires_at: '9999-12-31T23:59:59Z',
    max_downloads: null, password_protected: false, client_encrypted: false, file_count: count, total_size: count * 1000,
    files: Array.from({ length: count }, (_, i) => ({ position: i, name: 'holiday-photo-' + i + '.jpg', size: 1000, completed_downloads: 0 })),
}, extra);

async function testDashboard(browser, baseURL) {
    const bundles = [dashboardBundle(1, 100), dashboardBundle(2, 3), dashboardBundle(3, 100, { client_encrypted: true })];
    const context = await H.newBrowserContext(browser, baseURL);
    const asked = [];
    await context.route(baseURL + '/dashboard', (route) => route.fulfill({
        status: 200, contentType: 'text/html', body: fs.readFileSync(path.join(H.repoRoot, 'internal/static/web/dashboard.html')),
    }));
    await context.route(/\/api\/(?!config)/, (route) => {
        const p = new URL(route.request().url()).pathname;
        const json = (body) => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
        if (/\/files\/\d+\/download$/.test(p)) asked.push(route.request().method() + ' ' + p);
        if (p === '/api/auth/user') return json({ id: 1, username: 'alice', role: 'user' });
        if (p === '/api/user/files') return json({ files: [], total: 0, limit: 100, offset: 0 });
        if (p === '/api/user/bundles') return json({ bundles, total: bundles.length, limit: 100, offset: 0 });
        return json({});
    });
    const page = await context.newPage();
    await page.goto(baseURL + '/dashboard');
    await page.waitForSelector('#bundlesContainer tr.bundle-row');
    const shown = () => page.$$eval('#bundlesContainer tr.bundle-file-row', (rows) => rows.filter((r) => r.offsetParent !== null).length);

    for (const [width, height] of [[1280, 900], [900, 900], [390, 844]]) {
        const name = 'dashboard ' + width;
        await page.setViewportSize({ width, height });
        H.check(name + ': files start hidden', await shown() === 0);
        await page.click('#bundlesToggleAllBtn');
        H.check(name + ': Expand all shows every file', await shown() === 203, String(await shown()));
        await page.evaluate(() => window.scrollTo(0, 0));
        const m = await page.evaluate(() => {
            const rows = [...document.querySelectorAll('#bundlesContainer tr.bundle-row')];
            const areas = rows.map((r) => {
                const first = document.querySelector('#bundlesContainer tr.bundle-file-row[data-bundle-id="' + r.dataset.bundleId + '"]');
                let e = first.parentElement;
                while (e && !/auto|scroll/.test(getComputedStyle(e).overflowY)) e = e.parentElement;
                return e || document.body;
            });
            const box = areas.map((a) => a.getBoundingClientRect());
            const table = document.querySelector('#bundlesContainer .files-table-wrapper');
            const button = (row) => row.querySelector('.btn-icon[data-action="ownerDownload"]').getBoundingClientRect();
            const one = (i) => areas[i].querySelector('tr.bundle-file-row');
            const firstAction = rows[0].querySelector('.actions-cell button').getBoundingClientRect();
            return {
                heights: box.map((b) => b.height),
                scrolls: areas.map((a) => a.scrollHeight > a.clientHeight),
                sideways: [table.scrollWidth > table.clientWidth, document.documentElement.scrollWidth > window.innerWidth].concat(areas.map((a) => a.scrollWidth > a.clientWidth)),
                gapBelow: rows[1].getBoundingClientRect().top - box[0].bottom,
                access: areas.map((a) => [a.getAttribute('tabindex'), a.getAttribute('role'), a.getAttribute('aria-label')]),
                // How far each file's button sits from its bundle's first button
                // Room for the focus ring between a file's button and the edge of its area
                edge: [0, 1].map((i) => box[i].left + areas[i].clientLeft + areas[i].clientWidth - button(one(i)).right),
                weight: getComputedStyle(one(0).querySelector('td[data-label="Downloads"]')).fontWeight,
                shift: [0, 1].map((i) => Math.abs(button(one(i)).left - firstAction.left)),
            };
        });
        H.check(name + ': 100 files scroll inside at most 320px', m.heights[0] <= MAX_LIST && m.scrolls[0], JSON.stringify(m));
        H.check(name + ': the next bundle follows right below', m.gapBelow >= 0 && m.gapBelow <= 24, String(m.gapBelow));
        H.check(name + ': three files need no scrolling', m.heights[1] > 0 && m.heights[1] < 250 && !m.scrolls[1], JSON.stringify(m));
        H.check(name + ': no sideways scrolling', !m.sideways.some(Boolean), JSON.stringify(m.sideways));
        H.check(name + ': each area can be focused and names its bundle',
            m.access.every(([tab, role, label], i) => tab === '0' && !!role && (label || '').includes('BundleMany0' + (i + 1))), JSON.stringify(m.access));
        H.check(name + ': file buttons keep clear of the edge', m.edge.every((x) => x >= 4), JSON.stringify(m.edge));
        H.check(name + ': download counts are not bold', m.weight === '400', m.weight);
        if (width > 640) H.check(name + ': file buttons stay under the Actions column', m.shift.every((x) => x <= 16), JSON.stringify(m.shift));
        // A file far down the list can be reached and its button works
        await page.click('#bundle-1-file-80 [data-action="ownerDownload"]', { timeout: 5000 }).catch(() => {});
        await page.waitForTimeout(200);
        H.check(name + ': the button of file 81 asks for that file', asked.splice(0).includes('HEAD /api/user/bundles/1/files/80/download'));
        // Every button of an encrypted bundle is disabled, so only the area itself takes focus
        const area = page.locator('#bundlesContainer [aria-label*="BundleMany03"][tabindex="0"]');
        const before = await area.count() === 1 && await area.evaluate((e) => { e.scrollTop = 0; e.focus(); return e.scrollTop; });
        await page.keyboard.press('PageDown');
        await page.waitForTimeout(400);
        H.check(name + ': an encrypted bundle\'s files scroll by keyboard', before === 0 && await area.evaluate((e) => e.scrollTop) > 50);
        await page.click('#bundlesToggleAllBtn');
        H.check(name + ': Collapse all hides them again', await shown() === 0 && /Expand all/.test(await page.textContent('#bundlesToggleAllBtn')));
    }
    await context.close();
}

// Pick, upload and publish 100 files on a phone-sized page; returns the link.
async function testUpload(browser, baseURL) {
    const context = await H.newBrowserContext(browser, baseURL, { viewport: PHONE });
    const page = await context.newPage();
    await page.goto(baseURL + '/');
    const paths = H.makeFiles(Array.from({ length: 100 }, (_, i) => ['photo-' + String(i).padStart(3, '0') + '.txt', 'file ' + i]));
    await page.setInputFiles('#fileInput', paths);
    await page.waitForFunction(() => !document.getElementById('uploadButton').disabled);
    H.check('upload: 100 files listed', (await page.$$('#bundleFileList li')).length === 100);
    checkList('upload list', await listBox(page, '#bundleFileList'));
    await page.setViewportSize({ width: 1280, height: 900 });
    checkList('upload list, 1280', await listBox(page, '#bundleFileList'));
    await page.setViewportSize(PHONE);
    // Removing a file far down the list doesn't jump back to the top
    await page.$eval('#bundleFileList', (e) => { e.scrollTop = 2000; });
    const [kept, left] = await page.$eval('#bundleFileList', (e) => { e.children[60].querySelector('button').click(); return [e.scrollTop, e.children.length]; });
    H.check('upload list: removing a file keeps the place', kept === 2000 && left === 99, kept + ' / ' + left);
    await page.setInputFiles('#fileInput', []).catch(() => {});
    await page.setInputFiles('#fileInput', paths);
    await page.waitForFunction(() => /100 files/.test(document.getElementById('uploadButton').textContent));
    await checkReachable('upload list', page, '#bundleFileList', '#uploadButton');

    await page.click('#uploadButton');
    await page.waitForSelector('#resultsSection:not(.hidden)', { timeout: 60000 });
    H.check('results: 100 files listed', (await page.$$('#bundleFilesInfo li')).length === 100);
    checkList('results list', await listBox(page, '#bundleFilesInfo'));
    await page.setViewportSize({ width: 1280, height: 900 });
    checkList('results list, 1280', await listBox(page, '#bundleFilesInfo'));
    await checkKeyboard('results list', page, '#bundleFilesInfo');
    const link = await page.inputValue('#downloadUrl');
    await context.close();
    const code = /#\/bundle\/([^/]+)/.exec(link)[1];
    const info = await (await fetch(baseURL + '/api/bundle/' + code + '/info')).json();
    H.check('published with file_count 100', info.file_count === 100 && info.files.length === 100, JSON.stringify([info.file_count, info.files && info.files.length]));
    return link;
}

async function testReceive100(browser, baseURL, link) {
    const r = await openLink(browser, baseURL, link, { userAgent: UA.chrome, viewport: PHONE });
    checkList('receive list', await listBox(r.page, '#bundleReceiveList'));
    await checkReachable('receive list', r.page, '#bundleReceiveList', '#bundleSaveAllButton');
    // Its Save buttons are disabled until files arrive
    await checkKeyboard('receive list', r.page, '#bundleReceiveList');
    await r.page.click('#bundleSaveAllButton');
    H.check('100 files: all downloaded, each once', await waitDownloads(r.page, r.downloads, 100), String(r.downloads.length));
    await r.context.close();
}

const small = (n) => Array.from({ length: n }, (_, i) => 'file ' + i);

// Save all: expect a share, or n downloads with the status text for n files.
async function testSaveAll(name, browser, baseURL, { downloads: n, text, gone = '', ...options }) {
    const direct = !!n && options.share !== 'fails';
    const r = await openLink(browser, baseURL, baseURL + '/#/bundle/ManyFiles001', { ...options, tapTwice: direct });
    await r.page.evaluate(() => { window.__statuses = []; });
    await r.page.click('#bundleSaveAllButton');
    if (!n) {
        await r.page.waitForTimeout(200);
        const s = await r.page.evaluate(() => ({ shared: window.__shared, onTap: window.__sharedOnTap }));
        H.check(name + ': share sheet, straight from the tap', s.shared[0] === options.expectShared && s.onTap && r.downloads.length === 0, JSON.stringify([s, r.downloads.length]));
        await r.context.close();
        return;
    }
    H.check(name + ': every file downloads, each once', await waitDownloads(r.page, r.downloads, n), JSON.stringify(r.downloads));
    await r.page.waitForFunction(() => /sent to/.test(document.getElementById('bundleStatus').textContent), null, { timeout: 10000 }).catch(() => {});
    const s = await r.page.evaluate(() => ({ off: window.__offMeanwhile, wake: window.__wake, focus: document.activeElement.id, shared: window.__shared, statuses: window.__statuses, waits: window.__waits, disabled: document.getElementById('bundleSaveAllButton').matches(':disabled, [aria-disabled="true"]') }));
    H.check(name + ': share ' + (options.share === 'fails' ? 'tried once' : 'not called'), s.shared.length === (options.share === 'fails' ? 1 : 0), JSON.stringify(s.shared));
    H.check(name + ': says "' + text + '"', s.statuses.includes(text), JSON.stringify(s.statuses));
    H.check(name + ': says so once the last one has started', s.statuses[s.statuses.length - 1] === text.replace('Saving ', '').replace(' to your', ' sent to your') + '.' + gone, JSON.stringify(s.statuses));
    H.check(name + ': one every 400 ms', s.waits.length === n, JSON.stringify(s.waits));
    H.check(name + ': Save all is off meanwhile, then on again', (s.off || !direct) && !s.disabled, JSON.stringify([s.off, s.disabled]));
    H.check(name + ': Save all keeps the focus', s.focus === 'bundleSaveAllButton', s.focus);
    H.check(name + ': the screen is kept awake until the last one has started', s.wake.during.length === n && s.wake.during.every((c) => c === 1) && s.wake.active === 0, JSON.stringify(s.wake));
    await r.context.close();
}

// A second tap while the share sheet opens must not start downloads beside it.
async function testDoubleShare(browser, baseURL) {
    const r = await openLink(browser, baseURL, baseURL + '/#/bundle/ManyFiles001', { userAgent: UA.iphone, share: 'pending', files: small(3) });
    await r.page.click('#bundleSaveAllButton');
    await r.page.click('#bundleSaveAllButton');
    await r.page.waitForTimeout(600);
    const s = await r.page.evaluate(() => ({ shared: window.__shared, status: document.getElementById('bundleStatus').textContent }));
    H.check('second tap while the share sheet opens: no downloads', s.shared.length === 2 && r.downloads.length === 0 && !/Saving/.test(s.status), JSON.stringify([s, r.downloads]));
    await r.context.close();
}

// A download that throws must not leave the button off or the screen locked on.
async function testBrokenDownload(browser, baseURL) {
    const r = await openLink(browser, baseURL, baseURL + '/#/bundle/ManyFiles001', { userAgent: UA.chrome, files: small(11), breakAt: 3 });
    await r.page.click('#bundleSaveAllButton');
    await r.page.waitForFunction(() => /^Only/.test(document.getElementById('bundleStatus').textContent), null, { timeout: 5000 }).catch(() => {});
    const s = await r.page.evaluate(() => ({ status: document.getElementById('bundleStatus').textContent, active: window.__wake.active,
        off: document.getElementById('bundleSaveAllButton').matches(':disabled, [aria-disabled="true"]') }));
    H.check('a download that fails: says how far it got', s.status === 'Only 2 of 11 files were sent to your downloads. Try again.', s.status);
    H.check('a download that fails: button back, screen lock released', !s.off && s.active === 0, JSON.stringify(s));
    r.downloads.length = 0;
    await r.page.click('#bundleSaveAllButton');
    H.check('a download that fails: Save all works again', await waitDownloads(r.page, r.downloads, 11), JSON.stringify(r.downloads));
    await r.context.close();
}

// Before the files are fetched every Save button is off, so only the list itself can take focus.
async function testBeforeFetching(browser, baseURL) {
    for (const [name, info, ready] of [['limited link', { max_downloads: 2 }, '#bundleGetFilesButton:not(.hidden)'], ['password link', { password_required: true }, '#bundlePasswordForm:not(.hidden)']]) {
        const r = await openLink(browser, baseURL, baseURL + '/#/bundle/ManyFiles001', { files: small(100), info, ready });
        H.check(name + ': every Save button is still off', await r.page.$$eval('#bundleReceiveList button', (b) => b.length === 100 && b.every((x) => x.disabled)));
        await checkKeyboard(name + ', receive list', r.page, '#bundleReceiveList');
        await r.context.close();
    }
}

(async () => {
    const { chromium } = H.loadPlaywright();
    const server = await H.startServer({ MAX_FILES_PER_BUNDLE: '100' });
    const base = server.baseURL;
    const browser = await chromium.launch({ chromiumSandbox: false });
    try {
        await testDashboard(browser, base);
        const link = await testUpload(browser, base);
        await testReceive100(browser, base, link);

        await testBeforeFetching(browser, base);
        await testDoubleShare(browser, base);
        await testBrokenDownload(browser, base);

        const chrome = { userAgent: UA.chrome };
        await testSaveAll('Chrome, 11 files', browser, base, { ...chrome, files: small(11), downloads: 11, text: 'Saving 11 files to your downloads' });
        await testSaveAll('Chrome, 10 files', browser, base, { ...chrome, files: small(10), expectShared: 10 });
        await testSaveAll('Chrome, 2 files over 50 MB', browser, base, { ...chrome, files: [Buffer.alloc(25 * MB), Buffer.alloc(25 * MB + 1)], downloads: 2, text: 'Saving 2 files to your downloads' });
        await testSaveAll('Chrome, 2 files of exactly 50 MB', browser, base, { ...chrome, files: [Buffer.alloc(25 * MB), Buffer.alloc(25 * MB)], expectShared: 2 });
        await testSaveAll('Chrome, 1 file over 50 MB', browser, base, { ...chrome, files: [Buffer.alloc(50 * MB + 1)], downloads: 1, text: 'Saving 1 file to your downloads' });
        // Files that can't be had any more don't count
        await testSaveAll('Chrome, 12 files, 2 used up', browser, base, { ...chrome, files: [null, ...small(10), null], expectShared: 10 });
        await testSaveAll('Chrome, 12 files, 1 used up', browser, base, { ...chrome, files: [null, ...small(11)], downloads: 11, text: 'Saving 11 files to your downloads', gone: GONE });
        await testSaveAll('Chrome, sharing fails', browser, base, { ...chrome, share: 'fails', files: small(3), downloads: 3, text: 'Saving 3 files to your downloads' });
        await testSaveAll('iPhone Safari, 11 files', browser, base, { userAgent: UA.iphone, files: small(11), expectShared: 11 });
        await testSaveAll('iPhone Chrome, 11 files', browser, base, { userAgent: UA.iphoneChrome, files: small(11), expectShared: 11 });
    } finally {
        await browser.close();
        server.stop();
    }
    H.finish();
})().catch((e) => { console.log('FAIL ' + (e && e.stack || e)); process.exit(1); });
