// Browser test: a chunked upload that has failed stops sending, and whatever
// still arrives from it must not disturb an upload started in the meantime. Run with SAFESHARE_BROWSER_TESTS=1 (see bundle-harness.js).

const H = require('./bundle-harness');
H.requireBrowserTests('upload-overlap.test.js');

const MB = 1024 * 1024;
const LINK = {
    chunked: /#\/claim\/[^/]+\/key\/[A-Za-z0-9_-]{43}$/,
    simple: /#\/claim\/[^/]+\/key\/[A-Za-z0-9_-]{43}$/,
    bundle: /#\/bundle\/[^/]+\/key\/[A-Za-z0-9_-]{43}$/,
};

function gate() {
    let open;
    const opened = new Promise((resolve) => { open = resolve; });
    return { open, opened };
}

const refuse = (route) => route.fulfill({ status: 400, contentType: 'application/json', body: '{"error":"boom","code":"BAD_CHUNK"}' });

async function openUploadPage(browser, baseURL) {
    const context = await H.newBrowserContext(browser, baseURL);
    await context.addInitScript(() => {
        window.__toasts = [];
        document.addEventListener('DOMContentLoaded', () => {
            const showToast = window.showToast;
            window.showToast = (message, type, ...rest) => {
                window.__toasts.push(type + ': ' + message);
                return showToast(message, type, ...rest);
            };
        });
    });
    const page = await context.newPage();
    await page.goto(baseURL + '/');
    await page.waitForFunction(() => document.getElementById('fileInput'));
    return { context, page };
}

async function startUpload(page, files) {
    await page.evaluate(() => {
        const toggle = document.getElementById('e2eEncryptionToggle');
        if (!toggle.checked) toggle.click();
    });
    await page.setInputFiles('#fileInput', files);
    await page.waitForFunction(() => !document.getElementById('uploadButton').disabled);
    await page.click('#uploadButton');
}

const pageState = (page) => page.evaluate(() => {
    const cancel = document.getElementById('removeFileButton');
    return {
        text: document.getElementById('progressText').textContent,
        bar: document.getElementById('progressFill').getAttribute('style'),
        speed: document.getElementById('uploadSpeed').textContent,
        shown: !document.getElementById('uploadProgress').classList.contains('hidden'),
        uploadDisabled: document.getElementById('uploadButton').disabled,
        inputDisabled: document.getElementById('fileInput').disabled,
        cancel: cancel.classList.contains('hidden') ? '' : cancel.textContent,
    };
});

const toasts = (page, type) => page.evaluate((type) => window.__toasts.filter((t) => t.startsWith(type + ':')), type);

// Chunk requests in order, how many of them were stopped, and screen locks held.
async function failOnce(browser, baseURL, file, setup) {
    const { context, page } = await openUploadPage(browser, baseURL);
    await page.evaluate(() => {
        window.__locks = 0;
        Object.defineProperty(navigator, 'wakeLock', { configurable: true, value: { request: async () => {
            window.__locks++;
            return { released: false, release: async () => { window.__locks--; } };
        } } });
    });
    const sent = [];
    let stopped = 0;
    page.on('request', (r) => { if (r.url().includes('/api/upload/chunk/')) sent.push(r.url()); });
    page.on('requestfailed', (r) => { if (r.url().includes('/api/upload/chunk/')) stopped++; });
    await setup(page);
    await startUpload(page, file);
    await page.waitForSelector('.toast-error', { timeout: 30000 });
    const sentAtFailure = sent.length;
    await page.waitForTimeout(700);
    const result = {
        stopped, sentAfter: sent.length - sentAtFailure, sent: sent.length,
        locks: await page.evaluate(() => window.__locks),
        toasts: await page.evaluate(() => window.__toasts), state: await pageState(page),
    };
    await context.close();
    return result;
}

async function testStops(browser, baseURL, small, large) {
    {
        const r = await failOnce(browser, baseURL, large, (page) => page.route('**/api/upload/chunk/**', async (route) => {
            if (!/\/0$/.test(route.request().url())) return; // never answered
            await page.waitForTimeout(500);
            await refuse(route);
        }));
        H.check('failed chunk: the chunks on their way are stopped', r.sent > 1 && r.stopped === r.sent - 1, r.stopped + ' of ' + r.sent);
        H.check('failed chunk: no more chunks are sent', r.sentAfter === 0, r.sentAfter + ' more');
        H.check('failed chunk: the screen lock is released', r.locks === 0, r.locks + ' held');
        H.check('failed chunk: one message', r.toasts.length === 1, JSON.stringify(r.toasts));
        H.check('failed chunk: the page is ready again', !r.state.uploadDisabled && !r.state.inputDisabled, JSON.stringify(r.state));
    }
    for (const [name, url, reply] of [
        ['failed start', '**/api/upload/init', { status: 400, body: '{"error":"no","code":"BAD"}' }],
        ['failed completion', '**/api/upload/complete/**', { status: 400, body: '{"error":"no","code":"BAD"}' }],
        ['failed assembly', '**/api/upload/status/**', { status: 200, body: '{"status":"failed","retryable":false,"error_message":"broken"}' }],
    ]) {
        const r = await failOnce(browser, baseURL, small, (page) => page.route(url, (route) => route.fulfill(Object.assign({ contentType: 'application/json' }, reply))));
        H.check(name + ': one message', r.toasts.length === 1, JSON.stringify(r.toasts));
        H.check(name + ': lock released and page ready again', r.locks === 0 && !r.state.uploadDisabled && !r.state.inputDisabled, JSON.stringify(r));
    }
}

// The first upload fails on chunk 0 while chunk 1 is held open; the second one
// runs until `finish`. late: how the held chunk ends. The page stops a failed
// upload, so that is switched off here to let the first one report late.
async function overlap(browser, baseURL, big, second, late) {
    const { context, page } = await openUploadPage(browser, baseURL);
    const heldChunk = gate();
    const holdReached = gate();
    const secondReached = gate();
    const secondMayEnd = gate();
    let firstId = null;
    let lateDone;

    await page.route('**/api/upload/chunk/**', async (route) => {
        const [, id, chunk] = /chunk\/([^/]+)\/(\d+)$/.exec(route.request().url());
        firstId = firstId || id;
        if (id !== firstId) return route.continue();
        if (chunk === '0') {
            await holdReached.opened;
            return refuse(route);
        }
        holdReached.open();
        await heldChunk.opened;
        lateDone = late(route);
        return lateDone;
    });
    const hold = async (route) => {
        secondReached.open();
        await secondMayEnd.opened;
        await route.continue().catch(() => { /* cancelled */ });
    };
    await page.route('**/api/upload/complete/**', hold);
    await page.route('**/api/upload', hold);

    await page.evaluate(() => {
        const abort = ChunkedUploader.prototype.abort;
        ChunkedUploader.prototype.abort = () => {};
        window.__restoreAbort = () => { ChunkedUploader.prototype.abort = abort; };
    });
    await startUpload(page, big);
    await page.waitForSelector('.toast-error', { timeout: 30000 });
    await page.evaluate(() => window.__restoreAbort());
    await startUpload(page, second);
    await secondReached.opened;
    const before = await pageState(page);

    heldChunk.open();
    for (let i = 0; i < 50 && !lateDone; i++) await page.waitForTimeout(20);
    await lateDone;
    await page.waitForTimeout(700);
    return { context, page, before, after: await pageState(page), finish: secondMayEnd.open };
}

(async () => {
    const { chromium } = H.loadPlaywright();
    const server = await H.startServer({ CHUNKED_UPLOAD_THRESHOLD: '1024' });
    const browser = await chromium.launch({ chromiumSandbox: false });
    const [large, big, big2, one, two] = H.makeFiles([
        ['large.bin', Buffer.alloc(45 * MB, 5)],
        ['big.bin', Buffer.alloc(7 * MB, 7)], ['big2.bin', Buffer.alloc(7 * MB, 9)], ['one.png', H.PNG_1PX], ['two.txt', 'second']]);
    const seconds = { chunked: [big2], simple: [one], bundle: [one, two] };

    try {
        await testStops(browser, server.baseURL, big, large);
        for (const [ending, late] of [['fails', refuse], ['succeeds', (route) => route.continue()]]) {
            for (const [kind, files] of Object.entries(seconds)) {
                const name = kind + ' upload, the old chunk ' + ending + ' late';
                const { context, page, before, after, finish } = await overlap(browser, server.baseURL, [big], files, late);
                H.check(name + ': bar, text, speed and buttons unchanged', JSON.stringify(after) === JSON.stringify(before),
                    JSON.stringify(before) + ' -> ' + JSON.stringify(after));
                H.check(name + ': selection and Upload stay locked', after.inputDisabled && after.uploadDisabled && after.shown, JSON.stringify(after));
                H.check(name + ': Cancel is offered', after.cancel === (kind === 'bundle' ? '' : 'Cancel Upload'), after.cancel);
                finish();
                await page.waitForSelector('#resultsSection:not(.hidden)', { timeout: 30000 });
                const link = await page.inputValue('#downloadUrl');
                H.check(name + ': the link carries its key', LINK[kind].test(link), link.replace(/key\/.*/, 'key/...'));
                const errors = await toasts(page, 'error');
                H.check(name + ': the failure is reported once', errors.length === 1, JSON.stringify(errors));

                if (kind === 'chunked' && ending === 'fails' && LINK[kind].test(link)) {
                    const reader = await context.newPage();
                    const download = reader.waitForEvent('download', { timeout: 30000 });
                    await reader.goto(link);
                    const saved = require('fs').readFileSync(await (await download).path());
                    H.check(name + ': the link opens the second file', saved.equals(Buffer.alloc(7 * MB, 9)), saved.length + ' bytes');
                }
                await context.close();
            }
        }

        for (const kind of ['chunked', 'simple']) {
            const name = kind + ' upload cancelled after the old one ended';
            const { context, page, finish } = await overlap(browser, server.baseURL, [big], seconds[kind], refuse);
            const offered = await page.evaluate(() => {
                const button = document.getElementById('removeFileButton');
                if (button.textContent !== 'Cancel Upload') return false;
                button.click();
                return true;
            });
            H.check(name + ': Cancel is there to press', offered);
            await page.waitForTimeout(300);
            finish();
            await page.waitForTimeout(500);
            const state = await pageState(page);
            H.check(name + ': the page is ready again', !state.uploadDisabled && !state.inputDisabled && !state.shown, JSON.stringify(state));
            const infos = await toasts(page, 'info');
            H.check(name + ': at most one message', infos.length === (kind === 'chunked' ? 1 : 0), JSON.stringify(infos));
            H.check(name + ': no link', await page.isHidden('#resultsSection'));
            await context.close();
        }
    } finally {
        await browser.close();
        server.stop();
    }
    H.finish();
})().catch((e) => { console.log('FAIL ' + (e && e.stack || e)); process.exit(1); });
