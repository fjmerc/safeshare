// Browser test: Ctrl+V on the upload page adds a screenshot or file. Run with
// SAFESHARE_BROWSER_TESTS=1 (see bundle-harness.js).

const fs = require('fs');
const path = require('path');
const H = require('./bundle-harness');
H.requireBrowserTests('paste-upload.test.js');

const png = { name: 'image.png', type: 'image/png', base64: H.PNG_1PX.toString('base64') };
const file = (name, type = 'application/octet-stream') => ({ name, type, base64: Buffer.from('data of ' + name).toString('base64') });
const pdf = file('report.pdf', 'application/pdf');

async function openPage(browser, baseURL, { context: options, before, url = '/' } = {}) {
    const context = await H.newBrowserContext(browser, baseURL, options);
    if (before) await before(context);
    const page = await context.newPage();
    // The page asks for /health in the same turn that binds its listeners.
    await Promise.all([page.waitForRequest('**/health'), page.goto(baseURL + url)]);
    return { context, page };
}

// Each entry of pastes is a clipboard: {files, text}. All are dispatched in one
// turn, on the focused element. Returns defaultPrevented for each.
function paste(page, ...pastes) {
    return page.evaluate((pastes) => pastes.map(({ files = [], text }) => {
        const data = new DataTransfer();
        for (const f of files) {
            const bytes = Uint8Array.from(atob(f.base64), (c) => c.charCodeAt(0));
            data.items.add(new File([bytes], f.name, { type: f.type, lastModified: f.lastModified }));
        }
        if (text !== undefined) data.setData('text/plain', text);
        const event = new ClipboardEvent('paste', { clipboardData: data, bubbles: true, cancelable: true });
        (document.activeElement || document.body).dispatchEvent(event);
        return event.defaultPrevented;
    }), pastes);
}

const selection = (page) => page.evaluate(() => ({
    title: document.querySelector('#dropZone h2').textContent,
    listed: [...document.querySelectorAll('#bundleFileList:not(.hidden) .bundle-file-name')].map((e) => e.textContent),
}));

// Removes the toasts on screen and returns their messages.
const takeToasts = (page) => page.evaluate(() => [...document.querySelectorAll('.toast')].map((toast) => {
    toast.remove();
    return toast.querySelector('.toast-message').textContent;
}));

const ready = (page) => page.waitForFunction(() => !document.getElementById('uploadButton').disabled);

// A paste of a file that must change nothing and be left to the browser.
async function ignored(page, name) {
    const before = JSON.stringify(await selection(page));
    await takeToasts(page);
    const [prevented] = await paste(page, { files: [file('other.bin')] });
    await page.waitForTimeout(400); // longer than a file takes to be prepared
    const after = JSON.stringify(await selection(page));
    const toasts = (await takeToasts(page)).filter((t) => t.startsWith('Pasted'));
    H.check(name, !prevented && after === before && toasts.length === 0, JSON.stringify({ prevented, before, after, toasts }));
}

async function taken(page, name, title) {
    const [prevented] = await paste(page, { files: [file(title)] });
    await ready(page);
    const seen = await selection(page);
    H.check(name, prevented && seen.title === title, JSON.stringify({ prevented, seen }));
}

const hint = (page) => page.evaluate(() => {
    const el = document.querySelector('#dropZone .paste-hint');
    return { shown: !!el && el.getClientRects().length > 0, text: el ? el.textContent.trim() : '' };
});

const patchConfig = (context, patch) => context.route('**/api/config', async (route) => {
    const response = await route.fetch();
    await route.fulfill({ response, json: Object.assign(await response.json(), patch) });
});

(async () => {
    const { chromium } = H.loadPlaywright();
    const server = await H.startServer();
    const loginServer = await H.startServer({ REQUIRE_AUTH_FOR_UPLOAD: 'true' });
    const browser = await chromium.launch({ chromiumSandbox: false });

    try {
        // What gets selected, and the hint.
        {
            const { context, page } = await openPage(browser, server.baseURL, { context: { viewport: { width: 1280, height: 900 } } });
            let requests = 0;
            page.on('request', (r) => { if (r.method() === 'POST') requests++; });

            const shown = await hint(page);
            H.check('the hint shows at 1280px', shown.shown && shown.text === 'or paste with Ctrl+V', JSON.stringify(shown));

            const [prevented] = await paste(page, { files: [png] });
            let toasts = await takeToasts(page);
            H.check('a toast names the pasted file', toasts.join() === 'Pasted pasted-image.png', JSON.stringify(toasts));
            await page.waitForFunction(() => document.querySelector('.toast-live-region[aria-live="polite"]').textContent.includes('Pasted pasted-image.png'));
            await ready(page);
            let seen = await selection(page);
            H.check('a pasted screenshot is selected as pasted-image.png', prevented && seen.title === 'pasted-image.png', JSON.stringify({ prevented, seen }));
            H.check('the hint stays with a file selected', (await hint(page)).shown);

            await taken(page, 'a second paste replaces the first', 'second.bin');
            await paste(page, { files: [pdf] });
            await ready(page);
            seen = await selection(page);
            H.check('a named file keeps its name', seen.title === 'report.pdf', JSON.stringify(seen));

            await takeToasts(page);
            await paste(page, { files: [pdf, png] });
            toasts = await takeToasts(page);
            H.check('a toast counts several pasted files', toasts.join() === 'Pasted 2 files', JSON.stringify(toasts));
            await ready(page);
            seen = await selection(page);
            H.check('two files make a bundle', seen.listed.join() === 'report.pdf,pasted-image.png' &&
                /Upload 2 files/.test(await page.textContent('#uploadButton')), JSON.stringify(seen));

            await page.click('#removeFileButton');
            H.check('the hint is there after Remove', (await hint(page)).shown &&
                (await selection(page)).title === 'Drop files here or click to browse');

            await paste(page, { files: [file('first.bin')] }, { files: [file('newer.bin')] });
            await ready(page);
            seen = await selection(page);
            H.check('a paste while the previous file is being checked wins', seen.title === 'newer.bin', JSON.stringify(seen));

            const html = 'a<img src=x onerror="window.injected=1">.bin';
            await takeToasts(page);
            await paste(page, { files: [file(html)] });
            const markup = await page.$$eval('.toast-message *', (els) => els.length);
            toasts = await takeToasts(page);
            H.check('HTML in a file name is shown as text', toasts.join() === 'Pasted ' + html && markup === 0 &&
                !(await page.evaluate(() => window.injected)), JSON.stringify({ toasts, markup }));
            await paste(page, { files: [file('newer.bin')] });
            await ready(page);

            const [textPrevented] = await paste(page, { text: 'just text' });
            H.check('a text-only paste is never prevented', !textPrevented && (await selection(page)).title === 'newer.bin');
            H.check('pasting uploads nothing', requests === 0, 'POSTs: ' + requests);

            await page.focus('#uploadPassword');
            await ignored(page, 'ignored with the cursor in the password field');
            await page.focus('#expirationHours');
            await ignored(page, 'ignored with the cursor in a number field');
            await page.evaluate(() => {
                const editable = document.createElement('div');
                editable.id = 'editable';
                editable.contentEditable = 'true';
                document.body.appendChild(editable);
                editable.focus();
            });
            await ignored(page, 'ignored with the cursor in editable text');
            await page.evaluate(() => document.getElementById('editable').remove());

            await page.focus('#neverExpire');
            await taken(page, 'a focused checkbox does not block a paste', 'checkbox.bin');
            await page.focus('#browseButton');
            await taken(page, 'a focused button does not block a paste', 'button.bin');

            for (const id of ['shareModal', 'e2eDecryptOverlay']) {
                await page.evaluate((id) => document.getElementById(id).classList.remove('hidden'), id);
                await page.waitForTimeout(50); // dialogs.js moves focus into the dialog
                await ignored(page, 'ignored with #' + id + ' open');
                await page.evaluate((id) => document.getElementById(id).classList.add('hidden'), id);
                await taken(page, 'taken again once #' + id + ' is closed', id + '.bin');
            }

            await page.click('#pickupTabButton');
            await ignored(page, 'ignored on the Pickup tab');
            await context.close();
        }

        // A real Ctrl+V of a screenshot on the clipboard.
        {
            const { context, page } = await openPage(browser, server.baseURL, { context: { permissions: ['clipboard-read', 'clipboard-write'] } });
            await page.evaluate(async (base64) => {
                const blob = new Blob([Uint8Array.from(atob(base64), (c) => c.charCodeAt(0))], { type: 'image/png' });
                await navigator.clipboard.write([new ClipboardItem({ 'image/png': blob })]);
            }, png.base64);
            await page.keyboard.press('Control+V');
            await page.waitForTimeout(500);
            const seen = await selection(page);
            H.check('Ctrl+V adds a screenshot', seen.title === 'pasted-image.png', JSON.stringify(seen));
            await context.close();
        }

        // A long name without spaces on a narrow screen.
        {
            const { context, page } = await openPage(browser, server.baseURL, { context: { viewport: { width: 390, height: 844 } } });
            await paste(page, { files: [file('x'.repeat(200) + '.bin')] });
            await page.waitForTimeout(400); // the toast slides in
            const box = await page.evaluate(() => {
                const toast = document.querySelector('.toast').getBoundingClientRect();
                const message = document.querySelector('.toast-message');
                return { left: toast.left, right: toast.right, messageRight: message.getBoundingClientRect().right,
                    wrap: getComputedStyle(message).overflowWrap };
            });
            H.check('a long name stays inside the screen', box.left >= 0 && box.right <= 390 && box.messageRight <= box.right && box.wrap === 'anywhere', JSON.stringify(box));
            await context.close();
        }

        // Choosing the same file again with Browse.
        {
            const { context, page } = await openPage(browser, server.baseURL);
            const [path] = H.makeFiles([['browsed.bin', 'data']]);
            const browse = async () => {
                const [chooser] = await Promise.all([page.waitForEvent('filechooser'), page.click('#browseButton')]);
                await chooser.setFiles(path);
                await page.waitForTimeout(500);
            };
            await browse();
            await taken(page, 'a paste replaces a browsed file', 'pasted.bin');
            await browse();
            const seen = await selection(page);
            H.check('Browse picks the first file again', seen.title === 'browsed.bin', JSON.stringify(seen));
            await context.close();
        }

        // An index.html from before the hint, served with the new app.js.
        for (const blocked of [false, true]) {
            const errors = [];
            const { context, page } = await openPage(browser, server.baseURL, {
                before: async (context) => {
                    context.on('weberror', (e) => errors.push(e.error().message));
                    await context.addInitScript(() => Object.defineProperty(navigator, 'platform', { get: () => 'MacIntel' }));
                    const html = fs.readFileSync(path.join(H.repoRoot, 'internal/static/web/index.html'), 'utf8')
                        .replace(/<div class="paste-hint">.*<\/div>/, '');
                    if (html.includes('paste-hint')) throw new Error('hint not removed');
                    await context.route(server.baseURL + '/', (route) => route.fulfill({ contentType: 'text/html', body: html }));
                    if (blocked) {
                        await context.addInitScript(() => Object.defineProperty(window.crypto, 'subtle', { value: undefined }));
                        await patchConfig(context, { client_encryption_required: true });
                    }
                },
            });
            if (blocked) {
                await page.waitForTimeout(500);
                H.check('without the hint element, a blocked page has no errors',
                    errors.length === 0 && await page.isVisible('#e2eUnsupportedMsg'), errors.join());
            } else {
                const chooser = page.waitForEvent('filechooser', { timeout: 5000 });
                await page.click('#browseButton');
                await (await chooser).setFiles(H.makeFiles([['old-page.bin', 'data']]));
                await ready(page);
                await page.click('#uploadButton');
                await page.waitForSelector('#resultsSection:not(.hidden)', { timeout: 10000 });
                H.check('without the hint element, Browse and Upload work', errors.length === 0, errors.join());
            }
            await context.close();
        }

        // Upload a pasted screenshot; then nothing is taken during or after.
        {
            const { context, page } = await openPage(browser, server.baseURL);
            let release;
            const held = new Promise((resolve) => { release = resolve; });
            await page.route('**/api/upload', async (route) => { await held; await route.continue(); });
            await page.evaluate(() => {
                const append = FormData.prototype.append;
                FormData.prototype.append = function (name, value, ...rest) {
                    if (name === 'file') window.sent = { name: value.name, type: value.type, lastModified: value.lastModified };
                    return append.call(this, name, value, ...rest);
                };
            });
            await paste(page, { files: [Object.assign({ lastModified: 12345 }, png)] });
            await ready(page);
            await page.click('#uploadButton');
            await page.waitForSelector('#dropZone.disabled');
            H.check('the hint is not shown during an upload', !(await page.isVisible('#dropZone .paste-hint')));
            await ignored(page, 'ignored during an upload');
            release();
            await page.waitForSelector('#resultsSection:not(.hidden)', { timeout: 30000 });

            const sent = await page.evaluate(() => window.sent);
            H.check('the renamed file keeps its type and time', !!sent && sent.name === 'pasted-image.png' &&
                sent.type === 'image/png' && sent.lastModified === 12345, JSON.stringify(sent));
            const code = (await page.textContent('#claimCode')).trim();
            const info = await (await fetch(server.baseURL + '/api/claim/' + code + '/info')).json();
            H.check('the server receives pasted-image.png', info.original_filename === 'pasted-image.png' &&
                info.mime_type === 'image/png', JSON.stringify(info));
            await ignored(page, 'ignored on the results view');
            await context.close();
        }

        // A bundle link page.
        {
            const { context, page } = await openPage(browser, server.baseURL);
            await paste(page, { files: [pdf, png] });
            await ready(page);
            await page.click('#uploadButton');
            await page.waitForSelector('#resultsSection:not(.hidden)', { timeout: 30000 });
            const url = await page.inputValue('#downloadUrl');
            await context.close();

            const receive = await openPage(browser, server.baseURL, { url: url.slice(url.indexOf('/#')) });
            await receive.page.waitForSelector('#bundleView:not(.hidden)');
            await ignored(receive.page, 'ignored on a bundle page');
            await receive.context.close();
        }

        // Login required and nobody signed in.
        {
            const { context, page } = await openPage(browser, loginServer.baseURL);
            H.check('login required hides the drop zone', !(await page.isVisible('#dropZone')));
            await ignored(page, 'ignored with login required and nobody signed in');
            await context.close();
        }

        // This browser cannot upload under the server's rules.
        {
            const { context, page } = await openPage(browser, server.baseURL, {
                before: async (context) => {
                    await context.addInitScript(() => Object.defineProperty(window.crypto, 'subtle', { value: undefined }));
                    await patchConfig(context, { client_encryption_required: true });
                },
            });
            H.check('uploading is blocked', await page.isVisible('#e2eUnsupportedMsg'));
            H.check('no hint when uploading is blocked', !(await hint(page)).shown);
            await ignored(page, 'ignored when uploading is blocked');
            await context.close();
        }

        // Touch devices and Macs.
        {
            const { context, page } = await openPage(browser, server.baseURL, { context: { viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: true } });
            H.check('touch is emulated', await page.evaluate(() => matchMedia('(pointer: coarse)').matches));
            H.check('the hint is hidden on touch devices', !(await hint(page)).shown);
            await context.close();

            const mac = await openPage(browser, server.baseURL, {
                before: (context) => context.addInitScript(() => Object.defineProperty(navigator, 'platform', { get: () => 'MacIntel' })),
            });
            const shown = await hint(mac.page);
            H.check('a Mac is told ⌘V', shown.text === 'or paste with ⌘V', JSON.stringify(shown));
            await mac.context.close();
        }
    } catch (e) {
        H.check('test run', false, e.stack);
    } finally {
        await browser.close();
        server.stop();
        loginServer.stop();
    }
    H.finish();
})();
