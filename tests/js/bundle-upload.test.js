// Browser test: choosing several files on the upload page gives one bundle
// link. Run with SAFESHARE_BROWSER_TESTS=1 (see bundle-harness.js).

const H = require('./bundle-harness');
H.requireBrowserTests('bundle-upload.test.js');

async function openUploadPage(browser, baseURL) {
    const context = await H.newBrowserContext(browser, baseURL);
    const page = await context.newPage();
    await page.goto(baseURL + '/');
    await page.waitForFunction(() => document.getElementById('fileInput'));
    return { context, page };
}

async function setE2E(page, on) {
    await page.evaluate((on) => {
        const t = document.getElementById('e2eEncryptionToggle');
        if (t && t.checked !== on) t.click();
    }, on);
}

async function uploadBundle(page, files) {
    await page.setInputFiles('#fileInput', files);
    await page.waitForSelector('#bundleFileList:not(.hidden)');
    await page.waitForFunction(() => !document.getElementById('uploadButton').disabled);
    await page.click('#uploadButton');
}

// Records what the progress area shows, every time any of it changes.
async function recordProgress(page) {
    await page.evaluate(() => {
        const get = (id) => document.getElementById(id);
        const log = window.progressLog = [];
        new MutationObserver(() => {
            const scale = /scaleX\(([^)]+)\)/.exec(get('progressFill').style.transform);
            log.push({ text: get('progressText').textContent, bar: scale ? Number(scale[1]) : 0,
                speed: get('uploadSpeed').textContent, eta: get('uploadETA').textContent });
        }).observe(get('uploadProgress'), { subtree: true, childList: true, characterData: true, attributes: true });
    });
}

const progressLog = (page) => page.evaluate(() => window.progressLog);
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const sized = (prefix, sizes) => H.makeFiles(sizes.map((size, i) => [prefix + i + '.bin', Buffer.alloc(size, i + 1)]));
const barNeverFalls = (log) => log.every((s, i) => i === 0 || s.bar >= log[i - 1].bar);
const TIME_LEFT = /^(\d+ sec|\d+ min|\d+h( \d+m)?) remaining$/;
const noBadNumbers = (log) => log.every((s) => !/NaN|Infinity|undefined|-\d/.test(s.text + s.speed + s.eta) &&
    (s.eta === '' || TIME_LEFT.test(s.eta)));

// Stands in for uploadBundle, so a test can script the progress and the clock.
async function scriptUpload(page) {
    await page.evaluate(() => {
        let now = 1e12;
        Date.now = () => now;
        window.tick = (ms) => { now += ms; };
        SafeShareBundleUpload.uploadBundle = (opts) => new Promise((resolve, reject) => {
            window.failUpload = () => reject(new Error('boom'));
            window.emit = (stage, loadedKB, filesDone) => opts.onProgress({
                stage, filesDone, fileCount: opts.files.length,
                loadedBytes: loadedKB * 1024, totalBytes: 400 * 1024
            });
        });
    });
}

// Moves the fake clock, reports progress, and returns what is on screen.
const step = (page, ms, stage, loadedKB, filesDone) => page.evaluate(([ms, stage, loadedKB, filesDone]) => {
    window.tick(ms);
    if (stage) window.emit(stage, loadedKB, filesDone);
    return { speed: document.getElementById('uploadSpeed').textContent, eta: document.getElementById('uploadETA').textContent };
}, [ms, stage, loadedKB, filesDone]);

const shows = (name, seen, speed, eta) => H.check(name, seen.speed === speed && seen.eta === eta, JSON.stringify(seen));

async function slowUploads(page, ms) {
    await page.route('**/api/upload', async (route) => {
        await sleep(ms);
        await route.continue();
    });
}

(async () => {
    const { chromium } = H.loadPlaywright();
    const server = await H.startServer();
    const browser = await chromium.launch({ chromiumSandbox: false });
    const pngs = H.makeFiles([['one.png', H.PNG_1PX], ['two.png', H.PNG_1PX], ['three.png', H.PNG_1PX]]);

    try {
        // Plain bundle: one link, one QR code, three files on the server.
        {
            const { context, page } = await openUploadPage(browser, server.baseURL);
            await setE2E(page, false);
            await page.setInputFiles('#fileInput', pngs);
            const listed = await page.$$eval('#bundleFileList li', (lis) => lis.length);
            H.check('three files are listed before upload', listed === 3, 'listed ' + listed);
            H.check('upload button names the bundle', /3 files/.test(await page.textContent('#uploadButton')));
            await page.click('#uploadButton');
            await page.waitForSelector('#resultsSection:not(.hidden)', { timeout: 30000 });
            const url = await page.inputValue('#downloadUrl');
            const m = /\/#\/bundle\/([A-Za-z0-9_-]+)$/.exec(url);
            H.check('result is one bundle link', !!m, url);
            H.check('one QR code', (await page.$$('#qrcode canvas, #qrcode img')).length >= 1 &&
                (await page.$$eval('#qrcode > *', (els) => els.filter((e) => e.tagName === 'CANVAS').length)) <= 1);
            const filesShown = await page.$$eval('#bundleFilesInfo li', (lis) => lis.map((li) => li.textContent));
            H.check('results list the files', filesShown.length === 3 && filesShown[0].includes('one.png'), JSON.stringify(filesShown));
            const info = await (await fetch(server.baseURL + '/api/bundle/' + m[1] + '/info')).json();
            H.check('server has three files', info.file_count === 3 && info.files[2].original_filename === 'three.png', JSON.stringify(info));
            await context.close();
        }

        // Encrypted bundle: the link carries the key, the server has a manifest.
        {
            const { context, page } = await openUploadPage(browser, server.baseURL);
            await setE2E(page, true);
            await page.evaluate(() => {
                const hide = document.getElementById('e2eHideFilenameToggle');
                if (hide && !hide.checked) hide.click();
            });
            await uploadBundle(page, pngs.slice(0, 2));
            await page.waitForSelector('#resultsSection:not(.hidden)', { timeout: 30000 });
            const url = await page.inputValue('#downloadUrl');
            const m = /\/#\/bundle\/([A-Za-z0-9_-]+)\/key\/[A-Za-z0-9_-]{43}$/.exec(url);
            H.check('encrypted bundle link carries the key', !!m, url);
            const info = m && await (await fetch(server.baseURL + '/api/bundle/' + m[1] + '/info')).json();
            H.check('encrypted bundle stored a manifest', !!(info && info.client_encrypted && info.encrypted_manifest), JSON.stringify(info));
            H.check('with Hide filename, the server never sees the names', !!info && info.files.every((f) => f.original_filename === 'encrypted.bin'), JSON.stringify(info && info.files));
            await context.close();
        }

        // A file that fails: no link, and the draft is deleted.
        {
            const { context, page } = await openUploadPage(browser, server.baseURL);
            await setE2E(page, false);
            let uploads = 0;
            await page.route('**/api/upload', (route) => {
                uploads++;
                if (uploads === 2) {
                    return route.fulfill({ status: 500, contentType: 'application/json', body: '{"error":"boom","code":"INTERNAL_ERROR"}' });
                }
                return route.continue();
            });
            const deleted = page.waitForResponse((r) => r.request().method() === 'DELETE' && /\/api\/bundles\/\d+$/.test(r.url()), { timeout: 30000 });
            await uploadBundle(page, pngs);
            const del = await deleted;
            H.check('failed bundle is deleted', del.status() === 204, 'status ' + del.status());
            await page.waitForTimeout(500);
            H.check('no link is shown after a failure', await page.isHidden('#resultsSection'));
            await context.close();
        }

        // Speed, time left and files done while the bundle uploads.
        {
            const { context, page } = await openUploadPage(browser, server.baseURL);
            await setE2E(page, false);
            await slowUploads(page, 300);
            await recordProgress(page);
            await uploadBundle(page, sized('slow', Array(8).fill(20 * 1024)));
            await page.waitForSelector('#resultsSection:not(.hidden)', { timeout: 30000 });
            const log = await progressLog(page);
            H.check('speed is shown', log.some((s) => /\/s$/.test(s.speed)), JSON.stringify(log.slice(-3)));
            H.check('time left is shown', log.some((s) => /remaining$/.test(s.eta)), JSON.stringify(log.slice(-3)));
            const texts = log.map((s) => s.text).filter((t) => t !== 'Starting upload...' && t !== 'Uploading...');
            H.check('text counts the files done', texts.length > 0 && texts.every((t) => /^Uploading: \d+ of 8 files done$/.test(t)) &&
                texts.includes('Uploading: 8 of 8 files done'), JSON.stringify([...new Set(texts)]));
            H.check('the bar never goes backwards', barNeverFalls(log.filter((s) => s.text !== 'Uploading...')), JSON.stringify(log.map((s) => s.bar)));
            H.check('speed and time left are always numbers', noBadNumbers(log), JSON.stringify(log));
            await context.close();
        }

        // The bar follows bytes, not the number of files.
        {
            const { context, page } = await openUploadPage(browser, server.baseURL);
            await setE2E(page, false);
            let uploads = 0;
            let release;
            const held = new Promise((resolve) => { release = resolve; });
            let secondStarted;
            const second = new Promise((resolve) => { secondStarted = resolve; });
            await page.route('**/api/upload', async (route) => {
                if (++uploads === 2) {
                    secondStarted();
                    await held;
                }
                await route.continue();
            });
            await uploadBundle(page, sized('weight', [900 * 1024, 100 * 1024]));
            await second;
            const shown = await page.evaluate(() => ({
                transform: document.getElementById('progressFill').style.transform,
                text: document.getElementById('progressText').textContent
            }));
            const bar = Number(/scaleX\(([^)]+)\)/.exec(shown.transform)[1]);
            H.check('the bar follows bytes', Math.abs(bar - 0.9) < 0.005, JSON.stringify(shown));
            H.check('one of two files done', shown.text === 'Uploading: 1 of 2 files done', shown.text);
            release();
            await page.waitForSelector('#resultsSection:not(.hidden)', { timeout: 30000 });
            await context.close();
        }

        // Encrypted: each file is prepared before it is uploaded.
        {
            const { context, page } = await openUploadPage(browser, server.baseURL);
            await setE2E(page, true);
            await recordProgress(page);
            await uploadBundle(page, sized('enc', Array(2).fill(20 * 1024)));
            await page.waitForSelector('#resultsSection:not(.hidden)', { timeout: 30000 });
            const texts = (await progressLog(page)).map((s) => s.text);
            const preparing = texts.indexOf('Encrypting...');
            const uploading = texts.findIndex((t) => t.startsWith('Uploading: '));
            H.check('text reads Encrypting... before the file uploads', preparing >= 0 && preparing < uploading, JSON.stringify([...new Set(texts)]));
            await context.close();
        }

        // Scripted progress: 4 files of 100 KB, each taking a while to encrypt.
        {
            const { context, page } = await openUploadPage(browser, server.baseURL);
            await setE2E(page, false);
            await scriptUpload(page);
            await uploadBundle(page, sized('script', Array(4).fill(100 * 1024)));

            await step(page, 0, 'preparing', 0, 0);
            await step(page, 2000, 'uploading', 0, 0);
            shows('time left counts the files still to encrypt', await step(page, 1000, 'uploading', 50, 0), '50 KB/s', '13 sec remaining');
            await step(page, 1000, 'uploading', 100, 0);
            await step(page, 0, 'preparing', 100, 1);
            await sleep(300);
            shows('a short pause leaves the speed up', await step(page, 0), '50 KB/s', '12 sec remaining');
            await sleep(1000);
            shows('a long pause blanks the speed', await step(page, 0), '', '12 sec remaining');
            shows('the numbers come back, with the pause left out of the speed',
                await step(page, 4000, 'uploading', 100, 1), '50 KB/s', '12 sec remaining');
            shows('the pause stays out of the next sample', await step(page, 1000, 'uploading', 150, 1), '50 KB/s', '11 sec remaining');
            await step(page, 0, 'preparing', 150, 2);
            await step(page, 0, 'uploading', 150, 2);
            await sleep(1200);
            shows('no timer is left running once sending resumes', await step(page, 0), '50 KB/s', '7 sec remaining');
            shows('nothing left to send blanks both', await step(page, 1000, 'uploading', 400, 3), '', '');
            shows('and they stay blank', await step(page, 1000, 'uploading', 400, 4), '', '');

            // A failure during a pause must not blank the next upload's speed.
            await step(page, 0, 'preparing', 100, 1);
            await page.evaluate(() => window.failUpload());
            await page.waitForFunction(() => !document.getElementById('uploadButton').disabled);
            await page.click('#uploadButton');
            await step(page, 0, 'uploading', 0, 0);
            shows('the next upload starts its own numbers', await step(page, 1000, 'uploading', 50, 0), '50 KB/s', '7 sec remaining');
            await sleep(1200);
            shows('no timer outlives a failed upload', await step(page, 0), '50 KB/s', '7 sec remaining');
            await context.close();
        }

        // Scripted progress: the first file prepared is empty.
        {
            const { context, page } = await openUploadPage(browser, server.baseURL);
            await setE2E(page, false);
            await scriptUpload(page);
            await uploadBundle(page, sized('first-empty', [0, 100 * 1024]));
            await step(page, 0, 'preparing', 0, 0);
            await step(page, 500, 'uploading', 0, 0);
            shows('no bytes prepared yet adds no time', await step(page, 1000, 'uploading', 50, 0), '50 KB/s', '7 sec remaining');
            await context.close();
        }

        // Empty files.
        for (const [label, sizes] of [['an empty and a normal file', [0, 2048]], ['two empty files', [0, 0]]]) {
            for (const e2e of [false, true]) {
                const { context, page } = await openUploadPage(browser, server.baseURL);
                await setE2E(page, e2e);
                await recordProgress(page);
                await uploadBundle(page, sized('empty', sizes));
                const done = await page.waitForSelector('#resultsSection:not(.hidden)', { timeout: 30000 }).then(() => true, () => false);
                const log = await progressLog(page);
                H.check(label + ' (e2e=' + e2e + ') upload', done, JSON.stringify(log.slice(-3)));
                H.check(label + ' (e2e=' + e2e + ') fill the bar with no bad numbers',
                    log.some((s) => s.bar === 1) && noBadNumbers(log), JSON.stringify(log));
                if (sizes.every((size) => size === 0)) {
                    H.check(label + ' (e2e=' + e2e + ') show no speed or time left',
                        log.every((s) => s.speed === '' && s.eta === ''), JSON.stringify(log));
                }
                await context.close();
            }
        }

        // A failure clears speed and time left, and the next upload starts clean.
        {
            const { context, page } = await openUploadPage(browser, server.baseURL);
            await setE2E(page, false);
            let uploads = 0;
            await page.route('**/api/upload', async (route) => {
                await sleep(400);
                if (++uploads === 4) {
                    return route.fulfill({ status: 500, contentType: 'application/json', body: '{"error":"boom","code":"INTERNAL_ERROR"}' });
                }
                return route.continue();
            });
            const files = sized('again', Array(4).fill(20 * 1024));
            await recordProgress(page);
            await uploadBundle(page, files);
            await page.waitForSelector('#uploadProgress', { state: 'hidden', timeout: 30000 });
            H.check('stats were showing before the failure', (await progressLog(page)).some((s) => s.speed));
            H.check('failure clears speed and time left',
                (await page.textContent('#uploadSpeed')) === '' && (await page.textContent('#uploadETA')) === '');
            await page.waitForFunction(() => !document.getElementById('uploadButton').disabled);
            await page.evaluate(() => { window.progressLog.length = 0; });
            await page.click('#uploadButton');
            await page.waitForSelector('#resultsSection:not(.hidden)', { timeout: 30000 });
            const log = await progressLog(page);
            const first = log.find((s) => s.text === 'Starting upload...');
            H.check('second upload starts clean', !!first && first.bar === 0 && first.speed === '' && first.eta === '', JSON.stringify(log.slice(0, 3)));
            await context.close();
        }

        // The files can't be changed while they upload.
        {
            const { context, page } = await openUploadPage(browser, server.baseURL);
            await setE2E(page, false);
            await page.evaluate(() => {
                window.uploads = 0;
                SafeShareBundleUpload.uploadBundle = () => { window.uploads++; return new Promise((resolve, reject) => { window.failUpload = () => reject(new Error('boom')); }); };
            });
            await uploadBundle(page, pngs);
            const list = () => page.evaluate(() => {
                const l = document.getElementById('bundleFileList');
                const buttons = [...l.querySelectorAll('button')];
                return { files: l.children.length, off: buttons.filter((b) => b.disabled).length, tab: l.getAttribute('tabindex'), shown: !l.classList.contains('hidden') };
            });
            const during = await list();
            H.check('uploading: every remove button is off and the list takes focus', during.files === 3 && during.off === 3 && during.tab === '0', JSON.stringify(during));
            H.check('uploading: Remove Files and Browse are out of reach', await page.isHidden('#removeFileButton') && await page.isDisabled('#browseButton') && await page.isDisabled('#fileInput'));
            // Go round the disabled controls: x, drop, picker and Upload itself
            await page.evaluate(() => {
                const x = document.querySelector('#bundleFileList button');
                x.disabled = false;
                x.click();
                x.disabled = true;
                for (const names of [['new.txt'], ['new1.txt', 'new2.txt']]) {
                    const dt = new DataTransfer();
                    names.forEach((n) => dt.items.add(new File(['x'], n)));
                    document.getElementById('dropZone').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
                    const input = document.getElementById('fileInput');
                    input.files = dt.files;
                    input.dispatchEvent(new Event('change'));
                }
            });
            await sleep(500); // one file is "prepared" for 300 ms, then Upload is enabled
            const off = await page.isDisabled('#uploadButton');
            await page.evaluate(() => { const b = document.getElementById('uploadButton'); b.disabled = false; b.click(); b.disabled = true; });
            const still = await list();
            H.check('uploading: nothing changes the files', still.files === 3 && still.shown && off, JSON.stringify([still, off]));
            H.check('uploading: no second upload starts', await page.evaluate(() => window.uploads) === 1, String(await page.evaluate(() => window.uploads)));
            await page.evaluate(() => window.failUpload());
            await page.waitForFunction(() => !document.getElementById('uploadButton').disabled, null, { timeout: 5000 });
            const after = await list();
            H.check('after a failure the files can be changed again', after.files === 3 && after.off === 0 && after.tab === null, JSON.stringify(after));
            await page.click('#bundleFileList li:first-child button');
            H.check('and removing one works', (await list()).files === 2);
            await context.close();
        }

        // Nor can a single file while it is being encrypted.
        {
            const { context, page } = await openUploadPage(browser, server.baseURL);
            await setE2E(page, true);
            await page.evaluate(() => {
                const encrypt = SafeShareCrypto.encryptFile;
                SafeShareCrypto.encryptFile = async (...args) => { await new Promise((r) => { window.goOn = r; }); return encrypt(...args); };
            });
            await page.setInputFiles('#fileInput', pngs[0]);
            await page.waitForFunction(() => !document.getElementById('uploadButton').disabled);
            await page.click('#uploadButton');
            await page.waitForFunction(() => window.goOn);
            H.check('encrypting one file: it can\'t be removed or replaced', await page.isHidden('#removeFileButton') && await page.isDisabled('#browseButton') && await page.isDisabled('#fileInput'));
            await page.evaluate(() => window.goOn());
            const done = await page.waitForSelector('#resultsSection:not(.hidden)', { timeout: 15000 }).then(() => true, () => false);
            H.check('encrypting one file: then it uploads', done && await page.textContent('#fileName') === 'one.png');
            await context.close();
        }

        // A bundle-upload.js left over from an older version reports progress in
        // its own shape: the upload still works and nothing odd is shown.
        {
            const { context, page } = await openUploadPage(browser, server.baseURL);
            await setE2E(page, true);
            await page.evaluate(() => {
                const real = window.SafeShareBundleUpload.uploadBundle;
                window.SafeShareBundleUpload.uploadBundle = (opts) => real(Object.assign({}, opts, {
                    onProgress: (p) => opts.onProgress({ index: 0, count: 2, fraction: 0.5, stage: p.stage, name: 'x' }),
                }));
                window.__texts = [];
                const text = document.getElementById('progressText');
                new MutationObserver(() => window.__texts.push(text.textContent)).observe(text, { childList: true, characterData: true, subtree: true });
            });
            await uploadBundle(page, pngs.slice(0, 2));
            const done = await page.waitForSelector('#resultsSection:not(.hidden)', { timeout: 10000 }).then(() => true, () => false);
            H.check('older bundle-upload.js: the upload completes', done);
            const texts = await page.evaluate(() => window.__texts);
            H.check('older bundle-upload.js: no "undefined" shown', !texts.some((t) => /undefined|NaN/.test(t)), JSON.stringify(texts));
            await context.close();
        }

        // A browser whose notification permission request misbehaves: the link,
        // with its key, is shown all the same.
        for (const [name, files] of [['one file', pngs.slice(0, 1)], ['bundle', pngs.slice(0, 2)]]) {
            const { context, page } = await openUploadPage(browser, server.baseURL);
            await setE2E(page, true);
            await page.evaluate(() => {
                window.__resultsShown = null;
                window.Notification = class {
                    static get permission() { return 'default'; }
                    static requestPermission() {
                        window.__resultsShown = !document.getElementById('resultsSection').classList.contains('hidden') &&
                            document.getElementById('downloadUrl').value.includes('/key/');
                    }
                };
            });
            await page.setInputFiles('#fileInput', files);
            await page.waitForFunction(() => !document.getElementById('uploadButton').disabled);
            await page.click('#uploadButton');
            const shown = await page.waitForSelector('#resultsSection:not(.hidden)', { timeout: 10000 }).then(() => true, () => false);
            H.check('notification fails, ' + name + ': the link is shown with its key', shown && /\/key\/[A-Za-z0-9_-]{43}$/.test(await page.inputValue('#downloadUrl')));
            H.check('notification fails, ' + name + ': asked for only once the results are on screen', await page.evaluate(() => window.__resultsShown) === true);
            H.check('notification fails, ' + name + ': no error shown', (await page.$$('.toast-error, .toast-warning')).length === 0);
            await context.close();
        }

        // A slow check of a file that has been replaced must not touch the page.
        {
            const slow = H.makeFiles([['slow-a.bin', ''], ['slow-b.bin', '']]);
            slow.forEach((file) => require('fs').truncateSync(file, 101 * 1024 * 1024)); // over 100 MB: read before use
            const shown = (page) => page.evaluate(() => ({
                title: document.querySelector('#dropZone h2').textContent, button: document.getElementById('uploadButton').textContent,
                disabled: document.getElementById('uploadButton').disabled, listed: document.querySelectorAll('#bundleSelection:not(.hidden) li').length,
                errors: document.querySelectorAll('.toast-error').length,
            }));
            for (const [name, next, ending] of [
                ['passes while the next file is still checked', [slow[1]], 'onload'],
                ['fails while the next file is still checked', [slow[1]], 'onerror'],
                ['fails after the next file is ready', pngs.slice(0, 1), 'onerror'],
                ['fails after a bundle is chosen', pngs.slice(0, 2), 'onerror'],
            ]) {
                const { context, page } = await openUploadPage(browser, server.baseURL);
                await page.evaluate(() => {
                    window.__readers = [];
                    window.FileReader = class { readAsArrayBuffer() { window.__readers.push(this); } };
                });
                await page.setInputFiles('#fileInput', slow[0]);
                await page.waitForFunction(() => window.__readers.length === 1);
                await page.setInputFiles('#fileInput', next);
                await page.waitForTimeout(500);
                const before = await shown(page);
                await page.evaluate((ending) => window.__readers[0][ending](), ending);
                await page.waitForTimeout(100);
                const after = await shown(page);
                H.check('check of a replaced file ' + name + ': page unchanged', JSON.stringify(after) === JSON.stringify(before),
                    JSON.stringify(before) + ' -> ' + JSON.stringify(after));
                await context.close();
            }
        }

        // Too many files for one bundle.
        {
            const { context, page } = await openUploadPage(browser, server.baseURL);
            const many = H.makeFiles(Array.from({ length: 11 }, (_, i) => ['f' + i + '.txt', 'x' + i]));
            await page.setInputFiles('#fileInput', many);
            await page.waitForTimeout(400);
            H.check('11 files: upload disabled', await page.isDisabled('#uploadButton'));
            H.check('11 files: limit explained', /10/.test(await page.textContent('#bundleLimitMessage')));
            await context.close();
        }

        // One file keeps the single-file flow.
        {
            const { context, page } = await openUploadPage(browser, server.baseURL);
            await setE2E(page, false);
            await page.setInputFiles('#fileInput', pngs.slice(0, 1));
            await page.waitForFunction(() => !document.getElementById('uploadButton').disabled);
            H.check('one file: no bundle list', await page.isHidden('#bundleFileList'));
            await page.click('#uploadButton');
            await page.waitForSelector('#resultsSection:not(.hidden)', { timeout: 30000 });
            const url = await page.inputValue('#downloadUrl');
            H.check('one file: a claim link, not a bundle', !url.includes('#/bundle/'), url);
            await context.close();
        }

        // Chunked members: a server that sends every file through chunked upload.
        {
            const chunky = await H.startServer({ CHUNKED_UPLOAD_THRESHOLD: '1024' });
            try {
                const big = H.makeFiles([['big-a.bin', Buffer.alloc(300 * 1024, 7)], ['big-b.bin', Buffer.alloc(200 * 1024, 9)]]);
                for (const e2e of [false, true]) {
                    const { context, page } = await openUploadPage(browser, chunky.baseURL);
                    await setE2E(page, e2e);
                    const inits = [];
                    page.on('request', (r) => { if (r.url().endsWith('/api/upload/init')) inits.push(r); });
                    await recordProgress(page);
                    await uploadBundle(page, big);
                    await page.waitForSelector('#resultsSection:not(.hidden)', { timeout: 60000 });
                    const url = await page.inputValue('#downloadUrl');
                    const m = /\/#\/bundle\/([A-Za-z0-9_-]+)/.exec(url);
                    const info = m && await (await fetch(chunky.baseURL + '/api/bundle/' + m[1] + '/info')).json();
                    H.check('chunked bundle (e2e=' + e2e + ') used chunked uploads', inits.length === 2, inits.length + ' inits');
                    const log = await progressLog(page);
                    // 300 KB of the 500 KB are done after the first file
                    H.check('chunked bundle (e2e=' + e2e + ') reported bytes and files done',
                        log.some((s) => s.text === 'Uploading: 1 of 2 files done' && Math.abs(s.bar - 0.6) < 0.005) &&
                        log.some((s) => s.text === 'Uploading: 2 of 2 files done' && s.bar === 1) &&
                        barNeverFalls(log.filter((s) => s.text !== 'Uploading...')) && noBadNumbers(log), JSON.stringify(log));
                    H.check('chunked bundle (e2e=' + e2e + ') published both files', !!info && info.file_count === 2, JSON.stringify(info));
                    await context.close();
                }
            } finally {
                chunky.stop();
            }
        }
    } finally {
        await browser.close();
        server.stop();
    }
    H.finish();
})().catch((e) => { console.log('FAIL ' + (e && e.stack || e)); process.exit(1); });
