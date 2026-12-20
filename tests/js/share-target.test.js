// Browser test: sharing files to the installed app from the phone's share
// sheet (Web Share Target) brings every shared file onto the upload page,
// and several files become one bundle link. Run with SAFESHARE_BROWSER_TESTS=1
// (see bundle-harness.js).
//
// The OS share sheet sends a multipart POST to /?share-target with every file
// under the field name "file". The test sends that same POST from a form, with
// the service worker on (served from the working tree) to intercept it.

const fs = require('fs');
const path = require('path');
const H = require('./bundle-harness');
H.requireBrowserTests('share-target.test.js');

const swFile = path.join(H.repoRoot, 'internal/static/web/service-worker.js');

async function openControlledPage(browser, baseURL) {
    const context = await H.newBrowserContext(browser, baseURL, { serviceWorkers: 'allow' });
    await context.route(baseURL + '/service-worker.js', (route) => route.fulfill({
        status: 200, contentType: 'application/javascript', body: fs.readFileSync(swFile),
    }));
    const page = await context.newPage();
    await page.goto(baseURL + '/');
    await page.evaluate(() => navigator.serviceWorker.ready);
    if (!(await page.evaluate(() => !!navigator.serviceWorker.controller))) {
        await page.reload();
    }
    await page.waitForFunction(() => !!navigator.serviceWorker.controller);
    return { context, page };
}

// Do what the share sheet does: POST the files to the share-target URL.
async function share(page, files) {
    await page.evaluate(() => {
        const form = document.createElement('form');
        form.id = 'fakeShareSheet';
        form.action = '/?share-target';
        form.method = 'POST';
        form.enctype = 'multipart/form-data';
        const input = document.createElement('input');
        input.type = 'file';
        input.name = 'file';
        input.multiple = true;
        form.appendChild(input);
        document.body.appendChild(form);
    });
    await page.setInputFiles('#fakeShareSheet input', files);
    await Promise.all([
        page.waitForURL((url) => url.pathname === '/' && !url.search, { timeout: 15000 }),
        page.evaluate(() => document.getElementById('fakeShareSheet').submit()),
    ]);
    await page.waitForFunction(() => document.getElementById('fileInput'));
}

(async () => {
    const { chromium } = H.loadPlaywright();
    const server = await H.startServer();
    const browser = await chromium.launch({ chromiumSandbox: false });
    const files = H.makeFiles([['photo-1.png', H.PNG_1PX], ['photo-2.png', H.PNG_1PX], ['note.txt', 'hello']]);

    try {
        // Several shared files: all listed, in share order, then one bundle link.
        {
            const { context, page } = await openControlledPage(browser, server.baseURL);
            await share(page, files);
            await page.waitForSelector('#bundleFileList:not(.hidden)', { timeout: 15000 });
            const names = await page.$$eval('#bundleFileList .bundle-file-name', (els) => els.map((e) => e.textContent));
            H.check('every shared file is listed, in order', JSON.stringify(names) === JSON.stringify(['photo-1.png', 'photo-2.png', 'note.txt']), JSON.stringify(names));
            H.check('upload button names the bundle', /3 files/.test(await page.textContent('#uploadButton')));
            H.check('share cache is cleared after reading', !(await page.evaluate(() => caches.has('safeshare-share-target'))));

            await page.evaluate(() => {
                const t = document.getElementById('e2eEncryptionToggle');
                if (t && t.checked) t.click();
            });
            await page.waitForFunction(() => !document.getElementById('uploadButton').disabled);
            await page.click('#uploadButton');
            await page.waitForSelector('#resultsSection:not(.hidden)', { timeout: 30000 });
            const url = await page.inputValue('#downloadUrl');
            const m = /\/#\/bundle\/([A-Za-z0-9_-]+)$/.exec(url);
            H.check('shared files upload as one bundle link', !!m, url);
            const info = m && await (await fetch(server.baseURL + '/api/bundle/' + m[1] + '/info')).json();
            H.check('server has all three files', !!info && info.file_count === 3, JSON.stringify(info));
            await context.close();
        }

        // One shared file: the usual single-file upload, no bundle view.
        {
            const { context, page } = await openControlledPage(browser, server.baseURL);
            await share(page, files.slice(0, 1));
            await page.waitForFunction(() => /photo-1\.png/.test(document.querySelector('#dropZone h2')?.textContent || ''), null, { timeout: 15000 });
            H.check('one shared file is selected on its own', await page.$eval('#bundleSelection', (el) => el.classList.contains('hidden')));
            await context.close();
        }

        // A second share replaces the first: nothing left over mixes in.
        {
            const { context, page } = await openControlledPage(browser, server.baseURL);
            await share(page, files.slice(0, 2));
            await page.waitForSelector('#bundleFileList:not(.hidden)', { timeout: 15000 });
            await share(page, files.slice(2));
            await page.waitForFunction(() => /note\.txt/.test(document.querySelector('#dropZone h2')?.textContent || ''), null, { timeout: 15000 });
            H.check('a later share shows only its own file', await page.$eval('#bundleSelection', (el) => el.classList.contains('hidden')));
            await context.close();
        }
        // More files than one link can ever hold: the first 100 are kept and the page says so.
        {
            const many = H.makeFiles(Array.from({ length: 101 }, (_, i) => ['f' + i + '.txt', 'x']));
            const { context, page } = await openControlledPage(browser, server.baseURL);
            await share(page, many);
            await page.waitForSelector('#bundleFileList:not(.hidden)', { timeout: 30000 });
            const listed = await page.$$eval('#bundleFileList li', (lis) => lis.length);
            H.check('a share is capped at 100 files', listed === 100, 'listed ' + listed);
            const toast = await page.waitForSelector('.toast-warning', { timeout: 5000 }).then((t) => t.textContent(), () => '');
            H.check('the page says how many files were left out', /first 100 of 101/.test(toast), toast);
            await context.close();
        }

        // A save that fails partway (e.g. storage full) leaves none of the files behind.
        {
            const { context, page } = await openControlledPage(browser, server.baseURL);
            const [worker] = context.serviceWorkers();
            await worker.evaluate(() => {
                const put = Cache.prototype.put;
                let calls = 0;
                Cache.prototype.put = function (...args) {
                    calls++;
                    if (calls === 2) return Promise.reject(new DOMException('full', 'QuotaExceededError'));
                    return put.apply(this, args);
                };
            });
            await share(page, files);
            const toast = await page.waitForSelector('.toast-error', { timeout: 5000 }).then((t) => t.textContent(), () => '');
            H.check('a failed share tells the user', /Could not receive the shared files/.test(toast), toast);
            H.check('a failed share leaves no files stored', !(await page.evaluate(() => caches.has('safeshare-share-target'))));
            H.check('a failed share selects nothing', !/photo|note/.test(await page.textContent('#dropZone h2')));
            await context.close();
        }

        // A form post from another website is turned away: nothing is selected or stored.
        {
            const { context, page } = await openControlledPage(browser, server.baseURL);
            // A plain page on another website (served by the test, no DNS needed).
            await context.route('http://other-site.test/', (route) => route.fulfill({
                status: 200, contentType: 'text/html', body: '<!DOCTYPE html><title>other site</title>',
            }));
            await page.goto('http://other-site.test/');
            await page.evaluate((target) => {
                const form = document.createElement('form');
                form.id = 'fakeShareSheet';
                form.action = target + '/?share-target';
                form.method = 'POST';
                form.enctype = 'multipart/form-data';
                const input = document.createElement('input');
                input.type = 'file';
                input.name = 'file';
                input.multiple = true;
                form.appendChild(input);
                document.body.appendChild(form);
            }, server.baseURL);
            await page.setInputFiles('#fakeShareSheet input', files);
            await Promise.all([
                page.waitForURL(server.baseURL + '/', { timeout: 15000 }),
                page.evaluate(() => document.getElementById('fakeShareSheet').submit()),
            ]);
            await page.waitForFunction(() => document.getElementById('fileInput'));
            await page.waitForTimeout(1500);
            H.check('a post from another site selects nothing', !/photo|note/.test(await page.textContent('#dropZone h2')) &&
                await page.$eval('#bundleSelection', (el) => el.classList.contains('hidden')));
            H.check('a post from another site stores nothing', !(await page.evaluate(() => caches.has('safeshare-share-target'))));
            await context.close();
        }
    } finally {
        await browser.close();
        server.stop();
    }
    H.finish();
})().catch((e) => {
    console.error(e);
    process.exit(1);
});
