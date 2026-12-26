// Browser test: installing a new service worker fetches fresh files, not the
// copies in the browser's own cache, and fails as a whole if one is missing.
// Run with SAFESHARE_BROWSER_TESTS=1. Needs Playwright only, no server image.

const fs = require('fs');
const http = require('http');
const path = require('path');
const H = require('./bundle-harness');
H.requireBrowserTests('service-worker-install.test.js');

const worker = fs.readFileSync(path.join(H.repoRoot, 'internal/static/web/service-worker.js'));

// Every file may be cached for an hour; its body is the current version.
function startSite() {
    const site = { version: 'old', missing: null };
    const server = http.createServer((req, res) => {
        if (req.url === '/service-worker.js') {
            res.writeHead(200, { 'Content-Type': 'application/javascript', 'Cache-Control': 'no-store' });
            res.end(worker);
            return;
        }
        const type = req.url === '/' ? 'text/html' : 'text/plain';
        res.writeHead(req.url === site.missing ? 404 : 200, { 'Content-Type': type, 'Cache-Control': 'public, max-age=3600' });
        res.end(site.version);
    });
    return new Promise((resolve) => server.listen(0, '127.0.0.1', () => {
        site.url = 'http://127.0.0.1:' + server.address().port;
        site.stop = () => { server.closeAllConnections(); server.close(); };
        resolve(site);
    }));
}

// Registers the worker; returns how its install ended and what it cached.
const install = (page) => page.evaluate(async () => {
    const registration = await navigator.serviceWorker.register('/service-worker.js');
    const worker = registration.installing || registration.waiting || registration.active;
    await new Promise((resolve) => {
        const check = () => { if (['activated', 'redundant'].includes(worker.state)) resolve(); };
        worker.addEventListener('statechange', check);
        check();
    });
    const cached = {};
    for (const name of await caches.keys()) {
        const cache = await caches.open(name);
        for (const request of await cache.keys()) cached[new URL(request.url).pathname] = await (await cache.match(request)).text();
    }
    return { state: worker.state, cached };
});

(async () => {
    const { chromium } = H.loadPlaywright();
    const browser = await chromium.launch({ chromiumSandbox: false });
    const site = await startSite();
    try {
        {
            const context = await browser.newContext();
            const page = await context.newPage();
            await page.goto(site.url + '/');
            const read = () => page.evaluate(async () => (await fetch('/assets/app.js')).text());
            await read();
            site.version = 'new';
            H.check('the browser cache still holds the old file', await read() === 'old');
            const { state, cached } = await install(page);
            const stale = Object.keys(cached).filter((p) => cached[p] !== 'new');
            H.check('installed', state === 'activated', state);
            H.check('every cached file is fresh', Object.keys(cached).length > 20 && stale.length === 0,
                Object.keys(cached).length + ' files, stale: ' + stale.join(', '));
            await context.close();
        }
        {
            site.missing = '/assets/crypto.js';
            const context = await browser.newContext();
            const page = await context.newPage();
            await page.goto(site.url + '/');
            const { state } = await install(page);
            H.check('one missing file: the install fails', state === 'redundant', state);
            await context.close();
        }
    } finally {
        await browser.close();
        site.stop();
    }
    H.finish();
})().catch((e) => { console.log('FAIL ' + (e && e.stack || e)); process.exit(1); });
