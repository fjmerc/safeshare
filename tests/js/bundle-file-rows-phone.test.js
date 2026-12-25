// Browser test: the dashboard on phones. Each file's download button in My
// Bundles is a compact 32px button (with a 44px tap area) at the right end
// of the file's second line, in the same place on every file, and nothing
// scrolls sideways. The page header scrolls away on phones and short
// landscape screens instead of staying pinned over the files. Pages run
// against mocked APIs. Run with SAFESHARE_BROWSER_TESTS=1 (see
// bundle-harness.js).

const fs = require('fs');
const path = require('path');
const H = require('./bundle-harness');
H.requireBrowserTests('bundle-file-rows-phone.test.js');

(async () => {
    const { chromium } = H.loadPlaywright();
    const server = await H.startServer();
    const base = server.baseURL;
    const browser = await chromium.launch({ chromiumSandbox: false });
    const hour = 3600 * 1000;
    const iso = (ms) => new Date(Date.now() + ms).toISOString();

    // Second lines of very different widths, so a button placed after the
    // text would land somewhere different on each row.
    const bundle = {
        id: 51, bundle_code: 'BundleRows51', created_at: iso(-hour), expires_at: iso(24 * hour),
        max_downloads: 100000, password_protected: false, client_encrypted: false, file_count: 4, total_size: 1079008783,
        files: [
            { position: 0, name: 'holiday-video-final-cut-1080p.mp4', size: 4530000, completed_downloads: 12 },
            { position: 1, name: 'b.txt', size: 783, completed_downloads: 0 },
            { position: 2, name: 'c.png', size: 739000, completed_downloads: 3 },
            // Long enough that its second line wraps on a 320px phone
            { position: 3, name: 'd.iso', size: 1073739000, completed_downloads: 99999 },
        ],
    };

    try {
        const ctx = await H.newBrowserContext(browser, base, { viewport: { width: 390, height: 844 } });
        await ctx.route(base + '/dashboard', (route) => route.fulfill({
            status: 200, contentType: 'text/html', body: fs.readFileSync(path.join(H.repoRoot, 'internal/static/web/dashboard.html')),
        }));
        await ctx.route(/\/api\/(?!config)/, (route) => {
            const p = new URL(route.request().url()).pathname;
            const json = (body) => route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(body) });
            if (p === '/api/auth/user') return json({ id: 1, username: 'alice', role: 'user' });
            if (p === '/api/user/files') return json({ files: [], total: 0, limit: 100, offset: 0 });
            if (p === '/api/user/bundles') return json({ bundles: [bundle], total: 1, limit: 100, offset: 0 });
            return json({});
        });
        const page = await ctx.newPage();
        await page.goto(base + '/dashboard');
        await page.waitForSelector('#bundlesContainer tr.bundle-row');
        await page.click('#bundlesContainer tr.bundle-row button.bundle-toggle-mobile');
        await page.waitForSelector('#bundlesContainer tr.bundle-files-row:not([hidden]) tr.bundle-file-row');

        const measure = () => page.evaluate(() => {
            const px = (v) => parseFloat(v) || 0;
            const rows = [...document.querySelectorAll('#bundlesContainer tr.bundle-files-row:not([hidden]) tr.bundle-file-row')];
            const wrapper = document.querySelector('#bundlesContainer .files-table-wrapper');
            return {
                buttons: rows.map((row) => {
                    const btn = row.querySelector('.btn-icon');
                    btn.scrollIntoView({ block: 'center' }); // hit-testing only works on screen
                    const b = btn.getBoundingClientRect();
                    const r = row.getBoundingClientRect();
                    const rs = getComputedStyle(row);
                    const tap = getComputedStyle(btn, '::after');
                    // A point inside the 44px tap area but outside the 32px button
                    const hit = document.elementFromPoint(b.left - 4, b.top + b.height / 2);
                    return {
                        tapHits: !!hit && (hit === btn || btn.contains(hit)), hitWhat: hit ? (hit.tagName + "." + hit.className) : null,
                        x: Math.round(b.x), w: Math.round(b.width), h: Math.round(b.height),
                        tapW: px(tap.width), tapH: px(tap.height),
                        gapToRowEnd: (r.right - px(rs.paddingRight) - px(rs.borderRightWidth)) - b.right,
                        actionsLabel: getComputedStyle(row.querySelector('td.actions-col'), '::before').display,
                    };
                }),
                pageScroll: document.documentElement.scrollWidth <= window.innerWidth,
                wrapper: wrapper ? [wrapper.scrollWidth, wrapper.clientWidth, wrapper.scrollHeight, wrapper.clientHeight] : null,
            };
        });

        for (const width of [390, 320]) {
            await page.setViewportSize({ width, height: 844 });
            const m = await measure();
            const b = m.buttons;
            H.check(`phone ${width}: four file rows measured`, b.length === 4, String(b.length));
            H.check(`phone ${width}: every file's download button has the same x`, new Set(b.map((x) => x.x)).size === 1, JSON.stringify(b.map((x) => x.x)));
            H.check(`phone ${width}: buttons are 32px`, b.every((x) => x.w === 32 && x.h === 32), JSON.stringify(b.map((x) => [x.w, x.h])));
            H.check(`phone ${width}: tap area is at least 44px`, b.every((x) => x.tapW >= 44 && x.tapH >= 44 && x.tapHits), JSON.stringify(b.map((x) => [x.tapW, x.tapH, x.tapHits, x.hitWhat])));
            H.check(`phone ${width}: button is the last thing on its row`, b.every((x) => Math.abs(x.gapToRowEnd) <= 1), JSON.stringify(b.map((x) => x.gapToRowEnd)));
            H.check(`phone ${width}: no "Actions" label on file rows`, b.every((x) => x.actionsLabel === 'none'), JSON.stringify(b.map((x) => x.actionsLabel)));
            const [sw, cw, sh, ch] = m.wrapper || [];
            H.check(`phone ${width}: no sideways scrolling`, m.pageScroll && m.wrapper && sw <= cw && sh <= ch, JSON.stringify(m));
        }

        // The header scrolls away where it would eat the screen, and stays
        // pinned on larger screens
        const headerAfterScroll = async () => {
            await page.evaluate(() => window.scrollTo(0, 0));
            await page.evaluate(() => window.scrollTo(0, 600));
            await page.waitForTimeout(100);
            return page.$eval('.header', (h) => ({ position: getComputedStyle(h).position, bottom: h.getBoundingClientRect().bottom }));
        };
        // A tall page, so there is room to scroll at every size
        await page.evaluate(() => { document.body.style.minHeight = '4000px'; });
        await page.setViewportSize({ width: 390, height: 844 });
        let hd = await headerAfterScroll();
        H.check('phone: the header scrolls away', hd.position === 'static' && hd.bottom <= 0, JSON.stringify(hd));
        await page.setViewportSize({ width: 844, height: 390 });
        hd = await headerAfterScroll();
        H.check('short landscape: the header scrolls away', hd.position === 'static' && hd.bottom <= 0, JSON.stringify(hd));
        await page.setViewportSize({ width: 1280, height: 900 });
        hd = await headerAfterScroll();
        H.check('desktop: the header stays pinned', hd.position === 'sticky' && hd.bottom > 0, JSON.stringify(hd));
        await page.evaluate(() => window.scrollTo(0, 0));

        const d = (await measure()).buttons;
        H.check('desktop: file-row buttons unchanged at 32px and aligned',
            d.length === 4 && new Set(d.map((x) => x.x)).size === 1 && d.every((x) => x.w === 32 && x.h === 32), JSON.stringify(d));
        await ctx.close();
    } finally {
        await browser.close();
        server.stop();
    }
    H.finish();
})().catch((e) => { console.log('FAIL ' + (e && e.stack || e)); process.exit(1); });
