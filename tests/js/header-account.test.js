// Browser test: the homepage's top-right account controls. Signed out it
// shows "Sign in" (never in anonymous mode, never when the server's
// settings fail to load); signed in it shows the account menu and a
// Dashboard button beside the theme toggle. Pages run against mocked
// /api/config and /api/auth/user. Run with SAFESHARE_BROWSER_TESTS=1
// (see bundle-harness.js).

const fs = require('fs');
const path = require('path');
const H = require('./bundle-harness');
H.requireBrowserTests('header-account.test.js');

// Where the theme toggle sits on the login and error pages, measured before
// this change: [top, gap to the right edge, width, height] per width.
const OTHER_PAGE_TOGGLE = { 1280: [20, 20, 44, 44], 768: [20, 20, 44, 44], 390: [8, 8, 44, 44] };

const USER = { id: 1, username: 'alice', role: 'user' };
const LOGIN_REQUIRED = { version: '9.9.9', require_auth_for_upload: true, anonymous_mode: false, max_file_size: 104857600, max_expiration_hours: 168 };
const OPEN_UPLOADS = Object.assign({}, LOGIN_REQUIRED, { require_auth_for_upload: false });
const ANONYMOUS = Object.assign({}, OPEN_UPLOADS, { anonymous_mode: true, client_encryption_required: true });
// Contradictory but allowed by the server: Ghost mode with login required to upload
const ANONYMOUS_LOGIN_REQUIRED = Object.assign({}, ANONYMOUS, { require_auth_for_upload: true });

(async () => {
    const { chromium } = H.loadPlaywright();
    const server = await H.startServer();
    const base = server.baseURL;
    const browser = await chromium.launch({ chromiumSandbox: false });

    /**
     * Open the homepage with mocked settings and sign-in state.
     * @param {object} o
     * @param {object|null|string} o.config  /api/config body; null for a 500,
     *   'abort' for a network failure, 'html' for a 200 HTML error page
     * @param {*} o.user  /api/auth/user body (any JSON), null for a 401, or
     *   undefined to leave it to the real server
     * (config 'real' leaves /api/config to the real server too)
     * @param {number} [o.logoutStatus] status for POST /api/auth/logout (default 200)
     * @param {number} [o.width]
     * @param {number} [o.configDelay] ms before /api/config answers
     * @param {boolean} [o.settle] wait for the page to finish its checks (default true)
     */
    async function openHome({ config, user, width = 1280, configDelay = 0, settle = true, logoutStatus = 200 }) {
        const ctx = await H.newBrowserContext(browser, base, { viewport: { width, height: 844 } });
        if (config !== 'real') await ctx.route(/\/api\/config$/, async (route) => {
            if (configDelay) await new Promise((r) => setTimeout(r, configDelay));
            if (config === 'abort') return route.abort();
            if (config === 'html') return route.fulfill({ status: 200, contentType: 'text/html', body: '<html><body>Bad gateway</body></html>' });
            if (!config) return route.fulfill({ status: 500, contentType: 'application/json', body: '{"error":"down"}' });
            return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(config) });
        });
        let signedIn = user !== null && user !== undefined;
        if (user !== undefined) await ctx.route(/\/api\/auth\/user$/, (route) => (signedIn
            ? route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(user) })
            : route.fulfill({ status: 401, contentType: 'application/json', body: '{"error":"unauthorized"}' })));
        await ctx.route(/\/api\/auth\/logout$/, (route) => {
            if (logoutStatus === 200) signedIn = false;
            return route.fulfill({ status: logoutStatus, contentType: 'application/json', body: logoutStatus === 200 ? '{}' : '{"error":"Unauthorized"}' });
        });
        const page = await ctx.newPage();
        page.signOutElsewhere = () => { signedIn = false; };
        await page.goto(base + '/', { waitUntil: settle ? 'load' : 'domcontentloaded' });
        if (settle) await settled(page);
        return { ctx, page };
    }

    // The page has applied its sign-in state: either a link is showing or the
    // row was marked as holding only the theme toggle. Both start unset in the
    // HTML, so this can't pass before app.js has run.
    const settled = (page) => page.waitForFunction(() => document.body.classList.contains('header-controls-minimal')
        || !document.getElementById('accountLink').classList.contains('hidden'), null, { timeout: 10000 });
    const menuOpen = (page) => page.evaluate(() => document.getElementById('userMenuDropdown').classList.contains('show')
        && getComputedStyle(document.getElementById('userMenuDropdown')).visibility === 'visible');
    const linkText = (page, text) => page.waitForFunction((t) => {
        const a = document.getElementById('accountLink');
        return !a.classList.contains('hidden') && a.textContent.trim() === t;
    }, text, { timeout: 5000 });

    const linkState = (page) => page.evaluate(() => {
        const a = document.getElementById('accountLink');
        if (!a) return { exists: false };
        const r = a.getBoundingClientRect();
        return {
            exists: true,
            visible: a.offsetParent !== null && r.width > 0,
            text: a.textContent.trim().replace(/\s+/g, ' '),
            href: a.getAttribute('href'),
            aria: a.getAttribute('aria-label'),
            w: Math.round(r.width), h: Math.round(r.height),
            labelVisible: (() => { const l = document.getElementById('accountLinkLabel'); return !!l && l.offsetParent !== null && l.getBoundingClientRect().width > 0; })(),
            menuVisible: document.getElementById('userMenu').offsetParent !== null,
            minimal: document.body.classList.contains('header-controls-minimal'),
        };
    });

    try {
        // ---------------- Against the real server (nothing mocked) ----------------
        let { ctx, page } = await openHome({ config: 'real', user: undefined });
        let s = await linkState(page);
        H.check('real server, signed out: Sign in shows', s.visible && s.text === 'Sign in' && /\/login$/.test(s.href || ''), JSON.stringify(s));
        await ctx.close();

        // ---------------- Signed out ----------------
        ({ ctx, page } = await openHome({ config: LOGIN_REQUIRED, user: null }));
        s = await linkState(page);
        H.check('signed out, login required: Sign in links to /login', s.visible && s.text === 'Sign in' && /\/login$/.test(s.href || ''), JSON.stringify(s));
        H.check('tab reads Sign in to upload', (await page.textContent('#loginToUploadBtn')).trim() === 'Sign in to upload');
        await ctx.close();

        ({ ctx, page } = await openHome({ config: OPEN_UPLOADS, user: null }));
        s = await linkState(page);
        H.check('signed out, open uploads: Sign in shows', s.visible && s.text === 'Sign in', JSON.stringify(s));
        await ctx.close();

        ({ ctx, page } = await openHome({ config: ANONYMOUS, user: null }));
        s = await linkState(page);
        H.check('signed out, anonymous mode: no Sign in', s.exists && !s.visible && s.minimal, JSON.stringify(s));
        await ctx.close();

        ({ ctx, page } = await openHome({ config: null, user: null }));
        s = await linkState(page);
        H.check('config fails, signed out: no Sign in', s.exists && !s.visible && s.minimal, JSON.stringify(s));
        await ctx.close();

        for (const kind of ['abort', 'html']) {
            ({ ctx, page } = await openHome({ config: kind, user: null }));
            s = await linkState(page);
            H.check(`config ${kind === 'abort' ? 'unreachable' : 'answers with an HTML page'}, signed out: no Sign in`, s.exists && !s.visible && s.minimal, JSON.stringify(s));
            await ctx.close();
        }

        ({ ctx, page } = await openHome({ config: { version: '9.9.9', require_auth_for_upload: false }, user: null }));
        s = await linkState(page);
        H.check('settings without the anonymous-mode field: no Sign in', s.exists && !s.visible, JSON.stringify(s));
        await ctx.close();

        ({ ctx, page } = await openHome({ config: ANONYMOUS_LOGIN_REQUIRED, user: null }));
        const ghostGate = await page.evaluate(() => ({
            tab: !document.getElementById('loginToUploadBtn').classList.contains('hidden'),
            text: document.body.innerText,
        }));
        s = await linkState(page);
        H.check('anonymous mode with login required: no sign-in invitation anywhere',
            !s.visible && !ghostGate.tab && !/sign in|log ?in/i.test(ghostGate.text), JSON.stringify({ s, tab: ghostGate.tab }));
        await ctx.close();

        // Before the settings arrive, nothing invites a login (Ghost included)
        ({ ctx, page } = await openHome({ config: ANONYMOUS, user: null, configDelay: 1500, settle: false }));
        const pending = await page.evaluate(() => getComputedStyle(document.getElementById('accountLink')).display);
        await settled(page);
        const afterSettle = await linkState(page);
        H.check('anonymous mode, settings still loading: no Sign in', pending === 'none' && !afterSettle.visible, JSON.stringify({ pending, afterSettle }));
        await ctx.close();

        ({ ctx, page } = await openHome({ config: LOGIN_REQUIRED, user: false }));
        s = await linkState(page);
        H.check('a falsy user answer counts as signed out', s.visible && s.text === 'Sign in' && !s.menuVisible, JSON.stringify(s));
        await ctx.close();

        // ---------------- Signed in ----------------
        ({ ctx, page } = await openHome({ config: null, user: USER }));
        s = await linkState(page);
        H.check('config fails, signed in: Dashboard still shows', s.visible && s.text === 'Dashboard', JSON.stringify(s));
        await ctx.close();

        ({ ctx, page } = await openHome({ config: LOGIN_REQUIRED, user: USER }));
        s = await linkState(page);
        H.check('signed in: Dashboard links to /dashboard', s.visible && s.text === 'Dashboard' && /\/dashboard$/.test(s.href || ''), JSON.stringify(s));
        await page.click('#userMenuTrigger');
        await page.waitForSelector('#userMenuDropdown.show');
        await page.keyboard.press('Tab');
        const ring = await page.evaluate(() => {
            const b = document.activeElement;
            return { id: b.id, focusVisible: b.matches(':focus-visible'), offset: getComputedStyle(b).outlineOffset };
        });
        H.check('keyboard: Logout is next after the open menu, with an uncut focus ring',
            ring.id === 'logoutBtn' && ring.focusVisible && ring.offset === '-2px', JSON.stringify(ring));
        await page.keyboard.press('Enter');
        await linkText(page, 'Sign in');
        s = await linkState(page);
        H.check('logout without reload returns to Sign in', s.visible && s.text === 'Sign in' && /\/login$/.test(s.href || '') && !s.menuVisible, JSON.stringify(s));
        const after = await page.evaluate(() => ({
            focus: document.activeElement && document.activeElement.id,
            stale: document.getElementById('userMenuDropdown').classList.contains('show'),
        }));
        H.check('logout keeps keyboard focus on the page (Sign in)', after.focus === 'accountLink', JSON.stringify(after));
        H.check('logout leaves the menu closed', !after.stale, JSON.stringify(after));
        await ctx.close();

        ({ ctx, page } = await openHome({ config: LOGIN_REQUIRED, user: USER, logoutStatus: 401 }));
        await page.click('#userMenuTrigger');
        await page.click('#logoutBtn');
        await linkText(page, 'Sign in').catch(() => {});
        s = await linkState(page);
        H.check('logout with an already-expired session still signs the page out', s.visible && s.text === 'Sign in' && !s.menuVisible, JSON.stringify(s));
        await ctx.close();

        ({ ctx, page } = await openHome({ config: LOGIN_REQUIRED, user: USER, logoutStatus: 500 }));
        await page.click('#userMenuTrigger');
        await page.click('#logoutBtn');
        const toast = await page.waitForSelector('.toast', { timeout: 3000 }).then((t) => t.textContent()).catch(() => '');
        s = await linkState(page);
        H.check('logout that fails says so and stays signed in', /Could not log out/.test(toast) && s.text === 'Dashboard' && s.menuVisible, JSON.stringify({ toast, s }));
        await ctx.close();

        ({ ctx, page } = await openHome({ config: LOGIN_REQUIRED, user: USER }));
        page.signOutElsewhere();
        await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent('pageshow', { persisted: true })));
        await linkText(page, 'Sign in').catch(() => {});
        s = await linkState(page);
        H.check('page restored with Back re-checks sign-in', s.visible && s.text === 'Sign in' && !s.menuVisible, JSON.stringify(s));
        await ctx.close();

        ({ ctx, page } = await openHome({ config: ANONYMOUS, user: USER }));
        s = await linkState(page);
        H.check('signed in, anonymous mode: Dashboard shows', s.visible && s.text === 'Dashboard', JSON.stringify(s));
        await page.click('#userMenuTrigger');
        await page.click('#logoutBtn');
        await page.waitForFunction(() => document.body.classList.contains('header-controls-minimal'), null, { timeout: 5000 });
        s = await linkState(page);
        H.check('logout in anonymous mode leaves no link', s.exists && !s.visible && !s.menuVisible, JSON.stringify(s));
        const anonFocus = await page.evaluate(() => document.activeElement && document.activeElement.id);
        H.check('logout in anonymous mode moves focus to the theme toggle', anonFocus === 'themeToggle', String(anonFocus));
        await ctx.close();

        ({ ctx, page } = await openHome({ config: LOGIN_REQUIRED, user: USER, width: 390 }));
        s = await linkState(page);
        H.check('phone signed in: Dashboard is icon-only with a name', s.visible && !s.labelVisible && s.aria === 'Dashboard' && s.w === 44 && s.h === 44, JSON.stringify(s));
        await ctx.close();

        // ---------------- The account menu in the row ----------------
        ({ ctx, page } = await openHome({ config: LOGIN_REQUIRED, user: USER }));
        const rect = (sel) => page.$eval(sel, (e) => { const b = e.getBoundingClientRect(); return { x: b.x, y: b.y, w: b.width, h: b.height, right: b.right }; });
        const trig = await rect('#userMenuTrigger');
        const link = await rect('#accountLink');
        const theme = await rect('#themeToggle');
        H.check('signed in: group order is menu, Dashboard, theme',
            trig.x < link.x && link.x < theme.x && Math.abs(trig.y - link.y) < 1 && Math.abs(link.y - theme.y) < 1, JSON.stringify({ trig, link, theme }));
        const look = await page.evaluate(() => {
            const t = getComputedStyle(document.getElementById('userMenuTrigger'));
            const th = getComputedStyle(document.getElementById('themeToggle'));
            return { radius: t.borderTopLeftRadius, bg: t.backgroundColor, themeBg: th.backgroundColor };
        });
        H.check('menu trigger is a 44px outlined square',
            Math.round(trig.w) === 44 && Math.round(trig.h) === 44 && look.radius === '6px' && look.bg === look.themeBg, JSON.stringify({ trig, look }));
        const menu = await page.evaluate(() => ({
            dashboardItem: !!document.querySelector('#userMenuDropdown a[href="/dashboard"]'),
            logout: document.getElementById('logoutBtn').textContent.trim(),
            text: document.getElementById('userMenuDropdown').textContent.replace(/\s+/g, ' '),
        }));
        H.check('menu has no Dashboard item and says Logout',
            !menu.dashboardItem && menu.logout === 'Logout' && menu.text.includes('Signed in as') && menu.text.includes(USER.username), JSON.stringify(menu));
        await page.click('#userMenuTrigger');
        await page.waitForSelector('#userMenuDropdown.show');
        const drop = await rect('#userMenuDropdown');
        H.check('menu opens right-aligned and on screen',
            (await menuOpen(page)) && Math.abs(drop.right - trig.right) <= 1 && drop.x >= 0, JSON.stringify({ drop, trig }));
        await page.click('h1');
        await page.waitForFunction(() => !document.getElementById('userMenuDropdown').classList.contains('show'), null, { timeout: 3000 }).catch(() => {});
        H.check('clicking elsewhere closes the menu', !(await menuOpen(page)));
        await ctx.close();

        const longUser = { id: 2, username: 'a-very-long-username-for-testing-wrap@example-domain.test', role: 'user' };
        for (const width of [320, 390]) {
            ({ ctx, page } = await openHome({ config: LOGIN_REQUIRED, user: longUser, width }));
            await page.click('#userMenuTrigger');
            await page.waitForSelector('#userMenuDropdown.show');
            const longDrop = await page.$eval('#userMenuDropdown', (e) => { const b = e.getBoundingClientRect(); return { left: b.left, right: b.right, scroll: document.documentElement.scrollWidth <= innerWidth }; });
            H.check(`long username stays on screen at ${width}px`, (await menuOpen(page)) && longDrop.left >= 0 && longDrop.right <= width && longDrop.scroll, JSON.stringify(longDrop));
            await ctx.close();
        }

        // The row scrolls away with the page instead of covering content, and
        // sits where the theme toggle always sat
        ({ ctx, page } = await openHome({ config: LOGIN_REQUIRED, user: USER }));
        await page.evaluate(() => { document.body.style.minHeight = '4000px'; window.scrollTo(0, 400); });
        const scrolled = await page.$eval('#headerControls', (e) => e.getBoundingClientRect().bottom);
        H.check('desktop: the row scrolls away with the page', scrolled <= 0, String(scrolled));
        await ctx.close();
        const placement = [];
        for (const [width, want] of [[1280, 20], [700, 20], [640, 10], [390, 8]]) {
            ({ ctx, page } = await openHome({ config: ANONYMOUS, user: null, width }));
            const r = await page.$eval('#themeToggle', (e) => { const b = e.getBoundingClientRect(); return [Math.round(b.top), Math.round(innerWidth - b.right)]; });
            if (r[0] !== want || r[1] !== want) placement.push(`${width}: ${JSON.stringify(r)} want ${want}`);
            await ctx.close();
        }
        H.check('theme toggle keeps its old spacing (20 / 10 at 640 / 8 at 480)', placement.length === 0, placement.join('; '));

        // The row never touches the centered logo, at any width
        const overlaps = [];
        for (const user of [null, USER]) {
            for (const width of [320, 390, 540, 600, 601, 768, 1280]) {
                ({ ctx, page } = await openHome({ config: LOGIN_REQUIRED, user, width }));
                const hit = await page.evaluate(() => {
                    const a = document.getElementById('headerControls').getBoundingClientRect();
                    const b = document.querySelector('.logo').getBoundingClientRect();
                    return a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom;
                });
                if (hit) overlaps.push(`${user ? 'signed in' : 'signed out'}@${width}`);
                await ctx.close();
            }
        }
        H.check('no overlap with the logo', overlaps.length === 0, overlaps.join(', '));

        ({ ctx, page } = await openHome({ config: ANONYMOUS, user: null, width: 390 }));
        const minimal = await page.evaluate(() => ({
            cls: document.body.classList.contains('header-controls-minimal'),
            logoTop: document.querySelector('.logo').getBoundingClientRect().top,
        }));
        H.check('only the theme toggle: logo ends where it is today', minimal.cls && minimal.logoTop < 48, JSON.stringify(minimal));
        await ctx.close();

        ({ ctx, page } = await openHome({ config: LOGIN_REQUIRED, user: null, width: 390, configDelay: 1500, settle: false }));
        const logoTop = () => page.$eval('.logo', (e) => e.getBoundingClientRect().top);
        const early = await logoTop();
        await settled(page);
        const late = await logoTop();
        H.check('slow config: logo does not drop', Math.abs(early - late) <= 1, JSON.stringify({ early, late }));
        await ctx.close();

        const noJs = await H.newBrowserContext(browser, base, { viewport: { width: 390, height: 844 }, javaScriptEnabled: false });
        const njp = await noJs.newPage();
        await njp.goto(base + '/', { waitUntil: 'load' });
        const njTop = await njp.$eval('.logo', (e) => e.getBoundingClientRect().top);
        H.check('no JavaScript: no empty gap above the logo on phones', njTop < 48, String(njTop));
        const njLink = await njp.$eval('#accountLink', (e) => getComputedStyle(e).display);
        H.check('no JavaScript: no Sign in', njLink === 'none', njLink);
        await noJs.close();

        // ---------------- Other pages unchanged ----------------
        const moved = [];
        for (const [name, url] of [['login', '/login'], ['error', '/drop']]) {
            for (const width of [1280, 768, 390]) {
                const c = await H.newBrowserContext(browser, base, { viewport: { width, height: 800 } });
                await c.route(base + '/login', (route) => route.fulfill({
                    status: 200, contentType: 'text/html', body: fs.readFileSync(path.join(H.repoRoot, 'internal/static/web/login.html')),
                }));
                const p = await c.newPage();
                await p.goto(base + url, { waitUntil: 'load' });
                const r = await p.$eval('#themeToggle', (e) => { const b = e.getBoundingClientRect(); return [Math.round(b.top), Math.round(innerWidth - b.right), Math.round(b.width), Math.round(b.height)]; });
                if (JSON.stringify(r) !== JSON.stringify(OTHER_PAGE_TOGGLE[width])) moved.push(`${name}@${width}: ${JSON.stringify(r)}`);
                await c.close();
            }
        }
        H.check('login and error pages: theme toggle did not move', moved.length === 0, moved.join('; '));
    } finally {
        await browser.close();
        server.stop();
    }
    H.finish();
})().catch((e) => { console.log('FAIL ' + (e && e.stack || e)); process.exit(1); });
