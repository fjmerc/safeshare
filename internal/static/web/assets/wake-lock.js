// Keeps the screen awake during transfers: phones that turn the screen off
// stall them. Holds are counted, so overlapping transfers share one lock.
// Where the browser has no screen lock, or refuses it, nothing happens.
(function () {
    'use strict';

    let holds = 0;
    let lock = null;
    let requesting = false;
    let shownWhileRequesting = false;

    async function letGo(held) {
        try {
            await held.release();
        } catch (e) { /* already gone */ }
    }

    async function acquire() {
        if (holds === 0 || requesting || (lock && !lock.released)) return;
        if (!navigator.wakeLock || document.visibilityState !== 'visible') return;
        requesting = true;
        lock = null;
        try {
            lock = await navigator.wakeLock.request('screen');
        } catch (e) { /* refused: the transfer goes on without it */ }
        requesting = false;

        if (holds === 0 && lock) {
            letGo(lock);
            lock = null;
        }
        if (shownWhileRequesting) {
            shownWhileRequesting = false;
            acquire();
        }
    }

    function hold() {
        holds++;
        acquire();
    }

    function release() {
        if (holds === 0) return;
        holds--;
        if (holds === 0 && lock) {
            letGo(lock);
            lock = null;
        }
    }

    // Browsers drop the lock when the page is hidden, so ask again on return.
    document.addEventListener('visibilitychange', function () {
        if (document.visibilityState !== 'visible') return;
        if (requesting) shownWhileRequesting = true;
        acquire();
    });

    window.SafeShareWakeLock = { hold: hold, release: release };
})();
