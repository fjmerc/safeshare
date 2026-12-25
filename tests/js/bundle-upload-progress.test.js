// The progress a bundle upload reports: bytes of all its files together.
//
//   node tests/js/bundle-upload-progress.test.js

const fs = require('fs');
const path = require('path');
const vm = require('vm');

const src = path.resolve(__dirname, '..', '..', 'internal/static/web/assets/bundle-upload.js');

// Uploads files of these sizes, each through a stand-in chunked uploader that
// reports the given progress events, and returns what onProgress was told.
async function progressFor(sizes, events) {
    const sandbox = {
        window: {},
        fetch: async () => ({ ok: true, json: async () => ({ bundle_id: 1, upload_token: 't' }) }),
        ChunkedUploader: class {
            constructor(file) { this.file = file; }
            on(event, handler) { if (event === 'progress') this.progress = handler; }
            async init() {}
            async uploadAllChunks() { events(this.file.size).forEach((e) => this.progress(e)); }
            async complete() { return {}; }
        },
    };
    vm.createContext(sandbox);
    vm.runInContext(fs.readFileSync(src, 'utf8'), sandbox, { filename: src });
    const seen = [];
    await sandbox.window.SafeShareBundleUpload.uploadBundle({
        files: sizes.map((size, i) => ({ name: 'f' + i, size })),
        serverConfig: { chunked_upload_enabled: true, chunked_upload_threshold: 0 },
        onProgress: (p) => seen.push(p),
    });
    return seen;
}

const bytes = (uploadedBytes, totalBytes, percentage) => ({ uploadedBytes, totalBytes, percentage });
const whole = (size) => [bytes(size, size, 100)];

(async () => {
    let failures = 0;
    const check = (name, ok, detail) => {
        console.log((ok ? 'PASS ' : 'FAIL ') + name + (ok || !detail ? '' : ' -- ' + detail));
        if (!ok) failures++;
    };
    const loaded = (seen) => seen.map((p) => p.loadedBytes);
    const neverDrops = (values) => values.every((n, i) => i === 0 || n >= values[i - 1]);

    const retried = loaded(await progressFor([1000], () => [bytes(800, 1000, 80), bytes(200, 1000, 20), bytes(1000, 1000, 100)]));
    check('loaded bytes never drop', neverDrops(retried) && retried.includes(800) && retried[retried.length - 1] === 1000, JSON.stringify(retried));

    const weighted = await progressFor([900, 100], whole);
    const afterFirst = weighted.find((p) => p.filesDone === 1);
    const last = weighted[weighted.length - 1];
    check('loaded bytes are weighted by file size', afterFirst && afterFirst.loadedBytes === 900 && afterFirst.totalBytes === 1000 &&
        afterFirst.fileCount === 2 && last.loadedBytes === 1000 && last.filesDone === 2, JSON.stringify(weighted));

    // Two of three chunks, the last of them short
    const chunked = loaded(await progressFor([2500], () => [bytes(2000, 2500, 66.67)]));
    check('a chunked file counts its bytes, not its chunks', chunked.includes(2000), JSON.stringify(chunked));

    const empty = await progressFor([0, 0], whole);
    check('a zero total counts the files done', empty.every((p) => p.loadedBytes === 0 && p.totalBytes === 0) &&
        empty[empty.length - 1].filesDone === 2, JSON.stringify(empty));

    if (failures) {
        console.log(failures + ' FAILED');
        process.exit(1);
    }
    console.log('ALL PASSED');
})().catch((e) => { console.log('FAIL ' + (e && e.stack || e)); process.exit(1); });
