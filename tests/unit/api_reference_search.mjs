// SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
// SPDX-License-Identifier: Apache-2.0

// Query a generated Material worker using only the supplied local site assets.
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join, resolve, sep } from "node:path";
import { createContext, runInContext } from "node:vm";

const [sitePath, ...queries] = process.argv.slice(2);
const site = resolve(sitePath);
const workerDir = join(site, "assets/javascripts/workers");
const workers = readdirSync(workerDir).filter(file => /^search\..+\.min\.js$/.test(file));
assert.equal(workers.length, 1, "Expected one generated Material search worker");

let handleMessage;
let reply;
const context = createContext({
    addEventListener(type, handler) {
        assert.equal(type, "message");
        handleMessage = handler;
    },
    postMessage(message) {
        reply = message;
    },
    importScripts(...scripts) {
        for (const script of scripts) {
            const path = resolve(workerDir, script);
            assert.ok(path.startsWith(site + sep), "Worker script must be a local site asset");
            runInContext(readFileSync(path, "utf8"), context, { filename: path });
        }
    },
});
context.self = context;
const worker = join(workerDir, workers[0]);
runInContext(readFileSync(worker, "utf8"), context, { filename: worker });

const index = JSON.parse(readFileSync(join(site, "search/search_index.json"), "utf8"));
await handleMessage({ data: { type: 0, data: { ...index, options: { suggest: false } } } });
assert.equal(reply?.type, 1, "Worker must initialize the generated locale index");

const results = Object.create(null);
for (const query of queries) {
    reply = undefined;
    await handleMessage({ data: { type: 2, data: query } });
    assert.equal(reply?.type, 3, `Worker must return results for ${query}`);
    results[query] = reply.data.items.map(group => group.map(item => item.location));
}
process.stdout.write(JSON.stringify(results));
