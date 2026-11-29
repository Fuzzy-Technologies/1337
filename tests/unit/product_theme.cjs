// SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
// SPDX-License-Identifier: Apache-2.0

const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');

const script = fs.readFileSync('static/main.js', 'utf8');
const layout = fs.readFileSync('_layouts/default.html', 'utf8');
const media = '(prefers-color-scheme: light)';
assert.match(layout, /<link id="light-palette"[^>]+static\/light\.css[^>]+media="\(prefers-color-scheme: light\)"/);
assert.match(layout, /<input id="light-theme" type="checkbox" aria-label="{{ page.light_label }}"/);
const pages = ['index.md', 'ru/index.md', 'zh-cn/index.md'];
for (const label of ['light_label', 'utility_label']) {
  const labels = pages.map(page => {
    const frontMatter = fs.readFileSync(page, 'utf8').split('---')[1];
    return frontMatter.match(new RegExp('^' + label + ': (.+)$', 'm'))[1];
  });
  assert.equal(new Set(labels).size, 3, label + ' must be localized on every route');
}

function openPage(lightSystem, storage) {
  const system = Object.assign(new EventTarget(), {media, matches: lightSystem});
  const motion = Object.assign(new EventTarget(), {matches: true});
  const palette = {media};
  const control = Object.assign(new EventTarget(), {parentElement: {hidden: true}});
  const ids = {'light-palette': palette, 'light-theme': control};
  const document = {
    readyState: 'complete',
    getElementById: id => ids[id],
    querySelectorAll: () => [],
  };
  const window = {
    localStorage: storage,
    matchMedia: query => query === media ? system : motion,
  };
  vm.runInNewContext(script, {document, window, Element: class {}});
  assert.equal(control.parentElement.hidden, false, 'A working theme control must be visible');
  return {control, palette, system};
}

function toggle(control, light) {
  control.checked = light;
  control.dispatchEvent(new Event('change'));
}

const stored = new Map();
const storage = {
  getItem: key => stored.get(key),
  setItem: (key, value) => stored.set(key, value),
};
const first = openPage(false, storage);
assert.equal(first.control.checked, false);
assert.equal(first.palette.media, media);
first.system.matches = true;
first.system.dispatchEvent(new Event('change'));
assert.equal(first.control.checked, true);
toggle(first.control, false);
assert.equal(first.palette.media, 'not all');
toggle(first.control, true);
assert.equal(first.palette.media, 'all');
toggle(first.control, false);
first.system.dispatchEvent(new Event('change'));
assert.equal(first.control.checked, false);
const next = openPage(true, storage);
assert.equal(next.palette.media, 'not all', 'The next locale must restore the same choice');
toggle(next.control, true);
assert.equal(openPage(false, storage).palette.media, 'all');
const denied = () => { throw Error('storage blocked'); };
const limited = openPage(false, {getItem: denied, setItem: denied});
toggle(limited.control, true);
assert.equal(limited.palette.media, 'all', 'A blocked store must allow a page-local choice');
const invalid = openPage(true, {getItem: () => 'invalid'});
assert.equal(invalid.control.checked, true);
assert.equal(invalid.palette.media, media);
