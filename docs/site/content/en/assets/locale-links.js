// SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
// SPDX-License-Identifier: Apache-2.0

"use strict";

function updateLocaleFragments() {
  for (const link of document.querySelectorAll(".md-select__link[hreflang]")) {
    // Let the browser follow links that already target the translated topic.
    link.target = "_self";
    const target = new URL(link.href);
    target.hash = window.location.hash;
    link.href = target.href;
  }
}

updateLocaleFragments();
window.addEventListener("hashchange", updateLocaleFragments);
