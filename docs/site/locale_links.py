# SPDX-FileCopyrightText: 2026 Timur Gilmullin and Fuzzy Technologies
# SPDX-License-Identifier: Apache-2.0

"""Render language links to the current API page in each edition."""

from __future__ import annotations

from copy import copy
from typing import TYPE_CHECKING
from urllib.parse import urljoin

if TYPE_CHECKING:
    from mkdocs.config.defaults import MkDocsConfig
    from mkdocs.structure.nav import Navigation
    from mkdocs.structure.pages import Page
    from mkdocs.utils.templates import TemplateContext


def PageContext(
    context: TemplateContext, *, page: Page, config: MkDocsConfig, nav: Navigation
) -> TemplateContext:
    """Provide page-specific alternates to Material's header and metadata.

    Args:
        context: Template context for the current page.
        page: Generated API page with its locale-relative URL.
        config: Build configuration with same-edition locale roots.
        nav: Navigation supplied by the MkDocs hook interface.

    Returns:
        The template context with edition and topic-specific alternate links.
    """

    pageConfig = copy(config)
    pageConfig.extra = {
        **config.extra,
        "alternate": [
            {**alternate, "link": urljoin(alternate["link"], page.url)}
            for alternate in config.extra["alternate"]
        ],
    }
    context["config"] = pageConfig

    return context


on_page_context = PageContext
