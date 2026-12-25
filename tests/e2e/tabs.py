"""Open the tab an element is on, the way a person would, before using it."""

from __future__ import annotations


def reveal(pg, selector):
    tab = pg.evaluate("""s => { const p = document.querySelector(s)?.closest('[data-panel]');
      return p && p.hidden ? '#' + p.getAttribute('aria-labelledby') : null; }""", selector)
    if tab:
        pg.click(tab)


def tap(pg, selector):
    reveal(pg, selector)
    pg.click(selector)
