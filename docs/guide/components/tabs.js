// Tabs for commands that differ by system. One choice holds for the whole page and is kept for the next visit.
const KEY = 'kovo-docs-system'
const tabs = [...document.querySelectorAll('.os-tabs [role=tab]')]
const panels = [...document.querySelectorAll('.os-tabs [role=tabpanel]')]

function choose(system) {
  for (const tab of tabs) {
    const on = tab.dataset.system === system
    tab.setAttribute('aria-selected', String(on))
    tab.tabIndex = on ? 0 : -1
  }
  for (const panel of panels) panel.hidden = panel.dataset.system !== system
}

function saved() {
  try {
    return localStorage.getItem(KEY)
  } catch {
    return null
  }
}

for (const tab of tabs) {
  tab.addEventListener('click', () => {
    const before = tab.getBoundingClientRect().top
    choose(tab.dataset.system)
    // Tabs further up may have changed their height: keep the one under the pointer where it was.
    window.scrollBy(0, tab.getBoundingClientRect().top - before)
    try {
      localStorage.setItem(KEY, tab.dataset.system)
    } catch {}
  })
  tab.addEventListener('keydown', event => {
    if (event.key !== 'ArrowLeft' && event.key !== 'ArrowRight') return
    const row = [...tab.parentElement.children]
    const step = event.key === 'ArrowRight' ? 1 : -1
    const next = row[(row.indexOf(tab) + step + row.length) % row.length]
    next.click()
    next.focus()
  })
}
if (tabs.length > 0) choose(saved() ?? (/Windows/.test(navigator.userAgent) ? 'windows' : 'unix'))
