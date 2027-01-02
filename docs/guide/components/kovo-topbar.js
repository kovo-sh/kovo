// <kovo-topbar active="architecture|limitations|catalog|sdk|glossary|review">
// Clean, quiet Kovo navigation header: flat links on left, minimal icon utility cluster on right.

const NAV_ITEMS = [
  { id: 'overview', label: 'Overview', href: './' },
  { id: 'setup', label: 'Setup', href: './setup.html' },
  { id: 'usage', label: 'Usage', href: './usage.html' },
  { id: 'roadmap', label: 'Roadmap', href: './roadmap.html' },
  { id: 'catalog', label: 'Vulnerability Types', href: './vulnerabilities.html' },
  { id: 'sdk', label: 'SDK', href: './sdk.html' },
  { id: 'goals', label: 'Goals', href: './goals.html' },
  { id: 'glossary', label: 'Glossary', href: './glossary.html' },
]

const KOVO_MARK = `
<svg class="kovo-mark-svg" viewBox="0 0 64 64" fill="none" aria-hidden="true">
  <rect width="64" height="64" rx="14.5" fill="var(--accent)"/>
  <path d="M 11.25 24.79 A 19.80 19.80 0 0 1 33.80 22.02" stroke="#FFFFFF" stroke-width="4.3" stroke-linecap="butt"/>
  <path d="M 41.98 30.20 A 19.80 19.80 0 0 1 39.21 52.75" stroke="#FFFFFF" stroke-width="4.3" stroke-linecap="butt"/>
  <path d="M 16.20 47.80 L 48.00 16.00" stroke="#FFFFFF" stroke-width="4.3" stroke-linecap="butt"/>
  <path d="M 38.00 15.20 H 48.80 V 26.00" stroke="#FFFFFF" stroke-width="4.3" stroke-linecap="square" stroke-linejoin="miter"/>
  <path d="M 10.20 47.80 L 14.20 43.80 H 19.60 L 20.20 44.40 V 49.80 L 16.20 53.80 V 47.80 Z" fill="#FFFFFF"/>
</svg>`

const SUN_MOON_ICON = `
<svg width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
  <circle cx="8" cy="8" r="3.4"/>
  <path d="M8 1.5v1.4M8 13.1v1.4M1.5 8h1.4M13.1 8h1.4M3.4 3.4l1 1M11.6 11.6l1 1M12.6 3.4l-1 1M4.4 11.6l-1 1"/>
</svg>`

export class KovoTopbar extends HTMLElement {
  connectedCallback() {
    if (this._rendered) return
    this._rendered = true
    const active = this.getAttribute('active') || 'architecture'

    const linksHtml = NAV_ITEMS.map(
      item =>
        `<a href="${item.href}" class="nav-tab${item.id === active ? ' active' : ''}"${item.id === active ? ' aria-current="page"' : ''}>${item.label}</a>`,
    ).join('')

    this.innerHTML = `
      <div class="topbar-wrap">
        <header class="rfd-header">
          <div class="header-left">
            <a class="kovo-brand-link" href="./" aria-label="Kovo Docs">
              ${KOVO_MARK}
              <span class="brand-word">Kovo</span>
              <span class="brand-sub">Docs</span>
            </a>
            <span class="header-divider" aria-hidden="true"></span>
            <nav class="doc-nav-links" aria-label="Documentation">
              ${linksHtml}
            </nav>
          </div>
          <div class="header-right">
            <div class="topbar-tools" data-topbar-tools></div>
            <button class="ghost-icon-btn" id="theme-toggle" type="button" aria-label="Toggle color theme" title="Toggle light / dark theme">
              ${SUN_MOON_ICON}
            </button>
          </div>
        </header>
      </div>
    `

    const themeBtn = this.querySelector('#theme-toggle')
    themeBtn?.addEventListener('click', () => {
      const root = document.documentElement
      const next = root.dataset.theme === 'dark' ? 'light' : 'dark'
      root.dataset.theme = next
      try {
        localStorage.setItem('kovo-rfd-theme', next)
      } catch {}
    })
  }
}

customElements.define('kovo-topbar', KovoTopbar)
