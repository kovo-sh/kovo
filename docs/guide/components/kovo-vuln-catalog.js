// <kovo-vuln-catalog> — Filterable, searchable T1-first / T2 / Neither vulnerability & kernel catalog
// Also enhances plain data-filterable tables on Limitations page via <kovo-table-filter>.

export class KovoTableFilter extends HTMLElement {
  connectedCallback() {
    if (this._rendered) return
    this._rendered = true

    const placeholder = this.getAttribute('placeholder') || 'Filter rows... (/)'
    const showTiers = this.hasAttribute('tier-pills')

    const pillsHtml = showTiers
      ? `<div class="pill-filter-row" role="group" aria-label="Filter by tier">
          <button type="button" class="pill-btn active" data-tier-filter="all">All (52)</button>
          <button type="button" class="pill-btn" data-tier-filter="t1">T1 (28)</button>
          <button type="button" class="pill-btn" data-tier-filter="t2">T2 (9)</button>
          <button type="button" class="pill-btn" data-tier-filter="none">Not covered (15)</button>
        </div>`
      : ''

    const controls = document.createElement('div')
    controls.innerHTML = `
      ${pillsHtml}
      <div class="filter-bar">
        <input type="search" data-filter-input placeholder="${placeholder}" aria-label="${placeholder}">
        <span class="count" data-filter-count></span>
      </div>
    `
    this.prepend(controls)

    const input = this.querySelector('[data-filter-input]')
    const countEl = this.querySelector('[data-filter-count]')
    const tbody = this.querySelector('tbody')
    if (!input || !tbody) return

    const allRows = [...tbody.querySelectorAll('tr')]
    const dataRows = allRows.filter(r => !r.classList.contains('cat-group'))
    const groupRows = allRows.filter(r => r.classList.contains('cat-group'))
    let activeTier = 'all'

    const apply = () => {
      const q = input.value.trim().toLowerCase()
      let shown = 0
      const visibleGroups = new Set()
      for (const r of dataRows) {
        const tierOk = activeTier === 'all' || r.dataset.tier === activeTier
        const textOk = !q || r.textContent.toLowerCase().includes(q)
        const hit = tierOk && textOk
        r.style.display = hit ? '' : 'none'
        if (hit) {
          shown++
          if (r.dataset.group) visibleGroups.add(r.dataset.group)
        }
      }
      for (const g of groupRows) {
        g.style.display = visibleGroups.has(g.dataset.group) ? '' : 'none'
      }
      if (countEl) countEl.textContent = `${shown} / ${dataRows.length}`
    }

    const pills = [...this.querySelectorAll('[data-tier-filter]')]
    pills.forEach(p => {
      p.addEventListener('click', () => {
        activeTier = p.dataset.tierFilter || 'all'
        pills.forEach(b => b.classList.toggle('active', b === p))
        apply()
      })
    })

    input.addEventListener('input', apply)
    apply()

    document.addEventListener('keydown', e => {
      if (
        e.key === '/' &&
        document.activeElement !== input &&
        !e.metaKey &&
        !e.ctrlKey &&
        !['INPUT', 'TEXTAREA'].includes(document.activeElement?.tagName)
      ) {
        e.preventDefault()
        input.focus()
        input.scrollIntoView({ behavior: 'smooth', block: 'center' })
      }
    })
  }
}

customElements.define('kovo-table-filter', KovoTableFilter)
