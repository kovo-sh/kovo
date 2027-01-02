// <kovo-toc> — Auto-generates the right-rail Table of Contents from h2[id], h3[id] with scrollspy

export class KovoToc extends HTMLElement {
  connectedCallback() {
    if (this._rendered) return
    this._rendered = true
    requestAnimationFrame(() => this.build())
  }

  build() {
    const article = document.querySelector('article.asciidoc-body')
    if (!article) return
    const headings = [...article.querySelectorAll('h2[id], h3[id]')]
    if (!headings.length) return

    const title = this.getAttribute('title') || 'On this page'
    const links = headings
      .map(h => {
        const isSub = h.tagName === 'H3'
        const numEl = h.querySelector('.sec-num')
        const num = numEl ? numEl.textContent.trim() : ''
        const clone = h.cloneNode(true)
        clone.querySelector('.sec-num')?.remove()
        const text = clone.textContent.replace(/\s+/g, ' ').trim()
        const label = num ? `${num} ${text}` : text
        return `<a href="#${h.id}" class="${isSub ? 'sub' : ''}">${label}</a>`
      })
      .join('')

    this.innerHTML = `
      <aside class="rfd-toc" aria-label="On this page">
        <div class="toc-title">${title}</div>
        ${links}
      </aside>
    `

    const tocLinks = [...this.querySelectorAll('a')]
    const update = () => {
      let current = headings[0]
      for (const h of headings) {
        if (h.getBoundingClientRect().top <= 120) current = h
      }
      for (const a of tocLinks) {
        a.classList.toggle('active', current && a.getAttribute('href') === '#' + current.id)
      }
    }
    window.addEventListener('scroll', update, { passive: true })
    update()
  }
}

customElements.define('kovo-toc', KovoToc)
