// <kovo-example title="..." tag="..." caption="..." open?>
// Declarative expandable example drawer with automatic syntax highlighting + copy button.

import { esc, highlightAllCode } from './highlight.js'

export class KovoExample extends HTMLElement {
  connectedCallback() {
    if (this._rendered) return
    this._rendered = true

    const titleHtml =
      this.getAttribute('title-html') || esc(this.getAttribute('title') || 'Example')
    const tag = this.getAttribute('tag') || ''
    const caption = this.getAttribute('caption') || ''
    const isOpen = this.hasAttribute('open')

    // Preserve light-DOM children cleanly
    const frag = document.createDocumentFragment()
    while (this.firstChild) frag.appendChild(this.firstChild)

    const details = document.createElement('details')
    details.className = 'rfd-example'
    if (isOpen) details.open = true

    const summary = document.createElement('summary')
    summary.innerHTML = `
      <span class="ex-left"><span class="ex-plus"></span><span>${titleHtml}</span></span>
      ${tag ? `<span class="ex-tag">${esc(tag)}</span>` : ''}
    `

    const body = document.createElement('div')
    body.className = 'ex-body'
    if (caption) {
      const cap = document.createElement('p')
      cap.className = 'ex-caption'
      cap.innerHTML = caption
      body.appendChild(cap)
    }
    body.appendChild(frag)

    details.append(summary, body)
    this.appendChild(details)
    highlightAllCode(this)
  }
}

customElements.define('kovo-example', KovoExample)
