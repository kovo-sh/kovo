// Main ES module entry point — registers all Kovo documentation Web Components
// and wires global code highlighting + schematic SVG fullscreen viewer.

import { esc, highlightAllCode } from './highlight.js'
import './kovo-topbar.js'
import './kovo-toc.js'
import './kovo-example.js'
import './kovo-proof-scrubber.js'
import './kovo-fact-cards.js'
import './kovo-coverage-matrix.js'
import './kovo-vuln-catalog.js'
import './kovo-sdk-reference.js'
import './kovo-glossary.js'
import './kovo-prompt-reader.js'
import './kovo-review-drawer.js'
import './tabs.js'

// Highlight all plain <pre><code> blocks across the page
highlightAllCode(document)

// Fullscreen lightbox for every schematic <figure class="schematic">
let activeFsClose = null
const closeFs = () => {
  if (activeFsClose) {
    const fn = activeFsClose
    activeFsClose = null
    fn()
  }
}
document.addEventListener('keydown', e => {
  if (e.key === 'Escape') closeFs()
})

const openSvgFullscreen = (fig, svg) => {
  closeFs()
  const title = fig.querySelector('figcaption span')?.textContent || 'Diagram'
  const backdrop = document.createElement('div')
  backdrop.className = 'fs-backdrop'
  const modal = document.createElement('div')
  modal.className = 'fs-modal'
  modal.setAttribute('role', 'dialog')
  modal.setAttribute('aria-modal', 'true')
  modal.innerHTML = `<div class="fs-modal-bar"><span>${esc(title)}</span><button type="button" class="fs-btn">Close (Esc)</button></div><div class="fs-modal-body"></div>`
  modal.querySelector('.fs-modal-body').appendChild(svg.cloneNode(true))
  document.body.append(backdrop, modal)
  const prevOverflow = document.body.style.overflow
  document.body.style.overflow = 'hidden'
  const cleanup = () => {
    backdrop.remove()
    modal.remove()
    document.body.style.overflow = prevOverflow
  }
  backdrop.addEventListener('click', closeFs)
  modal.querySelector('.fs-btn').addEventListener('click', closeFs)
  activeFsClose = cleanup
}

for (const fig of document.querySelectorAll('figure.schematic')) {
  const svg = fig.querySelector('svg')
  if (!svg || fig.querySelector('.fs-btn')) continue
  const btn = document.createElement('button')
  btn.type = 'button'
  btn.className = 'fs-btn'
  btn.textContent = 'Fullscreen'
  btn.addEventListener('click', () => openSvgFullscreen(fig, svg))
  svg.addEventListener('click', () => openSvgFullscreen(fig, svg))
  fig.appendChild(btn)
}

// Inject live Defense Attorney system prompt from generated.json into any [data-live-prompt] element
;(async () => {
  const slots = [...document.querySelectorAll('[data-live-prompt]')]
  if (!slots.length) return
  try {
    const r = await fetch('./data/generated.json')
    if (!r.ok) return
    const data = await r.json()
    for (const el of slots) {
      const key = el.getAttribute('data-live-prompt')
      const text = data.prompts?.[key]
      if (text) {
        el.textContent = text
        delete el.dataset.hlDone
        highlightAllCode(el.parentElement || document)
      }
    }
  } catch {}
})()
