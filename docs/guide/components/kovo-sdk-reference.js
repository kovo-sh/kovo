// <kovo-sdk-reference> — Clean editorial API Reference (/sdk)
// Auto-populated from /data/generated.json extracted directly from Kovo's runtime TypeScript catalogs.

import { esc, highlightAllCode, highlightTs } from './highlight.js'

const CORE_NAMES = new Set(['user', 'users', 'mint', 'setup', 'control', 'probe', 'sync', 'settle'])

function formatDocProse(text) {
  const paras = String(text ?? '')
    .split(/\n{2,}/)
    .map(p => p.replace(/\n+/g, ' ').trim())
    .filter(Boolean)
  return paras
    .map(p => {
      const rendered = esc(p).replace(/`([^`]+)`/g, '<code class="inline-sym">$1</code>')
      return `<p class="sdk-doc">${rendered}</p>`
    })
    .join('')
}

export class KovoSdkReference extends HTMLElement {
  connectedCallback() {
    if (this._rendered) return
    this._rendered = true
    this.innerHTML = `<div class="sdk-loading">Loading live SDK specification...</div>`
    this.load()
  }

  async load() {
    try {
      const r = await fetch('./data/generated.json')
      if (!r.ok) throw new Error(`HTTP ${r.status}`)
      const data = await r.json()
      this.renderData(data.sdk, data.meta)
    } catch (err) {
      this.innerHTML = `<div class="admonition warn"><div class="adm-label">SDK Data Unavailable</div>Could not load generated SDK catalog (${esc(err.message)}).</div>`
    }
  }

  renderData(sdk, meta) {
    const members = sdk.members || []
    const mints = sdk.mints || []
    const topics = sdk.topics || []
    const coreMembers = members.filter(m => CORE_NAMES.has(m.name))
    const advMembers = members.filter(m => !CORE_NAMES.has(m.name))

    const renderMember = m => {
      const sigRaw = `kovo.${m.name}${m.optional ? '?' : ''}: ${m.type}`
      return `
        <article class="sdk-entry" id="kovo-${esc(m.name)}" data-sdk-item data-kind="member">
          <div class="sdk-entry-head">
            <a class="sdk-sym" href="#kovo-${esc(m.name)}"><span class="sdk-ns">kovo.</span>${esc(m.name)}${m.optional ? '<span class="sdk-opt">?</span>' : ''}</a>
            <span class="sdk-pill${CORE_NAMES.has(m.name) ? ' core' : ''}">${CORE_NAMES.has(m.name) ? 'Core' : 'Specialized'}</span>
          </div>
          <div class="sdk-sig-box">
            <pre class="sdk-sig no-copy"><code class="language-ts" data-no-autohl>${highlightTs(sigRaw)}</code></pre>
            <button type="button" class="sdk-copy-btn" data-copy="${esc(sigRaw)}">Copy</button>
          </div>
          <div class="sdk-doc-wrap">${formatDocProse(m.doc)}</div>
        </article>
      `
    }

    const renderMint = m => {
      const sigRaw = `kovo.mint('${m.kind}'${m.optsRequired ? `, opts: ${m.opts}` : `, opts?: ${m.opts}`}): ${m.returns}`
      return `
        <article class="sdk-entry" id="mint-${esc(m.kind)}" data-sdk-item data-kind="mint">
          <div class="sdk-entry-head">
            <a class="sdk-sym" href="#mint-${esc(m.kind)}"><span class="sdk-ns">kovo.mint(</span>'${esc(m.kind)}'<span class="sdk-ns">)</span></a>
            <span class="sdk-pill${m.optsRequired ? ' req' : ''}">${m.optsRequired ? 'Options required' : 'Options optional'}</span>
          </div>
          <div class="sdk-sig-box">
            <pre class="sdk-sig no-copy"><code class="language-ts" data-no-autohl>${highlightTs(sigRaw)}</code></pre>
            <button type="button" class="sdk-copy-btn" data-copy="${esc(sigRaw)}">Copy</button>
          </div>
          <div class="sdk-doc-wrap">${formatDocProse(m.doc)}</div>
        </article>
      `
    }

    this.innerHTML = `
      <div class="sdk-meta-strip">
        <span><strong>${members.length}</strong> methods</span>
        <span class="dot">&middot;</span>
        <span><strong>${mints.length}</strong> mint generators</span>
        <span class="dot">&middot;</span>
        <span><strong>${topics.length}</strong> topic guides</span>
        <span class="dot">&middot;</span>
        <span>Auto-generated from source</span>
      </div>

      <div class="pill-filter-row" id="sdk-tabs" role="group" aria-label="Filter SDK reference">
        <button type="button" class="pill-btn active" data-sdk-tab="all">All</button>
        <button type="button" class="pill-btn" data-sdk-tab="member">Methods (${members.length})</button>
        <button type="button" class="pill-btn" data-sdk-tab="mint">Mints (${mints.length})</button>
        <button type="button" class="pill-btn" data-sdk-tab="topic">Topic Guides (${topics.length})</button>
        <button type="button" class="pill-btn" data-sdk-tab="dts">Full kovo.d.ts</button>
      </div>

      <div class="clean-search-bar">
        <input type="search" id="sdk-search" placeholder="Search SDK (e.g. probe, sync, victimCanary, browserExecNonce) — press /" aria-label="Search SDK">
        <span class="clean-search-count" id="sdk-count"></span>
      </div>

      <section id="core-methods" data-sdk-section="member">
        <h2 id="sdk-core"><span class="sec-num">1.</span>Core Methods</h2>
        <p>Every proof script uses these core primitives alongside standard <code>fetch</code> and Playwright.</p>
        <div class="sdk-entries">${coreMembers.map(renderMember).join('')}</div>
      </section>

      <section id="specialized-methods" data-sdk-section="member">
        <h2 id="sdk-specialized"><span class="sec-num">2.</span>Specialized</h2>
        <p>Additional runtime primitives for chains, WebSockets, cross-site browser attacks, cookie jars, and target logs.</p>
        <div class="sdk-entries">${advMembers.map(renderMember).join('')}</div>
      </section>

      <section id="mints" data-sdk-section="mint">
        <h2 id="sdk-mints"><span class="sec-num">3.</span>Mint Generators</h2>
        <p>Unforgeable values generated inside the host and swapped onto outbound requests so workers cannot spoof results.</p>
        <div class="sdk-entries">${mints.map(renderMint).join('')}</div>
      </section>

      <section id="topics" data-sdk-section="topic">
        <h2 id="sdk-topics"><span class="sec-num">4.</span>Topic Guides</h2>
        <p>The exact short guides mounted read-only inside every worker sandbox.</p>
        <div class="sdk-topics">
          ${topics
            .map(
              (t, i) => `
                <details class="rfd-example" data-sdk-item data-kind="topic"${i === 0 ? ' open' : ''}>
                  <summary>
                    <span class="ex-left"><span class="ex-plus"></span><span>${esc(t.title)}</span></span>
                    <span class="ex-tag">${esc(t.file)}</span>
                  </summary>
                  <div class="ex-body sdk-topic-body">${t.html}</div>
                </details>
              `,
            )
            .join('')}
        </div>
      </section>

      <section id="full-dts" data-sdk-section="dts">
        <h2 id="sdk-dts"><span class="sec-num">5.</span>Full <code>kovo.d.ts</code></h2>
        <p>Complete ambient declarations rendered directly from Kovo’s runtime catalogs.</p>
        <details class="rfd-example">
          <summary>
            <span class="ex-left"><span class="ex-plus"></span><span>View full generated <code>kovo.d.ts</code> (${Math.round((sdk.dts || '').length / 1024)} KB)</span></span>
            <span class="ex-tag">TypeScript</span>
          </summary>
          <div class="ex-body">
            <pre class="prompt-pre"><code class="language-ts">${esc(sdk.dts || '')}</code></pre>
          </div>
        </details>
      </section>
    `

    highlightAllCode(this)

    this.querySelectorAll('.sdk-copy-btn').forEach(btn => {
      btn.addEventListener('click', async () => {
        try {
          await navigator.clipboard.writeText(btn.dataset.copy || '')
          btn.textContent = 'Copied'
          setTimeout(() => {
            btn.textContent = 'Copy'
          }, 1400)
        } catch {}
      })
    })

    const input = this.querySelector('#sdk-search')
    const countEl = this.querySelector('#sdk-count')
    const tabs = [...this.querySelectorAll('[data-sdk-tab]')]
    const sections = [...this.querySelectorAll('[data-sdk-section]')]
    const items = [...this.querySelectorAll('[data-sdk-item]')]
    let activeTab = 'all'

    const apply = () => {
      const q = (input.value || '').trim().toLowerCase()
      let shown = 0
      for (const sec of sections) {
        const kind = sec.dataset.sdkSection
        const tabOk = activeTab === 'all' || activeTab === kind
        if (!tabOk) {
          sec.style.display = 'none'
          continue
        }
        if (kind === 'dts') {
          sec.style.display = q && !'kovo.d.ts declarations typescript'.includes(q) ? 'none' : ''
          continue
        }
        const secItems = [...sec.querySelectorAll('[data-sdk-item]')]
        let secHits = 0
        for (const it of secItems) {
          const hit = !q || it.textContent.toLowerCase().includes(q)
          it.style.display = hit ? '' : 'none'
          if (hit) {
            secHits++
            shown++
          }
        }
        sec.style.display = secHits > 0 ? '' : 'none'
      }
      countEl.textContent = `${shown} of ${items.length}`
    }

    tabs.forEach(t => {
      t.addEventListener('click', () => {
        activeTab = t.dataset.sdkTab
        tabs.forEach(b => b.classList.toggle('active', b === t))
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
      }
    })

    if (location.hash) {
      const target = document.getElementById(location.hash.slice(1))
      if (target) target.scrollIntoView({ behavior: 'instant', block: 'start' })
    }
  }
}

customElements.define('kovo-sdk-reference', KovoSdkReference)
