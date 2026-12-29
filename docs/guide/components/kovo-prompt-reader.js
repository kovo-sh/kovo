// <kovo-prompt-reader key="access_control">
// Formats Kovo's verbatim Policy Reviewer system prompt for comfortable editorial reading,
// with structured section headers, clean bullets, and a Raw / Copy toggle.

import { esc } from './highlight.js'

const SECTION_RE =
  /^(VIOLATION|IMPACT|FACTS|DATA SCOPE|GRANTS|NOT GRANTS|UNASSIGNED RECORDS|CREATES|OPEN READS|ACQUITTAL EVIDENCE|SUBMIT)\.\s*(.*)$/

function formatPromptInline(text) {
  return esc(text)
    .replace(/\b(EXPLICIT_RESTRICTION_VIOLATED)\b/g, '<span class="pr-badge bad">$1</span>')
    .replace(/\b(INTENTIONALLY_OPEN_OR_UNSPECIFIED)\b/g, '<span class="pr-badge ok">$1</span>')
    .replace(/\b(INSUFFICIENT_EVIDENCE)\b/g, '<span class="pr-badge warn">$1</span>')
    .replace(
      /\b(submit_verdict|steelmanDefense|violationCase|addressedDenials|platformGlobalAuthority|executedBranchData|executedBranchPolicy|restrictionBasis|requirementBasis|config_tenant|refused_party=self|refused_party=peer|ownerIdentity|slot=prior)\b/g,
      '<code class="inline-sym">$1</code>',
    )
}

function renderReadablePrompt(raw) {
  const lines = raw.replace(/\r\n/g, '\n').split('\n')
  const blocks = []
  let para = []
  let listItems = []
  let listKind = null // 'ul' | 'ol'

  const flushPara = () => {
    if (!para.length) return
    blocks.push(`<p>${formatPromptInline(para.join(' '))}</p>`)
    para = []
  }
  const flushList = () => {
    if (!listItems.length) return
    const tag = listKind === 'ol' ? 'ol' : 'ul'
    blocks.push(
      `<${tag}>${listItems.map(it => `<li>${formatPromptInline(it)}</li>`).join('')}</${tag}>`,
    )
    listItems = []
    listKind = null
  }

  for (const rawLine of lines) {
    const trimmed = rawLine.trim()
    if (!trimmed) {
      flushPara()
      flushList()
      continue
    }

    const sec = SECTION_RE.exec(trimmed)
    if (sec) {
      flushPara()
      flushList()
      blocks.push(`<h4 class="pr-sec-head">${esc(sec[1])}</h4>`)
      if (sec[2]) para.push(sec[2])
      continue
    }

    const bullet = /^-\s+(.+)$/.exec(trimmed)
    if (bullet) {
      flushPara()
      if (listKind && listKind !== 'ul') flushList()
      listKind = 'ul'
      listItems.push(bullet[1])
      continue
    }

    const alpha = /^\(([a-d])\)\s+(.+)$/.exec(trimmed)
    if (alpha) {
      flushPara()
      if (listKind && listKind !== 'ol') flushList()
      listKind = 'ol'
      listItems.push(`(${alpha[1]}) ${alpha[2]}`)
      continue
    }

    // Continuation line of a bullet or alpha item
    if (listItems.length && /^\s{2,}/.test(rawLine)) {
      listItems[listItems.length - 1] += ' ' + trimmed
      continue
    }

    // New logical sentence/topic markers like "Question:" or "Submit ..."
    if (/^(Question:|Read before deciding:|Judge committed|Submit )/.test(trimmed)) {
      flushPara()
      flushList()
      para.push(trimmed)
      continue
    }

    if (listItems.length) flushList()
    para.push(trimmed)
  }
  flushPara()
  flushList()
  return blocks.join('\n')
}

export class KovoPromptReader extends HTMLElement {
  connectedCallback() {
    if (this._rendered) return
    this._rendered = true
    this._raw = ''
    this._mode = 'formatted'
    this.innerHTML = `<div class="pr-loading">Loading live Policy Reviewer prompt...</div>`
    this.load()
  }

  async load() {
    const key = this.getAttribute('key') || 'access_control'
    try {
      const r = await fetch('./data/generated.json')
      if (!r.ok) throw new Error(`HTTP ${r.status}`)
      const data = await r.json()
      this._raw = data.prompts?.[key] || ''
      this.render()
    } catch (err) {
      this.innerHTML = `<p style="color:var(--fg-3);">Could not load prompt (${esc(err.message)}).</p>`
    }
  }

  render() {
    const lineCount = this._raw.split('\n').length
    this.innerHTML = `
      <div class="pr-shell">
        <div class="pr-toolbar">
          <div class="pr-meta">Auto-synced from source &middot; ${lineCount} lines</div>
          <div class="pr-actions">
            <div class="pr-seg" role="group" aria-label="Prompt display mode">
              <button type="button" class="pr-seg-btn${this._mode === 'formatted' ? ' active' : ''}" data-mode="formatted">Readable</button>
              <button type="button" class="pr-seg-btn${this._mode === 'raw' ? ' active' : ''}" data-mode="raw">Raw text</button>
            </div>
            <button type="button" class="fs-btn" id="pr-copy">Copy</button>
          </div>
        </div>
        ${
          this._mode === 'formatted'
            ? `<div class="pr-body">${renderReadablePrompt(this._raw)}</div>`
            : `<pre class="pr-raw no-copy"><code data-no-autohl>${esc(this._raw)}</code></pre>`
        }
      </div>
    `

    this.querySelectorAll('[data-mode]').forEach(btn => {
      btn.addEventListener('click', () => {
        this._mode = btn.dataset.mode
        this.render()
      })
    })
    const copyBtn = this.querySelector('#pr-copy')
    copyBtn?.addEventListener('click', async () => {
      try {
        await navigator.clipboard.writeText(this._raw)
        copyBtn.textContent = 'Copied'
        setTimeout(() => {
          copyBtn.textContent = 'Copy'
        }, 1400)
      } catch {}
    })
  }
}

customElements.define('kovo-prompt-reader', KovoPromptReader)
