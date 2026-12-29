// <kovo-review-drawer> — Hardened human-gated dev-mode inline annotations
// Plugs quiet Pin & Comments icon buttons into <kovo-topbar>'s [data-topbar-tools] slot.
// Supports text highlighting, Pin mode, Option/Alt+Click on ANY element, and 400px docked push-left drawer.

import { esc } from './highlight.js'
import { captureElementPng } from './capture.js'

const PIN_ICON = `
<svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
  <path d="M9.8 2.2 13.8 6.2 12.6 7.4 11.4 6.8 8.6 9.6 9.2 11.8 8.2 12.8 5.7 10.3 2.5 13.5 5.7 10.3 3.2 7.8 4.2 6.8 6.4 7.4 9.2 4.6 8.6 3.4Z"/>
</svg>`

const COMMENT_ICON = `
<svg width="15" height="15" viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
  <path d="M2.5 3.5h11a1 1 0 0 1 1 1v6.5a1 1 0 0 1-1 1H6.2L3 14.3V12H2.5a1 1 0 0 1-1-1V4.5a1 1 0 0 1 1-1Z"/>
</svg>`

export class KovoReviewDrawer extends HTMLElement {
  connectedCallback() {
    if (this._rendered) return
    this._rendered = true
    requestAnimationFrame(() => this.init())
  }

  async init() {
    const toolsSlot = document.querySelector('[data-topbar-tools]')
    const article = document.querySelector('article.asciidoc-body')
    if (!toolsSlot || !article) return

    let state = { devMode: false, items: [] }
    try {
      const res = await fetch('./api/annotations', { cache: 'no-store' })
      if (!res.ok) return
      state = await res.json()
      if (!state.devMode) return
    } catch {
      return
    }

    // `/roadmap`, `/roadmap.html` and `/guide/roadmap.html` are the same page.
    const slug = location.pathname
      .split('/')
      .pop()
      .replace(/\.html$/, '')
    const pageKey = slug === '' || slug === 'overview' ? 'index' : slug
    const currentPage = pageKey === 'index' ? './' : `./${pageKey}.html`
    const pageLabelMap = {
      index: 'Overview',
      roadmap: 'Roadmap',
      vulnerabilities: 'Vulnerability Types',
      sdk: 'SDK',
      goals: 'Goals',
      glossary: 'Glossary',
    }
    const pageLabel = pageLabelMap[pageKey] || document.title

    // Clean, whisper-quiet icon utility buttons inside the topbar
    const pinBtn = document.createElement('button')
    pinBtn.type = 'button'
    pinBtn.className = 'ghost-icon-btn anno-pin-btn'
    pinBtn.title = 'Pin a comment to any element (or Option/Alt+Click anywhere)'
    pinBtn.setAttribute('aria-label', 'Pin comment mode')
    pinBtn.innerHTML = PIN_ICON

    const triggerBtn = document.createElement('button')
    triggerBtn.type = 'button'
    triggerBtn.className = 'ghost-tool-btn anno-trigger-btn'
    triggerBtn.title = 'Toggle review comments drawer'
    triggerBtn.innerHTML = `${COMMENT_ICON}<span class="anno-badge-num" id="anno-badge">0</span>`

    const sep = document.createElement('span')
    sep.className = 'header-divider'
    sep.setAttribute('aria-hidden', 'true')

    toolsSlot.append(pinBtn, triggerBtn, sep)

    // Docked push-left Review Comments drawer
    const drawer = document.createElement('aside')
    drawer.className = 'anno-drawer'
    drawer.setAttribute('aria-label', 'Review comments')
    drawer.innerHTML = `
      <div class="anno-drawer-head">
        <div class="anno-drawer-title">Review Comments <span class="tag-mono accent">DEV</span></div>
        <button type="button" class="fs-btn" id="anno-close">Close</button>
      </div>
      <div class="anno-drawer-sub">Highlight any text, click the <strong>Pin</strong> icon, or <strong>Option/Alt+Click</strong> any link, button, or diagram to comment.</div>
      <div class="anno-drawer-list" id="anno-list"></div>
      <div class="anno-drawer-foot">
        <div class="anno-flush-row">
          <a class="anno-flush-btn" id="anno-review-link" href="./review" style="display:inline-flex;align-items:center;justify-content:center;text-decoration:none;">Review &amp; Submit (0)</a>
          <button type="button" class="anno-copy-btn" id="anno-copy" title="Copy open comments as a chat prompt">Copy prompt</button>
        </div>
      </div>
    `
    document.body.appendChild(drawer)

    const listEl = drawer.querySelector('#anno-list')
    const badgeEl = triggerBtn.querySelector('#anno-badge')
    const reviewLink = drawer.querySelector('#anno-review-link')
    const copyBtn = drawer.querySelector('#anno-copy')
    const closeBtn = drawer.querySelector('#anno-close')

    let floatBtn = null
    let composerEl = null
    let pendingSelection = null

    const setDrawerOpen = open => {
      drawer.classList.toggle('open', open)
      document.body.classList.toggle('anno-drawer-open', open)
      try {
        sessionStorage.setItem('kovo-anno-open', open ? '1' : '0')
      } catch {}
    }

    const showToast = msg => {
      const t = document.createElement('div')
      t.className = 'anno-toast'
      t.textContent = msg
      document.body.appendChild(t)
      setTimeout(() => t.remove(), 3000)
    }

    const removeFloat = () => {
      if (floatBtn) {
        floatBtn.remove()
        floatBtn = null
      }
    }
    const removeComposer = () => {
      if (composerEl) {
        composerEl.remove()
        composerEl = null
      }
    }

    const nearestSection = node => {
      let el = node?.nodeType === 1 ? node : node?.parentElement
      if (el?.closest?.('.topbar-wrap, header.rfd-header'))
        return { id: '', title: 'Top navigation' }
      if (el?.closest?.('.rfd-hero')) return { id: '', title: 'Page header' }
      if (el?.closest?.('.meta-rows')) return { id: '', title: 'Metadata bar' }
      if (el?.closest?.('aside.rfd-toc')) return { id: '', title: 'Table of contents' }
      while (el && el !== article) {
        if (el.id && /^H[23]$/.test(el.tagName)) return { id: el.id, title: el.textContent.trim() }
        let prev = el.previousElementSibling
        while (prev) {
          if (/^H[23]$/.test(prev.tagName))
            return { id: prev.id || '', title: prev.textContent.trim() }
          const innerH = prev.querySelector?.('h2, h3')
          if (innerH) return { id: innerH.id || prev.id || '', title: innerH.textContent.trim() }
          prev = prev.previousElementSibling
        }
        if (el.tagName === 'SECTION' && el.id) {
          const h = el.querySelector('h2, h3')
          return { id: el.id, title: h ? h.textContent.trim() : el.id }
        }
        el = el.parentElement
      }
      return { id: '', title: 'Top of page' }
    }

    const describeElement = el => {
      const target =
        el.closest?.(
          'summary, button, a, figure, .hf-card, .sdk-card, .gloss-row, .tier-col, .kovo-pane, .cov-item, .flow-node, .admonition, th, td, h1, h2, h3, li, p',
        ) || el
      const tag = target.tagName.toLowerCase()
      const rawText = (target.getAttribute('aria-label') || target.textContent || '')
        .trim()
        .replace(/\s+/g, ' ')
      const snippet = rawText.slice(0, 180)
      const label =
        tag === 'a'
          ? `Link: ${snippet}`
          : tag === 'button'
            ? `Button: ${snippet}`
            : tag === 'summary'
              ? `Drawer: ${snippet}`
              : tag === 'figure'
                ? `Diagram: ${(target.querySelector('figcaption')?.textContent || snippet).trim().slice(0, 160)}`
                : snippet || `<${tag}>`
      return { target, quote: label }
    }

    const clearMarks = () => {
      for (const m of [...article.querySelectorAll('mark.kovo-anno-mark')]) {
        const parent = m.parentNode
        if (!parent) continue
        while (m.firstChild) parent.insertBefore(m.firstChild, m)
        parent.removeChild(m)
        parent.normalize()
      }
    }

    const highlightQuote = item => {
      if (
        !item.quote ||
        item.quote.length < 3 ||
        item.page !== currentPage ||
        item.status === 'resolved'
      )
        return
      const needle = item.quote.trim()
      const walker = document.createTreeWalker(article, NodeFilter.SHOW_TEXT)
      let node
      while ((node = walker.nextNode())) {
        if (
          !node.nodeValue ||
          node.parentElement?.closest('pre, code, mark, script, style, button')
        )
          continue
        const idx = node.nodeValue.indexOf(needle)
        if (idx === -1) continue
        const range = document.createRange()
        range.setStart(node, idx)
        range.setEnd(node, idx + needle.length)
        const mark = document.createElement('mark')
        mark.className = `kovo-anno-mark ${item.status || 'open'}`
        mark.dataset.annoId = item.id
        mark.title = item.comment
        mark.addEventListener('click', () => {
          setDrawerOpen(true)
          listEl
            .querySelector(`[data-card-id="${item.id}"]`)
            ?.scrollIntoView({ behavior: 'smooth', block: 'center' })
        })
        try {
          range.surroundContents(mark)
        } catch {}
        return
      }
    }

    const formatPromptText = openItems => {
      const lines = [`Apply these ${openItems.length} reviewed comments to the Kovo docs:`, '']
      openItems.forEach((it, i) => {
        lines.push(`${i + 1}. [${it.pageLabel}${it.section ? ` · ${it.section}` : ''}]`)
        if (it.quote) lines.push(`   Quote: "${it.quote}"`)
        if (it.screenshotPath) lines.push(`   Screenshot: ${it.screenshotPath}`)
        lines.push(`   Request: ${it.comment}`)
        lines.push('')
      })
      return lines.join('\n').trim()
    }

    const buildCard = it => {
      const card = document.createElement('div')
      card.className = `anno-card ${it.status}`
      card.dataset.cardId = it.id
      const statusTag =
        it.status === 'resolved'
          ? `<span class="tag-mono">Applied</span>`
          : `<span class="tag-mono warn">Open</span>`
      card.innerHTML = `
        <div class="anno-card-top">
          <span>${esc(it.pageLabel)}${it.section ? ` &middot; ${esc(it.section)}` : ''}</span>
          ${statusTag}
        </div>
        ${it.quote ? `<div class="anno-card-quote">&ldquo;${esc(it.quote)}&rdquo;</div>` : ''}
        ${it.screenshot ? `<a class="anno-shot-link" href="${esc(it.screenshot)}" target="_blank" rel="noopener" title="Open full screenshot"><img class="anno-shot-thumb" src="${esc(it.screenshot)}" alt="Pinned component screenshot"></a>` : ''}
        <div class="anno-card-text">${esc(it.comment)}</div>
        <div class="anno-card-acts">
          ${it.page === currentPage ? `<button type="button" class="anno-link-btn" data-act="jump">Jump</button>` : `<a class="anno-link-btn" href="${esc(it.page)}">Open page</a>`}
          <button type="button" class="anno-link-btn danger" data-act="delete">Delete</button>
        </div>
      `
      card.querySelector('[data-act="jump"]')?.addEventListener('click', () => {
        const mark = article.querySelector(`mark[data-anno-id="${it.id}"]`)
        if (mark) {
          mark.scrollIntoView({ behavior: 'smooth', block: 'center' })
          mark.classList.add('active')
          setTimeout(() => mark.classList.remove('active'), 1600)
        } else if (it.sectionId) {
          document.getElementById(it.sectionId)?.scrollIntoView({ behavior: 'smooth' })
        }
      })
      card.querySelector('[data-act="delete"]')?.addEventListener('click', async () => {
        const r = await fetch(`./api/annotations/${it.id}`, { method: 'DELETE' })
        if (r.ok) {
          state.items = (await r.json()).items
          render()
        }
      })
      return card
    }

    const render = () => {
      clearMarks()
      const items = state.items || []
      const openItems = items.filter(it => it.status === 'open')
      const appliedItems = items.filter(it => it.status === 'resolved')
      badgeEl.textContent = String(openItems.length)
      triggerBtn.classList.toggle('has-open', openItems.length > 0)
      reviewLink.textContent = `Review & Submit (${openItems.length})`
      copyBtn.disabled = openItems.length === 0

      for (const it of items) highlightQuote(it)

      listEl.innerHTML = ''
      if (openItems.length === 0) {
        const empty = document.createElement('div')
        empty.className = 'anno-empty'
        empty.innerHTML = `No open comments.<br><br>Select text, click the <strong>Pin</strong> icon (captures a screenshot), or <strong>Option/Alt+Click</strong> any element.`
        listEl.appendChild(empty)
      } else {
        for (const it of [...openItems].reverse()) listEl.appendChild(buildCard(it))
      }

      if (appliedItems.length > 0) {
        const details = document.createElement('details')
        details.className = 'rev-applied-group drawer-applied'
        details.innerHTML = `<summary><span>Applied comments (${appliedItems.length})</span><span class="rev-applied-chev">Show</span></summary><div class="rev-applied-list"></div>`
        const inner = details.querySelector('.rev-applied-list')
        for (const it of [...appliedItems].reverse()) inner.appendChild(buildCard(it))
        details.addEventListener('toggle', () => {
          const ch = details.querySelector('.rev-applied-chev')
          if (ch) ch.textContent = details.open ? 'Hide' : 'Show'
        })
        listEl.appendChild(details)
      }
    }

    const openComposer = (selInfo, rect) => {
      removeFloat()
      removeComposer()
      let attachedShot = selInfo.screenshotDataUrl || null
      composerEl = document.createElement('div')
      composerEl.className = 'anno-composer'
      composerEl.innerHTML = `
        <div class="anno-comp-head">
          <span>Add review comment</span>
          <span class="anno-comp-sec">${esc(selInfo.section)}</span>
        </div>
        <div class="anno-comp-body">
          <div class="anno-quote">&ldquo;${esc(selInfo.quote)}&rdquo;</div>
          <div class="anno-comp-shot-wrap" id="anno-shot-wrap" style="display:${attachedShot ? 'block' : 'none'};">
            <div class="anno-comp-shot-bar">
              <span>Attached component screenshot</span>
              <button type="button" class="anno-link-btn" id="anno-drop-shot">Remove</button>
            </div>
            <img class="anno-shot-thumb" id="anno-shot-img" src="${attachedShot || ''}" alt="Component screenshot preview">
          </div>
          <textarea class="anno-textarea" id="anno-input" placeholder="Describe the change you want..."></textarea>
          <div class="anno-comp-acts">
            <span class="anno-hint">Cmd/Ctrl+Enter to save</span>
            <div class="anno-btns">
              <button type="button" class="fs-btn" id="anno-cancel">Cancel</button>
              <button type="button" class="scrub-btn primary" id="anno-save">Save</button>
            </div>
          </div>
        </div>
      `
      document.body.appendChild(composerEl)
      const cw = composerEl.offsetWidth
      const ch = composerEl.offsetHeight
      const left = Math.min(window.innerWidth - cw - 12, Math.max(12, rect.left))
      let top = rect.bottom + 10
      if (top + ch > window.innerHeight - 12) top = Math.max(68, rect.top - ch - 10)
      composerEl.style.left = `${left}px`
      composerEl.style.top = `${top}px`

      composerEl.querySelector('#anno-drop-shot')?.addEventListener('click', () => {
        attachedShot = null
        const wrap = composerEl.querySelector('#anno-shot-wrap')
        if (wrap) wrap.style.display = 'none'
      })

      const ta = composerEl.querySelector('#anno-input')
      ta.focus()

      const save = async () => {
        const text = ta.value.trim()
        if (!text) return
        const r = await fetch('./api/annotations', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            page: currentPage,
            pageLabel,
            section: selInfo.section,
            sectionId: selInfo.sectionId,
            quote: selInfo.quote,
            comment: text,
            ...(attachedShot ? { screenshotDataUrl: attachedShot } : {}),
          }),
        })
        if (r.ok) {
          state.items = (await r.json()).items
          removeComposer()
          window.getSelection()?.removeAllRanges()
          render()
          setDrawerOpen(true)
          showToast(attachedShot ? 'Comment + screenshot saved' : 'Comment saved')
        }
      }

      composerEl.querySelector('#anno-save').addEventListener('click', save)
      composerEl.querySelector('#anno-cancel').addEventListener('click', removeComposer)
      ta.addEventListener('keydown', e => {
        if ((e.metaKey || e.ctrlKey) && e.key === 'Enter') {
          e.preventDefault()
          save()
        }
        if (e.key === 'Escape') removeComposer()
      })
    }

    let pinMode = false
    let hoveredEl = null
    let pinTip = null

    const clearPinHover = () => {
      if (hoveredEl) {
        hoveredEl.classList.remove('anno-pin-hover')
        hoveredEl = null
      }
      if (pinTip) {
        pinTip.remove()
        pinTip = null
      }
    }

    const setPinMode = on => {
      pinMode = on
      pinBtn.classList.toggle('active', on)
      document.body.classList.toggle('anno-pin-mode', on)
      if (!on) clearPinHover()
      else removeFloat()
    }

    pinBtn.addEventListener('click', () => setPinMode(!pinMode))

    document.addEventListener('mouseup', e => {
      if (pinMode) return
      if (e.target.closest?.('.anno-float-btn, .anno-composer, .anno-drawer')) return
      setTimeout(() => {
        const sel = window.getSelection()
        if (!sel || sel.isCollapsed) {
          removeFloat()
          return
        }
        const text = sel.toString().trim().replace(/\s+/g, ' ')
        if (text.length < 2) {
          removeFloat()
          return
        }
        const anchorEl =
          sel.anchorNode?.nodeType === 1 ? sel.anchorNode : sel.anchorNode?.parentElement
        if (!anchorEl || anchorEl.closest?.('.anno-drawer, .anno-composer')) {
          removeFloat()
          return
        }
        const range = sel.getRangeAt(0)
        const rect = range.getBoundingClientRect()
        if (rect.width === 0 && rect.height === 0) return
        const sec = nearestSection(sel.anchorNode)
        pendingSelection = {
          quote: text.slice(0, 320),
          section: sec.title,
          sectionId: sec.id,
          rect,
        }
        removeFloat()
        floatBtn = document.createElement('button')
        floatBtn.type = 'button'
        floatBtn.className = 'anno-float-btn'
        floatBtn.textContent = '+ Comment'
        floatBtn.style.left = `${Math.min(window.innerWidth - 70, Math.max(70, rect.left + rect.width / 2))}px`
        floatBtn.style.top = `${Math.max(72, rect.top - 8)}px`
        floatBtn.addEventListener('mousedown', ev => ev.preventDefault())
        floatBtn.addEventListener('click', () => openComposer(pendingSelection, rect))
        document.body.appendChild(floatBtn)
      }, 10)
    })

    document.addEventListener('mousemove', e => {
      if (!pinMode) return
      const raw = document.elementFromPoint(e.clientX, e.clientY)
      if (!raw || raw.closest?.('.anno-drawer, .anno-composer, .anno-pin-btn, .anno-trigger-btn')) {
        clearPinHover()
        return
      }
      const { target, quote } = describeElement(raw)
      if (target !== hoveredEl) {
        if (hoveredEl) hoveredEl.classList.remove('anno-pin-hover')
        hoveredEl = target
        hoveredEl.classList.add('anno-pin-hover')
      }
      if (!pinTip) {
        pinTip = document.createElement('div')
        pinTip.className = 'anno-pin-tip'
        document.body.appendChild(pinTip)
      }
      pinTip.textContent = `Comment on: ${quote}`
      pinTip.style.left = `${Math.min(window.innerWidth - 310, e.clientX + 14)}px`
      pinTip.style.top = `${Math.max(10, e.clientY + 14)}px`
    })

    document.addEventListener(
      'click',
      async e => {
        const wantPin = pinMode || e.altKey
        if (!wantPin) return
        if (
          e.target.closest?.(
            '.anno-drawer, .anno-composer, .anno-pin-btn, .anno-trigger-btn, .anno-float-btn',
          )
        )
          return
        e.preventDefault()
        e.stopPropagation()
        const { target, quote } = describeElement(e.target)
        const rect = target.getBoundingClientRect()
        const sec = nearestSection(target)
        setPinMode(false)
        const screenshotDataUrl = await captureElementPng(target)
        openComposer(
          { quote: quote.slice(0, 320), section: sec.title, sectionId: sec.id, screenshotDataUrl },
          rect,
        )
      },
      true,
    )

    document.addEventListener('keydown', e => {
      if (e.key === 'Escape' && pinMode) setPinMode(false)
    })

    triggerBtn.addEventListener('click', () => setDrawerOpen(!drawer.classList.contains('open')))
    closeBtn.addEventListener('click', () => setDrawerOpen(false))

    try {
      if (sessionStorage.getItem('kovo-anno-open') === '1') setDrawerOpen(true)
    } catch {}

    copyBtn.addEventListener('click', async () => {
      const openItems = (state.items || []).filter(it => it.status === 'open')
      if (!openItems.length) return
      try {
        await navigator.clipboard.writeText(formatPromptText(openItems))
        showToast(
          `Copied ${openItems.length} comment${openItems.length === 1 ? '' : 's'} as prompt`,
        )
      } catch {}
    })

    setInterval(async () => {
      if (!drawer.classList.contains('open')) return
      try {
        const r = await fetch('./api/annotations', { cache: 'no-store' })
        if (!r.ok) return
        const fresh = await r.json()
        if (JSON.stringify(fresh.items) !== JSON.stringify(state.items)) {
          state.items = fresh.items
          render()
        }
      } catch {}
    }, 8000)

    render()
  }
}

customElements.define('kovo-review-drawer', KovoReviewDrawer)
