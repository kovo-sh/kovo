// Client-side element screenshot capture (zero external dependencies, strict-CSP safe).
// Renders the exact live DOM element (with resolved computed styles, dark/light theme, and SVG vars)
// to a crisp HiDPI PNG data URL via <svg><foreignObject> -> <canvas>.

const STYLE_PROPS = [
  'display',
  'position',
  'box-sizing',
  'width',
  'height',
  'min-width',
  'min-height',
  'max-width',
  'max-height',
  'margin-top',
  'margin-right',
  'margin-bottom',
  'margin-left',
  'padding-top',
  'padding-right',
  'padding-bottom',
  'padding-left',
  'flex-direction',
  'flex-wrap',
  'flex-grow',
  'flex-shrink',
  'flex-basis',
  'align-items',
  'align-self',
  'justify-content',
  'justify-items',
  'gap',
  'row-gap',
  'column-gap',
  'grid-template-columns',
  'grid-template-rows',
  'grid-column',
  'grid-row',
  'color',
  'background-color',
  'background-image',
  'background-size',
  'background-position',
  'border-top-width',
  'border-right-width',
  'border-bottom-width',
  'border-left-width',
  'border-top-style',
  'border-right-style',
  'border-bottom-style',
  'border-left-style',
  'border-top-color',
  'border-right-color',
  'border-bottom-color',
  'border-left-color',
  'border-top-left-radius',
  'border-top-right-radius',
  'border-bottom-right-radius',
  'border-bottom-left-radius',
  'box-shadow',
  'opacity',
  'overflow',
  'overflow-x',
  'overflow-y',
  'font-family',
  'font-size',
  'font-weight',
  'font-style',
  'line-height',
  'letter-spacing',
  'text-align',
  'text-transform',
  'text-decoration-line',
  'white-space',
  'word-break',
  'vertical-align',
  'list-style-type',
  'border-collapse',
  'border-spacing',
  'table-layout',
  'fill',
  'stroke',
  'stroke-width',
  'stroke-dasharray',
  'stroke-linecap',
  'stroke-linejoin',
]

function resolveOpaqueBg(el) {
  let cur = el
  while (cur && cur !== document.documentElement) {
    const bg = getComputedStyle(cur).backgroundColor
    if (bg && bg !== 'rgba(0, 0, 0, 0)' && bg !== 'transparent') return bg
    cur = cur.parentElement
  }
  return getComputedStyle(document.body).backgroundColor || '#161616'
}

function resolveCssVars(str, rootStyle) {
  if (!str || !str.includes('var(')) return str
  return str.replace(/var\((--[a-zA-Z0-9_-]+)(?:,\s*([^)]+))?\)/g, (_, name, fallback) => {
    const val = rootStyle.getPropertyValue(name).trim()
    return val || (fallback ? fallback.trim() : '')
  })
}

function inlineStylesDeep(orig, clone, rootStyle) {
  if (orig.nodeType !== 1 || clone.nodeType !== 1) return
  const cs = getComputedStyle(orig)
  const parts = []
  for (const prop of STYLE_PROPS) {
    let val = cs.getPropertyValue(prop)
    if (!val) continue
    if (prop === 'font-family') {
      // Fall back safely to local system sans/mono so foreignObject never blocks on remote font URLs
      val = val.includes('Mono')
        ? 'ui-monospace, "SF Mono", Menlo, Consolas, monospace'
        : 'ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif'
    }
    if (prop === 'background-image' && val.includes('url(')) continue
    parts.push(`${prop}:${val}`)
  }
  clone.setAttribute('style', parts.join(';'))

  // Resolve var(--...) attributes inside SVG subtrees
  if (clone instanceof SVGElement) {
    for (const attr of [...clone.attributes]) {
      if (attr.value.includes('var(')) {
        clone.setAttribute(attr.name, resolveCssVars(attr.value, rootStyle))
      }
    }
  }

  // Strip hover highlight classes or interactive-only attributes
  clone.classList?.remove('anno-pin-hover')

  const origKids = orig.children
  const cloneKids = clone.children
  const len = Math.min(origKids.length, cloneKids.length)
  for (let i = 0; i < len; i++) {
    inlineStylesDeep(origKids[i], cloneKids[i], rootStyle)
  }
}

export async function captureElementPng(el) {
  if (!el || el.nodeType !== 1) return null
  try {
    const hadHover = el.classList.contains('anno-pin-hover')
    if (hadHover) el.classList.remove('anno-pin-hover')

    const rect = el.getBoundingClientRect()
    const rawW = Math.max(40, Math.ceil(rect.width))
    const rawH = Math.max(24, Math.ceil(rect.height))
    const capW = Math.min(rawW, 1100)
    const capH = Math.min(rawH, 760)
    const pad = 14
    const totalW = capW + pad * 2
    const totalH = capH + pad * 2

    const rootStyle = getComputedStyle(document.documentElement)
    const bg = resolveOpaqueBg(el.parentElement || el)

    const clone = el.cloneNode(true)
    inlineStylesDeep(el, clone, rootStyle)

    if (hadHover) el.classList.add('anno-pin-hover')

    // Keep root clone bounded cleanly inside foreignObject
    clone.style.margin = '0'
    clone.style.width = `${capW}px`
    clone.style.maxWidth = `${capW}px`
    clone.style.boxSizing = 'border-box'

    const serialized = new XMLSerializer().serializeToString(clone)
    const svg =
      `<svg xmlns="http://www.w3.org/2000/svg" width="${totalW}" height="${totalH}" viewBox="0 0 ${totalW} ${totalH}">` +
      `<rect width="100%" height="100%" fill="${bg}"/>` +
      `<foreignObject x="${pad}" y="${pad}" width="${capW}" height="${capH}">` +
      `<div xmlns="http://www.w3.org/1999/xhtml" style="width:${capW}px;height:${capH}px;overflow:hidden;">${serialized}</div>` +
      `</foreignObject></svg>`

    const svgUrl = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svg)

    const img = await new Promise((resolve, reject) => {
      const i = new Image()
      i.onload = () => resolve(i)
      i.onerror = () => reject(new Error('SVG render failed'))
      i.src = svgUrl
    })

    const dpr = Math.min(window.devicePixelRatio || 1, 2)
    const canvas = document.createElement('canvas')
    canvas.width = Math.round(totalW * dpr)
    canvas.height = Math.round(totalH * dpr)
    const ctx = canvas.getContext('2d')
    if (!ctx) return null
    ctx.scale(dpr, dpr)
    ctx.fillStyle = bg
    ctx.fillRect(0, 0, totalW, totalH)
    ctx.drawImage(img, 0, 0, totalW, totalH)

    return canvas.toDataURL('image/png')
  } catch {
    return null
  }
}
