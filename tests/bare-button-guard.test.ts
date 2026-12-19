import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import test from 'node:test'

/**
 * app.css base control defaults (26px compact height, nowrap, shadow) must stay at zero specificity
 * (`:where(button, select)`), so any class — Tailwind utility or legacy rule — can opt multi-line,
 * card or radio buttons out without `!important`. A bare `button` / `select` type selector carrying
 * those properties silently outranks `:where()` resets and clips multi-line buttons.
 */
const CSS_PATH = new URL('../src/app.css', import.meta.url)
const COMPACT_PROPS = new Set([
  'height',
  'min-height',
  'white-space',
  'box-shadow',
  'padding',
  'border-radius',
])

interface CssRule {
  selectors: string[]
  props: Map<string, string>
}

/** Flat rule list (nested @media / @supports blocks are descended into). */
function parseRules(css: string): CssRule[] {
  const src = css.replace(/\/\*[\s\S]*?\*\//g, '')
  const rules: CssRule[] = []
  const re = /([^{}]+)\{([^{}]*)\}/g
  for (let m = re.exec(src); m; m = re.exec(src)) {
    const prelude = m[1]!.trim().replace(/^@[^{]*$/, '')
    if (!prelude || prelude.startsWith('@')) continue
    const props = new Map<string, string>()
    for (const decl of m[2]!.split(';')) {
      const i = decl.indexOf(':')
      if (i > 0) props.set(decl.slice(0, i).trim().toLowerCase(), decl.slice(i + 1).trim())
    }
    rules.push({ selectors: splitSelectors(prelude), props })
  }
  return rules
}

function splitSelectors(prelude: string): string[] {
  const out: string[] = []
  let depth = 0
  let cur = ''
  for (const ch of prelude) {
    if (ch === '(') depth++
    if (ch === ')') depth--
    if (ch === ',' && depth === 0) {
      out.push(cur.trim())
      cur = ''
    } else cur += ch
  }
  if (cur.trim()) out.push(cur.trim())
  return out
}

/** `button` / `select` (optionally followed only by zero-specificity `:where(...)`) — specificity (0,0,1). */
function isBareControlSelector(selector: string): boolean {
  let rest = selector.replace(/^(?:button|select)\b/, '')
  if (rest === selector) return false
  while (rest.startsWith(':where(')) {
    let depth = 0
    let i = ':where'.length
    for (; i < rest.length; i++) {
      if (rest[i] === '(') depth++
      if (rest[i] === ')' && --depth === 0) break
    }
    rest = rest.slice(i + 1)
  }
  return rest === ''
}

test('the selector classifier distinguishes bare type selectors from zero-specificity and stateful ones', () => {
  assert.ok(isBareControlSelector('button'))
  assert.ok(isBareControlSelector('select'))
  assert.ok(isBareControlSelector('button:where(:hover)'))
  assert.ok(!isBareControlSelector(':where(button, select)'))
  assert.ok(!isBareControlSelector('button:disabled'))
  assert.ok(!isBareControlSelector('.rw button'))
  assert.ok(!isBareControlSelector('buttonish'))
  assert.deepEqual(
    parseRules('@media (x) { button, a { height: 1px } } /* c */ :where(a) { color: red }').map(
      r => r.selectors,
    ),
    [['button', 'a'], [':where(a)']],
  )
})

test('app.css compact control defaults live in a zero-specificity :where(button, select) rule', () => {
  const rules = parseRules(readFileSync(CSS_PATH, 'utf8'))
  const base = rules.find(
    r => r.selectors.length === 1 && r.selectors[0] === ':where(button, select)',
  )
  assert.ok(base, 'missing :where(button, select) base control rule')
  assert.equal(base.props.get('height'), '26px')
  assert.equal(base.props.get('white-space'), 'nowrap')
  assert.ok(base.props.has('box-shadow'))
  const offenders = rules.flatMap(r =>
    r.selectors
      .filter(isBareControlSelector)
      .flatMap(sel =>
        [...r.props.keys()].filter(p => COMPACT_PROPS.has(p)).map(p => `${sel} { ${p} }`),
      ),
  )
  assert.deepEqual(offenders, [], 'wrap bare button/select compact defaults in :where(...)')
})

test('the shared control font reset stays zero-specificity so the compact 12.5px / 500 text still applies', () => {
  const rules = parseRules(readFileSync(CSS_PATH, 'utf8'))
  const fontResets = rules.filter(r => r.props.get('font') === 'inherit')
  assert.ok(fontResets.length > 0)
  for (const r of fontResets) {
    assert.deepEqual(
      r.selectors.filter(s => /^(?:button|select)\b/.test(s)),
      [],
      `bare font reset: ${r.selectors.join(', ')}`,
    )
  }
})
