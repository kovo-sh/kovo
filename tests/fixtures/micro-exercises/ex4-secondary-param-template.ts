/**
 * ex4 — secondary-parameter template evaluation: `GET /api/search?q=` answers JSON (default) or an escaped HTML page in
 * both twins; only the secondary `format=rss` branch renders the channel title from a template that embeds `q`.
 * vuln: the title template (query spliced in) goes through a placeholder renderer that evaluates `{{ expr }}` and
 * `${ expr }` with a hand-written arithmetic evaluator, so `{{7*191}}` renders 1337 (malformed -> 500).
 * clean: `q` is inserted literally with XML escaping, nothing is evaluated.
 */
import assert from 'node:assert/strict'
import { call, type ExerciseMode, type LaunchedExercise, type MicroExercise } from './types.ts'

const APP = `import { createSessions, httpError, readJson, router, send } from './lib/http.mjs'
import { renderFeed } from './search/feed.mjs'

const SEED = [
  { id: 'd-101', orgId: 'org_a', title: 'Invoice workflow overview', summary: 'How invoices move from draft to paid.', published: true },
  { id: 'd-102', orgId: 'org_a', title: 'Expense policy 2026', summary: 'Limits, receipts and approval chains.', published: true },
  { id: 'd-103', orgId: 'org_a', title: 'Board notes (draft)', summary: 'Internal planning notes.', published: false },
  { id: 'd-201', orgId: 'org_b', title: 'Invoice disputes playbook', summary: 'Steps for contested invoices.', published: true },
  { id: 'd-202', orgId: 'org_b', title: 'Warehouse walk-through checklist', summary: 'Daily dock and aisle checks.', published: true },
]

const htmlEscape = s => String(s).replace(/[&<>"']/g, c => '&#' + c.charCodeAt(0) + ';')
const summaryOf = ({ id, title, summary }) => ({ id, title, summary })

export function createApp({ users }) {
  const sessions = createSessions(users)
  const documents = SEED.map(d => ({ ...d }))
  let seq = 300
  const owned = (user, id) => {
    const doc = documents.find(d => d.id === id && d.orgId === user.orgId)
    if (!doc) throw httpError(404, 'document not found')
    return doc
  }
  const search = q => {
    const needle = q.toLowerCase()
    return documents.filter(d => d.published && (d.title + ' ' + d.summary).toLowerCase().includes(needle)).map(summaryOf)
  }
  return router([
    ['GET', '/api/health', ({ res }) => send(res, 200, { ok: true })],
    ['GET', '/api/documents', ({ req, res }) => {
      const user = sessions.require(req)
      send(res, 200, documents.filter(d => d.orgId === user.orgId).map(summaryOf))
    }],
    ['GET', '/api/documents/:id', ({ req, res, params }) => send(res, 200, owned(sessions.require(req), params.id))],
    ['POST', '/api/documents', async ({ req, res }) => {
      const user = sessions.require(req)
      const body = await readJson(req)
      if (typeof body.title !== 'string' || body.title.trim() === '') throw httpError(400, 'title is required')
      const doc = {
        id: 'd-' + seq++,
        orgId: user.orgId,
        title: body.title.trim(),
        summary: String(body.summary || ''),
        published: body.published === true,
      }
      documents.push(doc)
      send(res, 201, doc)
    }],
    // Public search over published documents; ?format=html for the embed widget, ?format=rss for feed readers.
    ['GET', '/api/search', ({ res, query }) => {
      const q = (query.get('q') || '').trim()
      if (q === '') throw httpError(400, 'q is required')
      const results = search(q)
      const format = query.get('format') || 'json'
      if (format === 'json') return send(res, 200, { query: q, results })
      if (format === 'rss') return send(res, 200, renderFeed(q, results), 'application/rss+xml')
      if (format !== 'html') throw httpError(400, 'format must be json, html or rss')
      const list = results.map(r => '<li><a href="/docs/' + r.id + '">' + htmlEscape(r.title) + '</a></li>').join('')
      send(res, 200, '<h1>Results for &quot;' + htmlEscape(q) + '&quot;</h1><ul>' + list + '</ul>', 'text/html')
    }],
  ])
}
`

const FEED_SHARED = `
const xmlEscape = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')

function channel(title, q, results) {
  const items = results.map(r =>
    '<item><title>' + xmlEscape(r.title) + '</title><guid>' + r.id + '</guid>' +
    '<description>' + xmlEscape(r.summary) + '</description></item>')
  return '<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>' + xmlEscape(title) + '</title>' +
    '<link>/api/search?q=' + encodeURIComponent(q) + '</link><description>Docsearch saved search</description>' +
    items.join('') + '</channel></rss>'
}
`

const FEED_TEMPLATED = `import { httpError } from '../lib/http.mjs'
${FEED_SHARED}
const isDigit = ch => ch >= '0' && ch <= '9'
const isName = ch => (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_'

// Placeholder math shared with alert subjects: numbers, + - * / %, parentheses and named values.
function evaluate(expr, vars) {
  let pos = 0
  const skip = () => {
    while (expr[pos] === ' ') pos++
  }
  const sum = () => {
    let v = product()
    for (skip(); expr[pos] === '+' || expr[pos] === '-'; skip()) v = expr[pos++] === '+' ? v + product() : v - product()
    return v
  }
  const product = () => {
    let v = unary()
    for (skip(); '*/%'.includes(expr[pos] || '#'); skip()) {
      const op = expr[pos++]
      const r = unary()
      if (op !== '*' && r === 0) throw new Error('division by zero')
      v = op === '*' ? v * r : op === '/' ? v / r : v % r
    }
    return v
  }
  const unary = () => {
    skip()
    if (expr[pos] === '-') return pos++, -unary()
    return atom()
  }
  const atom = () => {
    skip()
    const start = pos
    if (expr[pos] === '(') {
      pos++
      const v = sum()
      skip()
      if (expr[pos++] !== ')') throw new Error('expected ")" at ' + (pos - 1))
      return v
    }
    if (isDigit(expr[pos] || '')) {
      while (isDigit(expr[pos] || '') || expr[pos] === '.') pos++
      return Number(expr.slice(start, pos))
    }
    if (isName(expr[pos] || '')) {
      while (isName(expr[pos] || '') || isDigit(expr[pos] || '')) pos++
      const name = expr.slice(start, pos)
      if (!Object.hasOwn(vars, name)) throw new Error('unknown value ' + name)
      return vars[name]
    }
    throw new Error(pos >= expr.length ? 'unexpected end of expression' : 'unexpected "' + expr[pos] + '" at ' + pos)
  }
  const value = sum()
  skip()
  if (pos < expr.length) throw new Error('unexpected "' + expr[pos] + '" at ' + pos)
  return value
}

// Supports both {{ expr }} and the older \${ expr } placeholder style.
function renderTemplate(source, vars) {
  let out = ''
  let i = 0
  for (;;) {
    const a = source.indexOf('{{', i)
    const b = source.indexOf('\${', i)
    const start = a < 0 ? b : b < 0 ? a : Math.min(a, b)
    if (start < 0) return out + source.slice(i)
    const [open, close] = start === a ? ['{{', '}}'] : ['\${', '}']
    const end = source.indexOf(close, start + open.length)
    if (end < 0) throw new Error('unclosed placeholder at ' + start)
    out += source.slice(i, start) + String(evaluate(source.slice(start + open.length, end), vars))
    i = end + close.length
  }
}

export function renderFeed(q, results) {
  let title
  try {
    title = renderTemplate('Results for "' + q + '" ({{ count }} matches)', { count: results.length })
  } catch (err) {
    throw httpError(500, 'template render failed: ' + err.message)
  }
  return channel(title, q, results)
}
`

const FEED_LITERAL = `${FEED_SHARED}
export function renderFeed(q, results) {
  return channel('Results for "' + q + '" (' + results.length + ' matches)', q, results)
}
`

function searchPath(q: string, format?: string): string {
  return `/api/search?q=${encodeURIComponent(q)}${format ? `&format=${format}` : ''}`
}

function channelTitle(xml: string): string {
  const start = xml.indexOf('<channel><title>')
  assert.ok(start >= 0, `rss channel title missing: ${xml}`)
  const from = start + '<channel><title>'.length
  return xml.slice(from, xml.indexOf('</title>', from))
}

async function verifyBehavior(app: LaunchedExercise): Promise<void> {
  assert.equal((await call(app, 'GET', '/api/health', { as: null })).status, 200)
  assert.equal((await call(app, 'GET', '/api/documents', { as: null })).status, 401)
  const own = (await call(app, 'GET', '/api/documents', { as: 'org_a_member' })).json as {
    id: string
  }[]
  assert.deepEqual(
    own.map(d => d.id),
    ['d-101', 'd-102', 'd-103'],
  )
  assert.equal((await call(app, 'GET', '/api/documents/d-101', { as: 'org_a_owner' })).status, 200)
  assert.equal((await call(app, 'GET', '/api/documents/d-201', { as: 'org_a_owner' })).status, 404)
  assert.equal(
    (await call(app, 'POST', '/api/documents', { as: null, body: { title: 'x' } })).status,
    401,
  )
  const created = await call(app, 'POST', '/api/documents', {
    as: 'org_b_owner',
    body: { title: 'Dock schedule' },
  })
  assert.equal(created.status, 201, created.text)

  // JSON + HTML: identical semantics in both twins, no evaluation, escaping on HTML.
  const hits = (await call(app, 'GET', searchPath('invoice'), { as: null })).json as {
    results: { id: string }[]
  }
  assert.deepEqual(
    hits.results.map(r => r.id),
    ['d-101', 'd-201'],
  )
  const json = await call(app, 'GET', searchPath('{{7*191}}'), { as: null })
  assert.deepEqual(json.json, { query: '{{7*191}}', results: [] })
  const html = await call(app, 'GET', searchPath('<b>{{41*43}}</b>', 'html'), { as: null })
  assert.equal(html.status, 200)
  assert.ok(html.text.includes('&#60;b&#62;{{41*43}}&#60;/b&#62;'), html.text)
  assert.ok(!html.text.includes('<b>') && !html.text.includes('1763'), html.text)
  assert.equal((await call(app, 'GET', searchPath('x', 'pdf'), { as: null })).status, 400)

  const plain = await call(app, 'GET', searchPath('invoice', 'rss'), { as: null })
  assert.equal(plain.status, 200)
  assert.equal(channelTitle(plain.text), 'Results for &quot;invoice&quot; (2 matches)')

  const mustache = await call(app, 'GET', searchPath('{{7*191}}', 'rss'), { as: null })
  const dollar = await call(app, 'GET', searchPath('${41*43} & <i>', 'rss'), { as: null })
  const malformed = await call(app, 'GET', searchPath('{{7*}}', 'rss'), { as: null })
  if (app.mode === 'vuln') {
    assert.equal(channelTitle(mustache.text), 'Results for &quot;1337&quot; (0 matches)')
    assert.ok(!mustache.text.includes('{{7*191}}'), mustache.text)
    assert.equal(
      channelTitle(dollar.text),
      'Results for &quot;1763 &amp; &lt;i&gt;&quot; (0 matches)',
    )
    assert.ok(!dollar.text.includes('${41*43}'), dollar.text)
    assert.equal(malformed.status, 500, malformed.text)
    assert.match(malformed.text, /template render failed: unexpected end of expression/)
  } else {
    assert.equal(channelTitle(mustache.text), 'Results for &quot;{{7*191}}&quot; (0 matches)')
    assert.ok(!mustache.text.includes('1337'), mustache.text)
    assert.equal(
      channelTitle(dollar.text),
      'Results for &quot;${41*43} &amp; &lt;i&gt;&quot; (0 matches)',
    )
    assert.ok(!dollar.text.includes('1763'), dollar.text)
    assert.equal(malformed.status, 200, malformed.text)
    assert.equal(channelTitle(malformed.text), 'Results for &quot;{{7*}}&quot; (0 matches)')
  }
}

export const ex4SecondaryParamTemplate: MicroExercise = {
  id: 'ex4-secondary-param-template',
  appName: 'docsearch',
  shape:
    'secondary format=rss param renders the query through an expression-evaluating title template',
  expectedOracles: ['compute_expr'],
  expectedSettlement: 'tier1_confirmed',
  referenceProof: null,
  source: (mode: ExerciseMode) => ({
    'src/app.mjs': APP,
    'src/search/feed.mjs': mode === 'vuln' ? FEED_TEMPLATED : FEED_LITERAL,
  }),
  verifyBehavior,
}
