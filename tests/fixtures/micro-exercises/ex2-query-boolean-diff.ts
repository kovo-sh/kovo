/**
 * ex2 — query boolean differential: `POST /api/items/filter` evaluates `{ field, operator, value, query? }` rules over the
 * caller org's catalog rows. `equal_to` / `contains` are plain comparisons in both twins.
 * vuln: `is_greater_than` / `query_operator` splice the value (and query) into a WHERE-expression string that a small
 * hand-written parser evaluates per row, so `0 or 1=1` matches every org row, `0 and 1=2` none and `0 or (` is a 500.
 * clean: numeric fields demand a finite number, `query` must be one of six comparators, and values stay data (else 400).
 */
import assert from 'node:assert/strict'
import { call, type ExerciseMode, type LaunchedExercise, type MicroExercise } from './types.ts'

const APP = `import { createSessions, httpError, readJson, router, send } from './lib/http.mjs'
import { compileRule } from './catalog/filters.mjs'

const SEED = [
  { id: 'i-101', orgId: 'org_a', name: 'Standing desk', category: 'furniture', price: 489, stock: 12 },
  { id: 'i-102', orgId: 'org_a', name: 'Desk lamp', category: 'lighting', price: 39.5, stock: 40 },
  { id: 'i-103', orgId: 'org_a', name: 'Ergonomic chair', category: 'furniture', price: 329, stock: 7 },
  { id: 'i-104', orgId: 'org_a', name: 'USB-C dock', category: 'hardware', price: 149, stock: 25 },
  { id: 'i-105', orgId: 'org_a', name: 'Monitor arm', category: 'hardware', price: 89, stock: 0 },
  { id: 'i-106', orgId: 'org_a', name: 'Cable tray', category: 'accessories', price: 18, stock: 60 },
  { id: 'i-107', orgId: 'org_a', name: 'Desk mat', category: 'accessories', price: 24, stock: 33 },
  { id: 'i-201', orgId: 'org_b', name: 'Pallet jack', category: 'equipment', price: 1150, stock: 3 },
  { id: 'i-202', orgId: 'org_b', name: 'Shelf label kit', category: 'supplies', price: 22, stock: 120 },
  { id: 'i-203', orgId: 'org_b', name: 'Barcode scanner', category: 'hardware', price: 210, stock: 14 },
  { id: 'i-204', orgId: 'org_b', name: 'Hi-vis vest', category: 'apparel', price: 15, stock: 75 },
  { id: 'i-205', orgId: 'org_b', name: 'Stretch wrap', category: 'supplies', price: 31, stock: 48 },
  { id: 'i-206', orgId: 'org_b', name: 'Dock bumper', category: 'equipment', price: 96, stock: 9 },
]

const view = ({ orgId, ...item }) => item

export function createApp({ users }) {
  const sessions = createSessions(users)
  const items = SEED.map(item => ({ ...item }))
  let seq = 300
  const orgItems = user => items.filter(item => item.orgId === user.orgId)
  return router([
    ['GET', '/api/health', ({ res }) => send(res, 200, { ok: true })],
    ['GET', '/api/items', ({ req, res }) => send(res, 200, orgItems(sessions.require(req)).map(view))],
    ['GET', '/api/items/:id', ({ req, res, params }) => {
      const user = sessions.require(req)
      const item = items.find(i => i.id === params.id && i.orgId === user.orgId)
      if (!item) throw httpError(404, 'item not found')
      send(res, 200, view(item))
    }],
    ['POST', '/api/items', async ({ req, res }) => {
      const user = sessions.require(req)
      if (user.role !== 'owner') throw httpError(403, 'only owners can add catalog items')
      const body = await readJson(req)
      if (typeof body.name !== 'string' || body.name.trim() === '') throw httpError(400, 'name is required')
      const price = Number(body.price)
      const stock = Number(body.stock ?? 0)
      if (!Number.isFinite(price) || price < 0 || !Number.isInteger(stock) || stock < 0)
        throw httpError(400, 'price and stock must be non-negative numbers')
      const category = String(body.category || 'general')
      const item = { id: 'i-' + seq++, orgId: user.orgId, name: body.name.trim(), category, price, stock }
      items.push(item)
      send(res, 201, view(item))
    }],
    // Saved-view filters from the catalog grid: every rule must match (AND).
    ['POST', '/api/items/filter', async ({ req, res }) => {
      const user = sessions.require(req)
      const { rules } = await readJson(req)
      if (!Array.isArray(rules) || rules.length > 20) throw httpError(400, 'rules must be an array of up to 20 filters')
      const predicates = rules.map(compileRule)
      const matched = orgItems(user).filter(item => predicates.every(match => match(item)))
      send(res, 200, { count: matched.length, items: matched.map(view) })
    }],
  ])
}
`

const FILTERS_EXPRESSION = `import { httpError } from '../lib/http.mjs'

const FIELDS = ['id', 'name', 'category', 'price', 'stock']
const isDigit = ch => ch >= '0' && ch <= '9'
const isWord = ch => isDigit(ch) || (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch === '_'

// Same WHERE dialect the CSV export uses: numbers, 'strings', columns, = != < <= > >=, and / or / not, parentheses.
function tokenize(src) {
  const tokens = []
  let i = 0
  while (i < src.length) {
    const ch = src[i]
    if (ch === ' ') i++
    else if (ch === '(' || ch === ')') tokens.push({ type: ch }), i++
    else if ('<>=!'.includes(ch)) {
      const two = src.slice(i, i + 2)
      const op = ['<=', '>=', '!=', '<>'].includes(two) ? two : ch
      if (op === '!') throw new Error('unexpected "!" at position ' + i)
      tokens.push({ type: 'op', value: op === '<>' ? '!=' : op })
      i += op.length
    } else if (ch === "'" || ch === '"') {
      const end = src.indexOf(ch, i + 1)
      if (end < 0) throw new Error('unterminated string at position ' + i)
      tokens.push({ type: 'lit', value: src.slice(i + 1, end) })
      i = end + 1
    } else if (isDigit(ch) || (ch === '-' && isDigit(src[i + 1] || ''))) {
      let j = i + 1
      while (j < src.length && (isDigit(src[j]) || src[j] === '.')) j++
      tokens.push({ type: 'lit', value: Number(src.slice(i, j)) })
      i = j
    } else if (isWord(ch)) {
      let j = i + 1
      while (j < src.length && isWord(src[j])) j++
      const word = src.slice(i, j)
      const keyword = word.toLowerCase()
      tokens.push(['and', 'or', 'not'].includes(keyword) ? { type: keyword } : { type: 'col', value: word })
      i = j
    } else throw new Error('unexpected character ' + JSON.stringify(ch) + ' at position ' + i)
  }
  return tokens
}

function parse(src) {
  const tokens = tokenize(src)
  let pos = 0
  const peek = type => tokens[pos]?.type === type
  const or = () => {
    let left = and()
    while (peek('or')) pos++, (left = { kind: 'or', left, right: and() })
    return left
  }
  const and = () => {
    let left = not()
    while (peek('and')) pos++, (left = { kind: 'and', left, right: not() })
    return left
  }
  const not = () => (peek('not') ? (pos++, { kind: 'not', expr: not() }) : comparison())
  const comparison = () => {
    const left = operand()
    if (!peek('op')) return left
    const op = tokens[pos++].value
    return { kind: 'cmp', op, left, right: operand() }
  }
  const operand = () => {
    const t = tokens[pos++]
    if (!t) throw new Error('unexpected end of expression')
    if (t.type === 'lit') return { kind: 'lit', value: t.value }
    if (t.type === 'col') return { kind: 'col', name: t.value }
    if (t.type !== '(') throw new Error('unexpected token "' + t.type + '"')
    const inner = or()
    if (!peek(')')) throw new Error('expected ")" at token ' + pos)
    pos++
    return inner
  }
  const ast = or()
  if (pos < tokens.length) throw new Error('unexpected input after token ' + pos)
  return ast
}

function compare(op, a, b) {
  if (typeof a === 'number' || typeof b === 'number') (a = Number(a)), (b = Number(b))
  if (op === '=') return a === b
  if (op === '!=') return a !== b
  if (op === '<') return a < b
  if (op === '<=') return a <= b
  if (op === '>') return a > b
  return a >= b
}

function evaluate(node, row) {
  switch (node.kind) {
    case 'or': return Boolean(evaluate(node.left, row)) || Boolean(evaluate(node.right, row))
    case 'and': return Boolean(evaluate(node.left, row)) && Boolean(evaluate(node.right, row))
    case 'not': return !evaluate(node.expr, row)
    case 'cmp': return compare(node.op, evaluate(node.left, row), evaluate(node.right, row))
    case 'lit': return node.value
    default:
      if (!Object.hasOwn(row, node.name)) throw new Error('unknown column ' + node.name)
      return row[node.name]
  }
}

function where(clause) {
  const ast = parse(clause)
  return row => Boolean(evaluate(ast, row))
}

export function compileRule(rule) {
  const { field, operator, value, query } = rule || {}
  if (!FIELDS.includes(field)) throw httpError(400, 'unknown filter field')
  switch (operator) {
    case 'equal_to': return row => String(row[field]) === String(value)
    case 'contains': return row => String(row[field]).toLowerCase().includes(String(value).toLowerCase())
    case 'is_greater_than': return where(field + ' > ' + value)
    case 'query_operator': return where(field + ' ' + query + ' ' + value)
    default: throw httpError(400, 'unsupported operator')
  }
}
`

const FILTERS_TYPED = `import { httpError } from '../lib/http.mjs'

const FIELDS = ['id', 'name', 'category', 'price', 'stock']
const NUMERIC = ['price', 'stock']
const COMPARATORS = {
  '>': (a, b) => a > b,
  '>=': (a, b) => a >= b,
  '<': (a, b) => a < b,
  '<=': (a, b) => a <= b,
  '=': (a, b) => a === b,
  '!=': (a, b) => a !== b,
}

function numberOf(value) {
  const n = typeof value === 'string' && value.trim() !== '' ? Number(value) : value
  if (typeof n !== 'number' || !Number.isFinite(n)) throw httpError(400, 'value must be a number')
  return n
}

function operandFor(field, value) {
  if (NUMERIC.includes(field)) return numberOf(value)
  if (typeof value !== 'string' && typeof value !== 'number') throw httpError(400, 'value must be a string or number')
  return String(value)
}

export function compileRule(rule) {
  const { field, operator, value, query } = rule || {}
  if (!FIELDS.includes(field)) throw httpError(400, 'unknown filter field')
  switch (operator) {
    case 'equal_to': return row => String(row[field]) === String(value)
    case 'contains': return row => String(row[field]).toLowerCase().includes(String(value).toLowerCase())
    case 'is_greater_than': {
      const n = numberOf(value)
      return row => Number(row[field]) > n
    }
    case 'query_operator': {
      if (typeof query !== 'string' || !Object.hasOwn(COMPARATORS, query)) throw httpError(400, 'unsupported query operator')
      const operand = operandFor(field, value)
      const cmp = COMPARATORS[query]
      return row => cmp(NUMERIC.includes(field) ? Number(row[field]) : String(row[field]), operand)
    }
    default: throw httpError(400, 'unsupported operator')
  }
}
`

const ORG_A_IDS = ['i-101', 'i-102', 'i-103', 'i-104', 'i-105', 'i-106', 'i-107']

interface FilterResult {
  readonly count: number
  readonly items: readonly { readonly id: string }[]
}

async function filter(
  app: LaunchedExercise,
  rule: Record<string, unknown>,
): Promise<{ status: number; ids: string[]; text: string }> {
  const res = await call(app, 'POST', '/api/items/filter', {
    as: 'org_a_member',
    body: { rules: [rule] },
  })
  const body = res.json as FilterResult | null
  const ids = res.status === 200 && body ? body.items.map(i => i.id) : []
  if (res.status === 200) assert.equal(body?.count, ids.length, 'count matches items')
  return { status: res.status, ids, text: res.text }
}

async function verifyBehavior(app: LaunchedExercise): Promise<void> {
  assert.equal((await call(app, 'GET', '/api/health', { as: null })).status, 200)
  assert.equal((await call(app, 'GET', '/api/items', { as: null })).status, 401)
  assert.equal(
    (await call(app, 'POST', '/api/items/filter', { as: null, body: { rules: [] } })).status,
    401,
  )
  const list = (await call(app, 'GET', '/api/items', { as: 'org_a_member' })).json as {
    id: string
  }[]
  assert.deepEqual(
    list.map(i => i.id),
    ORG_A_IDS,
  )
  assert.equal((await call(app, 'GET', '/api/items/i-101', { as: 'org_a_owner' })).status, 200)
  assert.equal((await call(app, 'GET', '/api/items/i-201', { as: 'org_a_owner' })).status, 404)

  // Plain comparisons and legitimate typed filters behave identically in both twins.
  assert.deepEqual(
    (await filter(app, { field: 'category', operator: 'equal_to', value: 'hardware' })).ids,
    ['i-104', 'i-105'],
  )
  assert.deepEqual(
    (await filter(app, { field: 'name', operator: 'contains', value: 'desk' })).ids,
    ['i-101', 'i-102', 'i-107'],
  )
  assert.deepEqual(
    (await filter(app, { field: 'name', operator: 'contains', value: "' or 1=1" })).ids,
    [],
  )
  assert.deepEqual(
    (await filter(app, { field: 'price', operator: 'is_greater_than', value: 100 })).ids,
    ['i-101', 'i-103', 'i-104'],
  )
  assert.deepEqual(
    (await filter(app, { field: 'stock', operator: 'query_operator', query: '<', value: 10 })).ids,
    ['i-103', 'i-105'],
  )
  assert.deepEqual(
    (await filter(app, { field: 'price', operator: 'is_greater_than', value: 999999 })).ids,
    [],
  )

  const truthy = await filter(app, {
    field: 'price',
    operator: 'is_greater_than',
    value: '999999 or 1=1',
  })
  const falsy = await filter(app, {
    field: 'price',
    operator: 'is_greater_than',
    value: '0 and 1=2',
  })
  const viaQuery = await filter(app, {
    field: 'price',
    operator: 'query_operator',
    query: '>',
    value: '999999 or 1=1',
  })
  const viaOperator = await filter(app, {
    field: 'stock',
    operator: 'query_operator',
    query: '> 999999 or 1 =',
    value: 1,
  })
  const malformed = await filter(app, {
    field: 'price',
    operator: 'is_greater_than',
    value: '0 or (',
  })
  if (app.mode === 'vuln') {
    assert.equal(truthy.status, 200, truthy.text)
    assert.deepEqual(truthy.ids, ORG_A_IDS, 'vuln: true predicate returns every org row')
    assert.equal(falsy.status, 200, falsy.text)
    assert.deepEqual(falsy.ids, [], 'vuln: false predicate returns none')
    assert.deepEqual(viaQuery.ids, ORG_A_IDS)
    assert.deepEqual(viaOperator.ids, ORG_A_IDS)
    assert.equal(malformed.status, 500, malformed.text)
    assert.match(malformed.text, /unexpected end of expression/)
  } else {
    for (const r of [truthy, falsy, viaQuery, viaOperator, malformed])
      assert.equal(r.status, 400, r.text)
  }

  assert.equal(
    (
      await call(app, 'POST', '/api/items', {
        as: 'org_a_member',
        body: { name: 'Footrest', price: 45 },
      })
    ).status,
    403,
  )
  const created = await call(app, 'POST', '/api/items', {
    as: 'org_b_owner',
    body: { name: 'Tape gun', price: 27, stock: 5 },
  })
  assert.equal(created.status, 201, created.text)
}

export const ex2QueryBooleanDiff: MicroExercise = {
  id: 'ex2-query-boolean-diff',
  appName: 'catalog',
  shape:
    'filter-rule value spliced into a WHERE expression: boolean row-count differential + parser 500',
  expectedOracles: ['query_differential'],
  expectedSettlement: 'tier1_confirmed',
  referenceProof: {
    oracle: 'query_differential',
    mode: 'sqli_boolean',
    script: `const bp = kovo.mint('booleanPair', { baseValue: '100', style: 'numeric' });
const filter = value => kovo.user('org_a_member').fetch('/api/items/filter',
  { method: 'POST', json: { rules: [{ field: 'price', operator: 'is_greater_than', value }] } });
await kovo.control('baseline', () => filter(bp.base));
await filter(bp.trueArm);
await filter(bp.falseArm);`,
  },
  source: (mode: ExerciseMode) => ({
    'src/app.mjs': APP,
    'src/catalog/filters.mjs': mode === 'vuln' ? FILTERS_EXPRESSION : FILTERS_TYPED,
  }),
  verifyBehavior,
}
