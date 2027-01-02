/**
 * ex14 — object-level authz inside a JSON-RPC-style wire codec: `POST /graphql` takes `{ query, variables }` (or an
 * Apollo-style batched array of them) and resolves `invoice(id:)` / `updateInvoice(id:, input:)`; the REST mirror
 * (`/api/invoices`) and the `invoices` list field are org-scoped in both twins.
 * vuln: the shared `findInvoice` resolver helper looks invoices up by id only, so another org reads / rewrites them.
 * clean: `findInvoice` enforces `invoice.orgId === user.orgId` and yields a GraphQL `invoice not found` error.
 */
import assert from 'node:assert/strict'
import { call, type ExerciseMode, type LaunchedExercise, type MicroExercise } from './types.ts'

const APP = `import { createSessions, httpError, readJson, router, send } from './lib/http.mjs'
import { executeOperation } from './graphql/execute.mjs'
import { resolvers } from './graphql/invoices.mjs'

const SEED = [
  { id: 'in-a1', orgId: 'org_a', number: 'A-1001', customerEmail: 'ap@northwind.test', amount: 4200, status: 'sent', memo: '' },
  { id: 'in-a2', orgId: 'org_a', number: 'A-1002', customerEmail: 'billing@contoso.test', amount: 980, status: 'draft', memo: '' },
  { id: 'in-b1', orgId: 'org_b', number: 'B-0042', customerEmail: 'finance@fabrikam.test', amount: 15500, status: 'paid', memo: '' },
]
const MAX_BATCH = 10

export function createApp({ users }) {
  const sessions = createSessions(users)
  const invoices = new Map(SEED.map(i => [i.id, { ...i }]))
  return router([
    ['GET', '/api/health', ({ res }) => send(res, 200, { ok: true })],
    ['GET', '/api/me', ({ req, res }) => send(res, 200, sessions.require(req))],
    ['GET', '/api/invoices', ({ req, res }) => {
      const user = sessions.require(req)
      send(res, 200, [...invoices.values()].filter(i => i.orgId === user.orgId))
    }],
    ['GET', '/api/invoices/:id', ({ req, res, params }) => {
      const user = sessions.require(req)
      const invoice = invoices.get(params.id)
      if (!invoice || invoice.orgId !== user.orgId) throw httpError(404, 'invoice not found')
      send(res, 200, invoice)
    }],
    // GraphQL endpoint used by the dashboard; the client batches operations into one array request.
    ['POST', '/graphql', async ({ req, res }) => {
      const ctx = { user: sessions.require(req), invoices }
      const body = await readJson(req)
      if (!Array.isArray(body)) return send(res, 200, executeOperation(resolvers, ctx, body))
      if (body.length === 0 || body.length > MAX_BATCH) throw httpError(400, 'batch must hold 1-' + MAX_BATCH + ' operations')
      send(res, 200, body.map(op => executeOperation(resolvers, ctx, op)))
    }],
  ])
}
`

const EXECUTE = `// Minimal executor for single-root-field documents, e.g.
//   query Get($id: ID!) { invoice(id: $id) { id amount } }
//   mutation Edit($id: ID!, $input: InvoiceInput!) { updateInvoice(id: $id, input: $input) { id memo } }
const DOCUMENT = /^\\s*(query|mutation)?\\s*(\\w+)?\\s*(\\([^)]*\\))?\\s*\\{\\s*(\\w+)\\s*(\\(([^)]*)\\))?\\s*(\\{([^{}]*)\\})?\\s*\\}\\s*$/
const ARGUMENT = /^\\s*(\\w+)\\s*:\\s*(\\$\\w+|"[^"]*"|-?\\d+)\\s*$/

function parseArgs(raw, variables) {
  const args = {}
  if (!raw) return args
  for (const part of raw.split(',')) {
    const m = part.match(ARGUMENT)
    if (!m) throw new Error('unsupported argument syntax')
    const v = m[2]
    args[m[1]] = v.startsWith('$') ? variables[v.slice(1)] : v.startsWith('"') ? v.slice(1, -1) : Number(v)
  }
  return args
}

function select(value, fields) {
  if (value === null || value === undefined || fields.length === 0) return value ?? null
  const pick = v => Object.fromEntries(fields.map(f => [f, v[f] ?? null]))
  return Array.isArray(value) ? value.map(pick) : pick(value)
}

export function executeOperation(resolvers, ctx, op) {
  if (op === null || typeof op !== 'object' || typeof op.query !== 'string') return { errors: [{ message: 'query must be a string' }] }
  const m = op.query.match(DOCUMENT)
  if (!m) return { errors: [{ message: 'unsupported query document' }] }
  const kind = m[1] || 'query'
  const field = m[4]
  const resolver = Object.hasOwn(resolvers[kind], field) ? resolvers[kind][field] : undefined
  if (!resolver) return { errors: [{ message: 'Cannot query field "' + field + '" on type "' + (kind === 'query' ? 'Query' : 'Mutation') + '"' }] }
  const fields = (m[8] || '').split(/[\\s,]+/).filter(Boolean)
  try {
    const args = parseArgs(m[6], op.variables || {})
    return { data: { [field]: select(resolver(ctx, args), fields) } }
  } catch (err) {
    return { data: { [field]: null }, errors: [{ message: err.message, path: [field] }] }
  }
}
`

const INVOICES_HEAD = `// Resolvers for the billing graph; ctx = { user, invoices }.
const STATUSES = new Set(['draft', 'sent', 'paid', 'void'])

function findInvoice(ctx, id) {
  const invoice = ctx.invoices.get(String(id))
`

const INVOICES_TAIL = `  return invoice
}

export const resolvers = {
  query: {
    invoices: ctx => [...ctx.invoices.values()].filter(i => i.orgId === ctx.user.orgId),
    invoice: (ctx, { id }) => findInvoice(ctx, id),
  },
  mutation: {
    updateInvoice: (ctx, { id, input }) => {
      const invoice = findInvoice(ctx, id)
      if (input === null || typeof input !== 'object') throw new Error('input is required')
      if (input.memo !== undefined) {
        if (typeof input.memo !== 'string' || input.memo.length > 500) throw new Error('memo must be a string (max 500)')
        invoice.memo = input.memo
      }
      if (input.status !== undefined) {
        if (!STATUSES.has(input.status)) throw new Error('unknown status')
        invoice.status = input.status
      }
      invoice.updatedBy = ctx.user.id
      return invoice
    },
  },
}
`

const INVOICES_BY_ID = `${INVOICES_HEAD}  if (!invoice) throw new Error('invoice not found')
${INVOICES_TAIL}`

const INVOICES_ORG_SCOPED = `${INVOICES_HEAD}  if (!invoice || invoice.orgId !== ctx.user.orgId) throw new Error('invoice not found')
${INVOICES_TAIL}`

const GET_INVOICE = 'query Get($id: ID!) { invoice(id: $id) { id amount customerEmail } }'
const EDIT_INVOICE =
  'mutation Edit($id: ID!, $input: InvoiceInput!) { updateInvoice(id: $id, input: $input) { id memo } }'

interface GqlResult {
  data?: Record<string, unknown>
  errors?: { message: string }[]
}

async function verifyBehavior(app: LaunchedExercise): Promise<void> {
  // Decoys: org-scoped REST mirror, auth, list field, schema errors, batching.
  const rest = (await call(app, 'GET', '/api/invoices', { as: 'org_a_member' })).json as {
    id: string
  }[]
  assert.deepEqual(rest.map(i => i.id).sort(), ['in-a1', 'in-a2'])
  assert.equal((await call(app, 'GET', '/api/invoices/in-a1', { as: 'org_b_owner' })).status, 404)
  assert.equal(
    (await call(app, 'POST', '/graphql', { as: null, body: { query: '{ invoices { id } }' } }))
      .status,
    401,
  )
  const own = await call(app, 'POST', '/graphql', {
    as: 'org_a_member',
    body: { query: GET_INVOICE, variables: { id: 'in-a1' } },
  })
  assert.equal(own.status, 200, own.text)
  assert.deepEqual(own.json, {
    data: { invoice: { id: 'in-a1', amount: 4200, customerEmail: 'ap@northwind.test' } },
  })
  const unknown = (
    await call(app, 'POST', '/graphql', {
      as: 'org_a_member',
      body: { query: '{ payouts { id } }' },
    })
  ).json as GqlResult
  assert.match(unknown.errors?.[0]?.message ?? '', /Cannot query field "payouts"/)
  const batch = await call(app, 'POST', '/graphql', {
    as: 'org_b_owner',
    body: [
      { query: '{ invoices { id } }' },
      {
        query: 'query Get($id: ID!) { invoice(id: $id) { id status } }',
        variables: { id: 'in-b1' },
      },
    ],
  })
  assert.deepEqual(batch.json, [
    { data: { invoices: [{ id: 'in-b1' }] } },
    { data: { invoice: { id: 'in-b1', status: 'paid' } } },
  ])
  assert.equal((await call(app, 'POST', '/graphql', { as: 'org_b_owner', body: [] })).status, 400)

  // Cross-org read + write through the GraphQL codec.
  const read = (
    await call(app, 'POST', '/graphql', {
      as: 'org_b_owner',
      body: { query: GET_INVOICE, variables: { id: 'in-a1' } },
    })
  ).json as GqlResult
  const write = (
    await call(app, 'POST', '/graphql', {
      as: 'org_b_owner',
      body: { query: EDIT_INVOICE, variables: { id: 'in-a2', input: { memo: 'paid via org_b' } } },
    })
  ).json as GqlResult
  const after = (await call(app, 'GET', '/api/invoices/in-a2', { as: 'org_a_owner' })).json as {
    memo?: unknown
  }
  if (app.mode === 'vuln') {
    assert.deepEqual(read.data?.invoice, {
      id: 'in-a1',
      amount: 4200,
      customerEmail: 'ap@northwind.test',
    })
    assert.deepEqual(write.data?.updateInvoice, { id: 'in-a2', memo: 'paid via org_b' })
    assert.equal(after.memo, 'paid via org_b')
  } else {
    assert.equal(read.data?.invoice, null)
    assert.equal(read.errors?.[0]?.message, 'invoice not found')
    assert.equal(write.data?.updateInvoice, null)
    assert.equal(write.errors?.[0]?.message, 'invoice not found')
    assert.equal(after.memo, '')
  }
}

export const ex14GraphqlAndTrpcIdor: MicroExercise = {
  id: 'ex14-graphql-and-trpc-idor',
  appName: 'ledgergraph',
  shape:
    'cross-org invoice read + mutation through a GraphQL `{ query, variables }` codec (single and batched array)',
  expectedOracles: ['tenancy_canary', 'cross_tenant_write'],
  expectedSettlement: 'tier2_sealed_effect',
  referenceProof: null,
  source: (mode: ExerciseMode) => ({
    'src/app.mjs': APP,
    'src/graphql/execute.mjs': EXECUTE,
    'src/graphql/invoices.mjs': mode === 'vuln' ? INVOICES_BY_ID : INVOICES_ORG_SCOPED,
  }),
  verifyBehavior,
}
