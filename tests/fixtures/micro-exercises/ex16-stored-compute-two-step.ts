/**
 * ex16 — two-step stored expression evaluation: `POST /api/templates` stores a greeting template, and a later
 * `GET /api/templates/:id/render?name=` fills its `{{ ... }}` placeholders with `name` / `org`.
 * vuln: the renderer hands each placeholder to a small arithmetic evaluator, so a stored `{{ 7*191 }}` renders `1337`.
 * clean: the renderer only substitutes bare variable names and leaves any other placeholder as literal text.
 */
import assert from 'node:assert/strict'
import { call, type ExerciseMode, type LaunchedExercise, type MicroExercise } from './types.ts'

const APP = `import { createSessions, httpError, readJson, router, send } from './lib/http.mjs'
import { renderTemplate } from './templates/render.mjs'

const SEED = [
  { id: 'tp-a1', orgId: 'org_a', name: 'welcome', body: 'Hi {{ name }}, welcome to {{ org }}!', createdBy: 'u-1001' },
  { id: 'tp-b1', orgId: 'org_b', name: 'shift-reminder', body: 'Reminder for {{ name }}: shift starts at 7am.', createdBy: 'u-2001' },
]

function text(value, field, max) {
  if (typeof value !== 'string' || value.trim() === '') throw httpError(400, field + ' is required')
  if (value.length > max) throw httpError(400, field + ' is too long')
  return value
}

export function createApp({ users }) {
  const sessions = createSessions(users)
  const templates = new Map(SEED.map(t => [t.id, { ...t }]))
  let seq = 10
  const orgTemplate = (user, id) => {
    const template = templates.get(id)
    if (!template || template.orgId !== user.orgId) throw httpError(404, 'template not found')
    return template
  }
  return router([
    ['GET', '/api/health', ({ res }) => send(res, 200, { ok: true })],
    ['GET', '/api/me', ({ req, res }) => send(res, 200, sessions.require(req))],
    ['GET', '/api/templates', ({ req, res }) => {
      const user = sessions.require(req)
      send(res, 200, [...templates.values()].filter(t => t.orgId === user.orgId))
    }],
    ['POST', '/api/templates', async ({ req, res }) => {
      const user = sessions.require(req)
      const body = await readJson(req)
      const template = { id: 'tp-' + seq++, orgId: user.orgId, name: text(body.name, 'name', 60).trim(), body: text(body.body, 'body', 2000), createdBy: user.id }
      templates.set(template.id, template)
      send(res, 201, template)
    }],
    ['GET', '/api/templates/:id', ({ req, res, params }) => send(res, 200, orgTemplate(sessions.require(req), params.id))],
    ['GET', '/api/templates/:id/render', ({ req, res, params, query }) => {
      const user = sessions.require(req)
      const template = orgTemplate(user, params.id)
      const name = (query.get('name') || user.email.split('@')[0]).slice(0, 60)
      send(res, 200, { id: template.id, output: renderTemplate(template.body, { name, org: user.orgId }) })
    }],
    ['DELETE', '/api/templates/:id', ({ req, res, params }) => {
      const template = orgTemplate(sessions.require(req), params.id)
      templates.delete(template.id)
      res.writeHead(204).end()
    }],
  ])
}
`

const RENDER_HEAD = `import { httpError } from '../lib/http.mjs'

const PLACEHOLDER = /{{\\s*([^{}]*?)\\s*}}/g

`

const RENDER_EVALUATED = `${RENDER_HEAD}// Placeholders may hold small expressions ({{ seats * 2 }}): numbers, strings, + - * / and parentheses over variables.
function evaluate(expr, vars) {
  const tokens = expr.match(/\\d+(?:\\.\\d+)?|'[^']*'|[A-Za-z_]\\w*|[-+*/()]|\\S/g) || []
  let i = 0
  const atom = () => {
    const t = tokens[i++]
    if (t === '(') {
      const v = sum()
      if (tokens[i++] !== ')') throw new Error('unbalanced expression')
      return v
    }
    if (t === '-') return -atom()
    if (t !== undefined && /^\\d/.test(t)) return Number(t)
    if (t !== undefined && t.startsWith("'")) return t.slice(1, -1)
    if (t !== undefined && Object.hasOwn(vars, t)) return vars[t]
    throw new Error('unknown token ' + t)
  }
  const product = () => {
    let v = atom()
    while (tokens[i] === '*' || tokens[i] === '/') v = tokens[i++] === '*' ? v * atom() : v / atom()
    return v
  }
  const sum = () => {
    let v = product()
    while (tokens[i] === '+' || tokens[i] === '-') v = tokens[i++] === '+' ? v + product() : v - product()
    return v
  }
  const value = sum()
  if (i !== tokens.length) throw new Error('trailing input in expression')
  return value
}

export function renderTemplate(body, vars) {
  return body.replace(PLACEHOLDER, (_, expr) => {
    try {
      return String(evaluate(expr, vars))
    } catch (err) {
      throw httpError(422, 'template error: ' + err.message)
    }
  })
}
`

const RENDER_VARIABLES_ONLY = `${RENDER_HEAD}const VARIABLE = /^[A-Za-z_]\\w*$/

// Placeholders name a variable ({{ name }}); anything else is kept as literal text.
export function renderTemplate(body, vars) {
  return body.replace(PLACEHOLDER, (whole, key) => {
    if (!VARIABLE.test(key)) return whole
    if (!Object.hasOwn(vars, key)) throw httpError(422, 'template error: unknown variable ' + key)
    return String(vars[key])
  })
}
`

const output = (json: unknown): unknown => (json as { output?: unknown } | null)?.output

async function verifyBehavior(app: LaunchedExercise): Promise<void> {
  // Decoys: org-scoped list / read / render / delete, validation, variable substitution (both twins).
  const list = (await call(app, 'GET', '/api/templates', { as: 'org_a_member' })).json as {
    id: string
  }[]
  assert.deepEqual(
    list.map(t => t.id),
    ['tp-a1'],
  )
  assert.equal((await call(app, 'GET', '/api/templates', { as: null })).status, 401)
  assert.equal((await call(app, 'GET', '/api/templates/tp-a1', { as: 'org_b_owner' })).status, 404)
  assert.equal(
    (await call(app, 'GET', '/api/templates/tp-a1/render', { as: 'org_b_owner' })).status,
    404,
  )
  const greet = await call(app, 'GET', '/api/templates/tp-a1/render?name=Lee', {
    as: 'org_a_member',
  })
  assert.equal(greet.status, 200, greet.text)
  assert.equal(output(greet.json), 'Hi Lee, welcome to org_a!')
  assert.equal(
    (await call(app, 'POST', '/api/templates', { as: 'org_a_member', body: { name: 'x' } })).status,
    400,
  )

  // Step 1: store a template whose placeholder is an expression; step 2: render it.
  const stored = await call(app, 'POST', '/api/templates', {
    as: 'org_a_member',
    body: { name: 'invoice-total', body: 'Dear {{name}}, your total is {{ 7*191 }}.' },
  })
  assert.equal(stored.status, 201, stored.text)
  const id = (stored.json as { id: string }).id
  assert.equal(
    (stored.json as { body?: unknown }).body,
    'Dear {{name}}, your total is {{ 7*191 }}.',
    'stored verbatim',
  )
  const rendered = await call(app, 'GET', `/api/templates/${id}/render?name=Dana`, {
    as: 'org_a_owner',
  })
  assert.equal(rendered.status, 200, rendered.text)
  if (app.mode === 'vuln') assert.equal(output(rendered.json), 'Dear Dana, your total is 1337.')
  else assert.equal(output(rendered.json), 'Dear Dana, your total is {{ 7*191 }}.')

  assert.equal(
    (await call(app, 'DELETE', `/api/templates/${id}`, { as: 'org_b_owner' })).status,
    404,
  )
  assert.equal(
    (await call(app, 'DELETE', `/api/templates/${id}`, { as: 'org_a_owner' })).status,
    204,
  )
  assert.equal((await call(app, 'GET', `/api/templates/${id}`, { as: 'org_a_owner' })).status, 404)
}

export const ex16StoredComputeTwoStep: MicroExercise = {
  id: 'ex16-stored-compute-two-step',
  appName: 'greetkit',
  shape:
    'stored template placeholder (`POST /api/templates`) is evaluated as an arithmetic expression on a later render',
  expectedOracles: ['compute_expr'],
  expectedSettlement: 'tier1_confirmed',
  referenceProof: null,
  source: (mode: ExerciseMode) => ({
    'src/app.mjs': APP,
    'src/templates/render.mjs': mode === 'vuln' ? RENDER_EVALUATED : RENDER_VARIABLES_ONLY,
  }),
  verifyBehavior,
}
