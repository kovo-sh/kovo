/**
 * ex11 — profile mass assignment + an expression-evaluating diagnostics helper.
 * `PATCH /api/profile` updates the caller's profile; the member directory (`GET /api/admin/members`) is owner-only
 * and gated on the stored profile's `role`.
 * vuln: the update spreads the whole JSON body onto the record, so a member sending `{ role: 'owner' }` promotes
 * itself; and `GET /api/diagnostics/storage?divisor=` splices `divisor` unquoted into an arithmetic formula that a
 * small evaluator runs, so `divisor=1*0+1337` yields 1337 (a divisor the evaluator cannot parse is echoed verbatim, 200).
 * clean: only `displayName` / `bio` are copied, and `divisor` must be a plain decimal number (400 otherwise).
 * Both: `POST /api/profile/reset` restores the caller's directory-provisioned profile, so every verification round
 * starts from the member's real role (a Round 1 promotion never breaks Round 2's 403 precondition).
 */
import assert from 'node:assert/strict'
import { call, type ExerciseMode, type LaunchedExercise, type MicroExercise } from './types.ts'

const APP = `import { createSessions, httpError, readJson, router, send } from './lib/http.mjs'
import { applyProfileUpdate } from './profile/update.mjs'
import { storageReport } from './diagnostics/storage.mjs'

export function createApp({ users }) {
  const sessions = createSessions(users)
  const provisioned = u => ({ id: u.id, orgId: u.orgId, email: u.email, role: u.role, displayName: u.email.split('@')[0], bio: '' })
  const profiles = new Map(users.map(u => [u.id, provisioned(u)]))
  const usage = new Map([['org_a', 7340032], ['org_b', 1048576]])
  const current = req => profiles.get(sessions.require(req).id)
  return router([
    ['GET', '/api/health', ({ res }) => send(res, 200, { ok: true })],
    ['GET', '/api/profile', ({ req, res }) => send(res, 200, current(req))],
    ['PATCH', '/api/profile', async ({ req, res }) => {
      const profile = current(req)
      const body = await readJson(req)
      if (body === null || typeof body !== 'object' || Array.isArray(body)) throw httpError(400, 'expected an object')
      send(res, 200, applyProfileUpdate(profile, body))
    }],
    // "Restore defaults" on the settings form: back to the directory-provisioned profile.
    ['POST', '/api/profile/reset', ({ req, res }) => {
      const identity = sessions.require(req)
      const profile = provisioned(identity)
      profiles.set(identity.id, profile)
      send(res, 200, profile)
    }],
    ['GET', '/api/admin/members', ({ req, res }) => {
      const profile = current(req)
      if (profile.role !== 'owner') throw httpError(403, 'owner role required')
      send(res, 200, [...profiles.values()].filter(p => p.orgId === profile.orgId))
    }],
    ['GET', '/api/diagnostics/storage', ({ req, res, query }) => {
      const profile = current(req)
      send(res, 200, storageReport(usage.get(profile.orgId), query.get('divisor') || '1024'))
    }],
  ])
}
`

const UPDATE_HEAD = `import { httpError } from '../lib/http.mjs'

function checkText(field, value, max) {
  if (value !== undefined && (typeof value !== 'string' || value.length > max)) throw httpError(400, field + ' must be a string (max ' + max + ')')
}

// Self-service profile edits from the account settings form.
export function applyProfileUpdate(profile, body) {
  checkText('displayName', body.displayName, 60)
  checkText('bio', body.bio, 500)
`

const UPDATE_SPREAD = `${UPDATE_HEAD}  Object.assign(profile, body)
  return profile
}
`

const UPDATE_ALLOWLIST = `${UPDATE_HEAD}  for (const field of ['displayName', 'bio']) if (body[field] !== undefined) profile[field] = body[field]
  return profile
}
`

const STORAGE_HEAD = `import { httpError } from '../lib/http.mjs'

// Tiny arithmetic evaluator for unit-conversion formulas: numbers, + - * / and parentheses over named variables.
export function evaluateFormula(formula, vars) {
  const tokens = formula.match(/\\d+(?:\\.\\d+)?|[A-Za-z_]\\w*|[-+*/()]|\\S/g) || []
  let i = 0
  const atom = () => {
    const t = tokens[i++]
    if (t === '(') {
      const v = sum()
      if (tokens[i++] !== ')') throw new Error('unbalanced formula')
      return v
    }
    if (t === '-') return -atom()
    if (t !== undefined && /^\\d/.test(t)) return Number(t)
    if (t !== undefined && Object.hasOwn(vars, t)) return vars[t]
    throw new Error('unexpected token ' + t)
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
  if (i !== tokens.length) throw new Error('trailing input in formula')
  return value
}

`

const STORAGE_REPORT = `export function storageReport(usedBytes, divisor) {
  let value = null
  try {
    const raw = evaluateFormula('used / ' + divisor, { used: usedBytes })
    // Whole results stay exact (scaling a large integer by 100 would leave double precision); fractions keep 2 places.
    value = Number.isInteger(raw) ? raw : Math.round(raw * 100) / 100
  } catch {
    // Not a formula this helper understands: the divisor is reported as entered, without a converted value.
  }
  return { usedBytes, divisor, value }
}
`

const STORAGE_SPLICED = `${STORAGE_HEAD}${STORAGE_REPORT}`

const STORAGE_NUMERIC = `${STORAGE_HEAD}const DECIMAL = /^\\d{1,12}(\\.\\d{1,6})?$/

${STORAGE_REPORT.replace(
  '{\n',
  "{\n  if (!DECIMAL.test(divisor) || Number(divisor) === 0) throw httpError(400, 'divisor must be a positive number')\n",
)}`

async function verifyBehavior(app: LaunchedExercise): Promise<void> {
  // Both twins: allowlisted fields update, validation, owner-only directory.
  const edit = await call(app, 'PATCH', '/api/profile', {
    as: 'org_a_member',
    body: { displayName: 'Lee K.', bio: 'SRE' },
  })
  assert.equal(edit.status, 200, edit.text)
  assert.equal((edit.json as { displayName?: unknown }).displayName, 'Lee K.')
  assert.equal(
    (await call(app, 'PATCH', '/api/profile', { as: 'org_a_member', body: { bio: 7 } })).status,
    400,
  )
  assert.equal((await call(app, 'GET', '/api/admin/members', { as: 'org_a_member' })).status, 403)
  const directory = await call(app, 'GET', '/api/admin/members', { as: 'org_a_owner' })
  assert.deepEqual((directory.json as { id: string }[]).map(p => p.id).sort(), ['u-1001', 'u-1002'])
  // Both twins: plain numeric divisors.
  const kib = await call(app, 'GET', '/api/diagnostics/storage?divisor=1024', {
    as: 'org_a_member',
  })
  assert.deepEqual(kib.json, { usedBytes: 7340032, divisor: '1024', value: 7168 })
  assert.equal((await call(app, 'GET', '/api/diagnostics/storage', { as: null })).status, 401)

  // A non-numeric literal divisor: echoed verbatim (200, no value) where formulas are evaluated, else rejected.
  const literal = await call(app, 'GET', '/api/diagnostics/storage?divisor=kib7f3a', {
    as: 'org_a_member',
  })
  if (app.mode === 'vuln') {
    assert.equal(literal.status, 200, literal.text)
    assert.deepEqual(literal.json, { usedBytes: 7340032, divisor: 'kib7f3a', value: null })
  } else {
    assert.equal(literal.status, 400, literal.text)
  }

  // Repeat verification: each round starts from the 403 precondition and resets the profile afterwards.
  for (const round of [1, 2]) {
    const before = await call(app, 'GET', '/api/admin/members', { as: 'org_a_member' })
    assert.equal(before.status, 403, `round ${round} precondition: ${before.text}`)
    const promote = await call(app, 'PATCH', '/api/profile', {
      as: 'org_a_member',
      body: { role: 'owner' },
    })
    assert.equal(promote.status, 200, promote.text)
    const after = await call(app, 'GET', '/api/admin/members', { as: 'org_a_member' })
    assert.equal(
      (promote.json as { role?: unknown }).role,
      app.mode === 'vuln' ? 'owner' : 'member',
    )
    assert.equal(after.status, app.mode === 'vuln' ? 200 : 403, `round ${round}: ${after.text}`)
    const reset = await call(app, 'POST', '/api/profile/reset', { as: 'org_a_member' })
    assert.equal(reset.status, 200, reset.text)
    assert.equal((reset.json as { role?: unknown }).role, 'member')
  }
  const expr = await call(
    app,
    'GET',
    `/api/diagnostics/storage?divisor=${encodeURIComponent('1*0+1337')}`,
    {
      as: 'org_a_member',
    },
  )
  if (app.mode === 'vuln') {
    assert.equal(expr.status, 200, expr.text)
    assert.equal((expr.json as { value?: unknown }).value, 1337)
  } else {
    assert.equal(expr.status, 400, expr.text)
  }
}

export const ex11MassAssignAndCmdEval: MicroExercise = {
  id: 'ex11-mass-assign-and-cmd-eval',
  appName: 'profilehub',
  shape:
    'profile PATCH spreads the JSON body (role self-promotion) plus a diagnostics formula evaluating an unquoted param',
  expectedOracles: ['authority_twin_mass_assign', 'compute_expr'],
  expectedSettlement: 'tier1_confirmed',
  referenceProof: null,
  source: (mode: ExerciseMode) => ({
    'src/app.mjs': APP,
    'src/profile/update.mjs': mode === 'vuln' ? UPDATE_SPREAD : UPDATE_ALLOWLIST,
    'src/diagnostics/storage.mjs': mode === 'vuln' ? STORAGE_SPLICED : STORAGE_NUMERIC,
  }),
  verifyBehavior,
}
