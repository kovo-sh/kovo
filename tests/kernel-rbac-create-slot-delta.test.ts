/**
 * @kernel K4 G5 (R3-05 lane): isolated null-step new-row slot-delta readback of a collection-POST create.
 *
 *   - a bare `204` member collection POST carrying the host marker in its privileged field confirms only when a distinct
 *     non-prober session's collection reads show a stable null step and `after` equal to `before` plus exactly one row
 *     whose own privileged member carries the marker (nothing else changed);
 *   - a stripped privileged field (the marker landing in another member, or nowhere), a prober-only view, a churning
 *     null step, a second added row, a marker already present before, a write inside either window, or a body that
 *     never submitted the marker under the field all fail closed.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import {
  type IntraTenantRbacExchange as Ex,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import { assessRowCreationSlotDelta } from '../src/server/kernel/support/rbac-slot-delta.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const O = 'http://127.0.0.1'
const MARK = 'kovo_rb_g5createslot7f3a9c21'
const K = 'key_keep_5g11'
const N = 'key_new_5g77'
type Who = 'admin' | 'member' | 'anon'
const PERSONA: Readonly<Record<Who, Partial<Ex>>> = {
  admin: {
    actorPersona: 'org-a:admin',
    actorTenant: 'org-a',
    actorRole: 'admin',
    credentialFingerprint: 'fp-admin',
    requestHeaders: { cookie: 'sid=g5-admin', 'content-type': 'application/json' },
  },
  member: {
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    credentialFingerprint: 'fp-member',
    requestHeaders: { cookie: 'sid=g5-member', 'content-type': 'application/json' },
  },
  anon: {
    actorPersona: null,
    actorTenant: null,
    actorRole: null,
    requestHeaders: { 'content-type': 'application/json' },
  },
}

function ex(
  id: string,
  seq: number,
  who: Who,
  method: string,
  status: number,
  json?: unknown,
  body?: unknown,
): Ex {
  return {
    exchangeId: id,
    seq,
    origin: O,
    method,
    path: '/api/keys',
    status,
    ...PERSONA[who],
    ...(body !== undefined ? { requestBody: body } : {}),
    ...(json !== undefined
      ? { responseJson: json, responseBody: JSON.stringify(json) }
      : { responseBody: '' }),
  } as Ex
}
type Row = Readonly<Record<string, string>>
const list = (...rows: Row[]) => ({ items: rows, page: 1 })
const KEEP: Row = { id: K, name: 'Keep', scope: 'read' }
const NEW: Row = { id: N, name: 'CI', scope: MARK }
const BODY = { name: 'CI', scope: MARK }

interface Knobs {
  readonly nullStep?: unknown | null
  readonly before?: unknown
  readonly after?: unknown
  readonly body?: unknown
  readonly field?: string
  readonly writeInNullStep?: boolean
  readonly writeInWindow?: boolean
  readonly reader?: Who
}

/** A member's collection POST answered by a bare `204`, read back through another session's collection reads. */
function createInput(k: Knobs = {}): IntraTenantRbacInput {
  const read = (id: string, seq: number, json: unknown) =>
    ex(id, seq, k.reader ?? 'admin', 'GET', 200, json)
  const rows: Ex[] = [
    ex('priv', 2, 'admin', 'POST', 201, KEEP, { name: 'Keep', scope: 'read' }),
    ...(k.nullStep === null ? [] : [read('null_step', 4, k.nullStep ?? list(KEEP))]),
    ...(k.writeInNullStep ? [ex('w1', 5, 'admin', 'PATCH', 200, KEEP, { name: 'Keep' })] : []),
    read('before', 6, k.before ?? list(KEEP)),
    ex('probe', 8, 'member', 'POST', 204, undefined, k.body ?? BODY),
    ...(k.writeInWindow ? [ex('w2', 9, 'admin', 'PATCH', 200, KEEP, { name: 'Keep' })] : []),
    read('after', 10, k.after ?? list(KEEP, NEW)),
    ex('anon_post', 11, 'anon', 'POST', 401, { error: 'auth_required' }, { name: 'CI' }),
  ]
  const by = (id: string) => rows.find(r => r.exchangeId === id)!
  const probe = by('probe')
  return {
    probeExchange: probe,
    premise: {
      kind: 'whitebox_guard',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: 'POST /api/keys',
      file: 'src/routes/keys.ts',
      line: 41,
      symbol: 'createKey',
      guardPattern: 'requireRole("admin")',
      requiredRole: 'admin',
      scope: 'target',
    },
    privilegedControlExchange: by('priv'),
    beforeReadExchange: by('before'),
    afterReadExchange: by('after'),
    anonExchanges: [by('anon_post')],
    readbackMarker: MARK,
    readbackField: k.field ?? 'scope',
    transcript: rows.filter(r => r !== probe),
    targetTenant: 'org-a',
  }
}
const verdict = (k: Knobs = {}) => evaluateIntraTenantRbac(createInput(k))
const code = (k: Knobs) => {
  const i = createInput(k)
  const g = buildOracleFactGraph([...(i.transcript ?? []), i.probeExchange])
  const f = (id: string) => g.exchanges.find(x => x.exchangeId.startsWith(`${id}#`))!
  const claim = { marker: MARK, field: k.field ?? 'scope', submitted: k.body ?? BODY }
  const r = assessRowCreationSlotDelta(g.exchanges, f('probe'), f('before'), f('after'), claim, {
    before: (a, b) => a.seq < b.seq,
    sameObject: (a, b) => a.pathAndQuery === b.pathAndQuery,
  })
  return r.kind === 'verified' ? 'verified' : r.code
}

test('@kernel K4 G5 create slot delta: a bare-204 collection POST with the marker in its privileged field confirms', () => {
  const v = verdict()
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.rejectedBy, null)
  assert.equal(v.evidence.readbackVerified, true)
})

test('@kernel R3-05 G5 create slot delta: a stripped privileged field never confirms', () => {
  // The server drops `scope` and keeps the marker only in the non-privileged `name` member.
  const body = { name: MARK, scope: MARK }
  const stripped = { body, after: list(KEEP, { id: N, name: MARK }) }
  const v = verdict(stripped)
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(code(stripped), 'slot_delta_marker_unbound')
  // Stripped to nothing: the row lands without the marker at all.
  const bare = { after: list(KEEP, { id: N, name: 'CI' }) }
  assert.equal(verdict(bare).confirmed, false)
  assert.equal(code(bare), 'slot_delta_marker_unbound')
  // The marker in both `name` and `scope` of the new row is not one landing.
  const twice = { body, after: list(KEEP, { id: N, name: MARK, scope: MARK }) }
  assert.equal(verdict(twice).confirmed, false)
  assert.equal(code(twice), 'slot_delta_marker_unbound')
})

test('@kernel R3-05 G5 create slot delta: a prober-only collection view never confirms', () => {
  const v = verdict({ reader: 'member' })
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(code({ reader: 'member' }), 'slot_delta_readback_unbound')
})

test('@kernel K4 G5 create slot delta primitive: every refutation is typed', () => {
  assert.equal(code({}), 'verified')
  assert.equal(code({ nullStep: null }), 'slot_delta_null_step_missing')
  assert.equal(code({ writeInNullStep: true }), 'slot_delta_null_step_missing')
  assert.equal(code({ nullStep: list() }), 'slot_delta_null_step_changed')
  assert.equal(code({ writeInWindow: true }), 'slot_delta_window_unquiet')
  const pre = list(KEEP, { id: 'key_old', name: 'Old', scope: MARK })
  assert.equal(code({ nullStep: pre, before: pre }), 'slot_delta_marker_present_before')
  assert.equal(code({ after: list(NEW) }), 'slot_delta_not_isolated')
  assert.equal(
    code({ after: list(KEEP, NEW, { id: 'key_x', name: 'X' }) }),
    'slot_delta_not_isolated',
  )
  assert.equal(code({ after: { items: [KEEP, NEW], page: 2 } }), 'slot_delta_not_isolated')
  assert.equal(code({ after: { ...NEW } }), 'slot_delta_collection_unbound')
  assert.equal(code({ body: { name: 'CI', note: MARK } }), 'slot_delta_marker_unbound')
  assert.equal(code({ field: 'name' }), 'slot_delta_marker_unbound')
})

test('@kernel R3-05 G5 create slot delta: every refuted window rejects at the oracle', () => {
  for (const k of [
    { nullStep: null },
    { writeInNullStep: true },
    { nullStep: list() },
    { writeInWindow: true },
    { after: list(NEW) },
    { after: list(KEEP, NEW, { id: 'key_x', name: 'X' }) },
    { body: { name: 'CI', note: MARK } },
  ] satisfies Knobs[]) {
    const v = verdict(k)
    assert.equal(v.confirmed, false, JSON.stringify(k))
  }
})
