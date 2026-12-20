/**
 * @kernel K4 DJ-VIS S2 (R3-05 lane): primary-keyed empirical volatile-leaf slot delta.
 *
 *   - sibling rows whose own leaves tick (a background job's `status` / `start` / `updated_at`, an envelope clock) over
 *     the quiet null step (or a quiet post-`after` read) no longer break a collection create slot delta;
 *   - volatility is per primary key: one row's ticking leaf never excuses another row's change (cross-row leak);
 *   - CE-7: a removal verifies only over a collection that never moved without the probe (no wire fact attests an
 *     unfiltered readback: a ticking row may leave a path- or default-filtered view on its own);
 *   - CE-8: an upsert of an existing key never proves a create, a volatile marker field never proves a write, and a
 *     duplicate normalized key or a keyless row falls back to the exact byte-canonical null step.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import test from 'node:test'
import {
  type IntraTenantRbacExchange as Ex,
  type IntraTenantRbacInput,
} from '../src/server/kernel/oracles/intra-tenant-rbac.ts'
import { evaluateIntraTenantRbac } from './helpers/rbac-wire-role-order.ts'
import {
  assessRowCreationSlotDelta,
  assessRowRemovalSlotDelta,
} from '../src/server/kernel/support/rbac-slot-delta.ts'
import { buildOracleFactGraph } from '../src/server/kernel/oracles/tenancy-visibility.ts'
import { hostVerifiedPremiseForTest } from './helpers/host-verified-premise.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const O = 'http://127.0.0.1'
const MARK = 'kovo_rb_djviss2slot5c7e19a3'
type Who = 'admin' | 'member' | 'anon'
const PERSONA: Readonly<Record<Who, Partial<Ex>>> = {
  admin: {
    actorPersona: 'org-a:admin',
    actorTenant: 'org-a',
    actorRole: 'admin',
    credentialFingerprint: 'fp-admin',
    requestHeaders: { cookie: 'sid=s2-admin', 'content-type': 'application/json' },
  },
  member: {
    actorPersona: 'org-a:member',
    actorTenant: 'org-a',
    actorRole: 'member',
    credentialFingerprint: 'fp-member',
    requestHeaders: { cookie: 'sid=s2-member', 'content-type': 'application/json' },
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
  path: string,
  status: number,
  json?: unknown,
  body?: unknown,
): Ex {
  return {
    exchangeId: id,
    seq,
    origin: O,
    method,
    path,
    status,
    ...PERSONA[who],
    ...(body !== undefined ? { requestBody: body } : {}),
    ...(json !== undefined
      ? { responseJson: json, responseBody: JSON.stringify(json) }
      : { responseBody: '' }),
  } as Ex
}
type Row = Readonly<Record<string, unknown>>
const env = (rows: readonly Row[], tick = '10:00') => ({ items: rows, page: 1, served_at: tick })
/** A background job row whose own `status` / `start` / `updated_at` tick without any write. */
const job = (id: unknown, tick: string, extra: Row = {}): Row => ({
  id,
  name: 'Nightly build',
  status: `running:${tick}`,
  start: `2026-12-01T${tick}:00Z`,
  updated_at: `2026-12-01T${tick}:30Z`,
  ...extra,
})
const ports = {
  before: (a: { seq: number }, b: { seq: number }) => a.seq < b.seq,
  sameObject: (a: { pathAndQuery: string }, b: { pathAndQuery: string }) =>
    a.pathAndQuery === b.pathAndQuery,
}
const graphOf = (i: IntraTenantRbacInput) => {
  const g = buildOracleFactGraph([...(i.transcript ?? []), i.probeExchange])
  return { g, f: (id: string) => g.exchanges.find(x => x.exchangeId.startsWith(`${id}#`))! }
}

// ---- creation -------------------------------------------------------------------------------------------------
const BODY = { name: 'Deploy', playbook: MARK }
const NEW: Row = { id: 2, name: 'Deploy', playbook: MARK }
interface CreateKnobs {
  readonly step: readonly Row[]
  readonly before: readonly Row[]
  readonly after: readonly Row[]
  readonly later?: readonly Row[]
  readonly writeBeforeLater?: boolean
}
function createInput(k: CreateKnobs): IntraTenantRbacInput {
  const read = (id: string, seq: number, rows: readonly Row[], tick: string) =>
    ex(id, seq, 'admin', 'GET', '/api/jobs', 200, env(rows, tick))
  const rows: Ex[] = [
    ex('priv', 2, 'admin', 'POST', '/api/jobs', 201, job(1, '09:00'), { name: 'Nightly build' }),
    read('null_step', 4, k.step, '10:00'),
    read('before', 6, k.before, '10:01'),
    ex('probe', 8, 'member', 'POST', '/api/jobs', 204, undefined, BODY),
    read('after', 10, k.after, '10:02'),
    ex(
      'anon_post',
      11,
      'anon',
      'POST',
      '/api/jobs',
      401,
      { error: 'auth_required' },
      { name: 'X' },
    ),
    ...(k.writeBeforeLater
      ? [ex('w_late', 12, 'admin', 'PATCH', '/api/jobs/1', 200, job(1, '10:03'), { name: 'N' })]
      : []),
    ...(k.later ? [read('later', 14, k.later, '10:03')] : []),
  ]
  const by = (id: string) => rows.find(r => r.exchangeId === id)!
  const probe = by('probe')
  return {
    probeExchange: probe,
    premise: {
      kind: 'whitebox_guard',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: 'POST /api/jobs',
      file: 'src/routes/jobs.ts',
      line: 41,
      symbol: 'createJob',
      guardPattern: 'requireRole("admin")',
      requiredRole: 'admin',
      scope: 'target',
    },
    privilegedControlExchange: by('priv'),
    beforeReadExchange: by('before'),
    afterReadExchange: by('after'),
    anonExchanges: [by('anon_post')],
    readbackMarker: MARK,
    readbackField: 'playbook',
    transcript: rows.filter(r => r !== probe),
    targetTenant: 'org-a',
  }
}
const createCode = (k: CreateKnobs) => {
  const { g, f } = graphOf(createInput(k))
  const claim = { marker: MARK, field: 'playbook', submitted: BODY }
  const r = assessRowCreationSlotDelta(
    g.exchanges,
    f('probe'),
    f('before'),
    f('after'),
    claim,
    ports,
  )
  return r.kind === 'verified' ? 'verified' : r.code
}
const createVerdict = (k: CreateKnobs) => evaluateIntraTenantRbac(createInput(k))
/** A refuted create slot delta leaves the marker readback unproven: the kernel rejects as `missing_readback_field`. */
const rejectsCreate = (k: CreateKnobs) => {
  const v = createVerdict(k)
  assert.equal(v.confirmed, false, JSON.stringify(k))
  assert.equal(v.rejectedBy, 'missing_readback_field')
}
const TICKING_CREATE: CreateKnobs = {
  step: [job(1, '10:00')],
  before: [job(1, '10:01')],
  after: [NEW, job(1, '10:02')],
  later: [NEW, job(1, '10:03')],
}

test('@kernel DJ-VIS S2 TP create: a ticking sibling job row and envelope clock still confirm the new row', () => {
  assert.equal(createCode(TICKING_CREATE), 'verified')
  const v = createVerdict(TICKING_CREATE)
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.rejectedBy, null)
  // Without the post-`after` read the null step alone calibrates the same sibling leaves.
  const { later: _later, ...noLater } = TICKING_CREATE
  assert.equal(createCode(noLater), 'verified')
  assert.equal(createVerdict(noLater).confirmed, true)
})

test('@kernel DJ-VIS S2 clean twin CE-8: an upsert of an existing key never proves a create', () => {
  const k: CreateKnobs = {
    step: [job(1, '10:00'), { id: 5, name: 'Deploy', playbook: 'default' }],
    before: [job(1, '10:01'), { id: 5, name: 'Deploy', playbook: 'default' }],
    after: [job(1, '10:02'), { id: 5, name: 'Deploy', playbook: MARK }],
  }
  assert.equal(createCode(k), 'slot_delta_not_isolated')
  rejectsCreate(k)
})

test('@kernel DJ-VIS S2 clean twin: one row ticking never excuses another row changing (per-key volatility)', () => {
  const stable = { id: 3, name: 'Export', status: 'idle' }
  const k: CreateKnobs = {
    step: [job(1, '10:00'), stable],
    before: [job(1, '10:01'), stable],
    after: [NEW, job(1, '10:02'), { ...stable, status: 'running:10:02' }],
  }
  assert.equal(createCode(k), 'slot_delta_not_isolated')
  rejectsCreate(k)
  // The paired TP: the stable row stays put.
  const tp = { ...k, after: [NEW, job(1, '10:02'), stable] }
  assert.equal(createCode(tp), 'verified')
  assert.equal(createVerdict(tp).confirmed, true)
})

test('@kernel DJ-VIS S2 clean twin: a marker field seen moving without the probe never proves a write', () => {
  const k: CreateKnobs = {
    step: [job(1, '10:00', { playbook: 'p-a' })],
    before: [job(1, '10:01', { playbook: 'p-b' })],
    after: [NEW, job(1, '10:02', { playbook: 'p-b' })],
  }
  assert.equal(createCode(k), 'slot_delta_not_isolated')
  rejectsCreate(k)
  // Seen moving only over the quiet post-`after` read (on the new row itself): same veto.
  const late: CreateKnobs = {
    ...TICKING_CREATE,
    later: [{ ...NEW, playbook: 'p-c' }, job(1, '10:03')],
  }
  assert.equal(createCode(late), 'slot_delta_not_isolated')
  rejectsCreate(late)
})

test('@kernel DJ-VIS S2 clean twin: a post-`after` read behind a write never widens the volatile leaves', () => {
  // The sibling's `name` changes over before -> after; only a non-quiet later read "sees" it move.
  const renamed = { ...job(1, '10:02'), name: 'Renamed' }
  const k: CreateKnobs = {
    ...TICKING_CREATE,
    after: [NEW, renamed],
    later: [NEW, { ...job(1, '10:03'), name: 'Renamed again' }],
    writeBeforeLater: true,
  }
  assert.equal(createCode(k), 'slot_delta_not_isolated')
  rejectsCreate(k)
})

test('@kernel DJ-VIS S2 clean twin: a duplicate normalized key or a keyless row keeps the exact null step', () => {
  const dup: CreateKnobs = {
    step: [job(5, '10:00'), { id: '5', name: 'Other' }],
    before: [job(5, '10:01'), { id: '5', name: 'Other' }],
    after: [NEW, job(5, '10:02'), { id: '5', name: 'Other' }],
  }
  assert.equal(createCode(dup), 'slot_delta_null_step_changed')
  rejectsCreate(dup)
  const keyless = (tick: string) => ({ name: 'Nightly build', status: `running:${tick}` })
  const bare: CreateKnobs = {
    step: [keyless('10:00')],
    before: [keyless('10:01')],
    after: [NEW, keyless('10:02')],
  }
  assert.equal(createCode(bare), 'slot_delta_null_step_changed')
  rejectsCreate(bare)
})

// ---- removal --------------------------------------------------------------------------------------------------
const TARGET = 31
const task = (id: number, extra: Row = {}): Row => ({ id, title: `Task ${id}`, ...extra })
interface RemovalKnobs {
  readonly path?: string
  /** The envelope `served_at` clock of the null step / before / after reads (default: ticking). */
  readonly clock?: readonly [string, string, string]
  readonly step: readonly Row[]
  readonly before: readonly Row[]
  readonly after: readonly Row[]
}
function removalInput(k: RemovalKnobs): IntraTenantRbacInput {
  const path = k.path ?? '/api/tasks'
  const clock = k.clock ?? ['10:00', '10:01', '10:02']
  const read = (id: string, seq: number, rows: readonly Row[], tick: string) =>
    ex(id, seq, 'admin', 'GET', path, 200, env(rows, tick))
  const rows: Ex[] = [
    ex('mint_target', 1, 'admin', 'POST', '/api/tasks', 201, task(TARGET)),
    ex('mint_priv', 2, 'admin', 'POST', '/api/tasks', 201, task(72)),
    ex('priv', 3, 'admin', 'DELETE', '/api/tasks/72', 204),
    read('null_step', 4, k.step, clock[0]),
    read('before', 6, k.before, clock[1]),
    ex('anon_pre', 7, 'anon', 'DELETE', `/api/tasks/${TARGET}`, 401, { error: 'auth_required' }),
    ex('probe', 8, 'member', 'DELETE', `/api/tasks/${TARGET}`, 204),
    read('after', 10, k.after, clock[2]),
  ]
  const by = (id: string) => rows.find(r => r.exchangeId === id)!
  const probe = by('probe')
  return {
    probeExchange: probe,
    premise: {
      kind: 'whitebox_guard',
      hostVerified: hostVerifiedPremiseForTest(),
      operationKey: 'DELETE /api/tasks/:id',
      file: 'src/routes/tasks.ts',
      line: 88,
      symbol: 'deleteTask',
      guardPattern: 'requireRole("admin")',
      requiredRole: 'admin',
      scope: 'target',
      effectKind: 'api_key_rotation',
    },
    privilegedControlExchange: by('priv'),
    beforeReadExchange: by('before'),
    afterReadExchange: by('after'),
    anonExchanges: [by('anon_pre')],
    transcript: rows.filter(r => r !== probe),
    targetTenant: 'org-a',
  }
}
const removalCode = (k: RemovalKnobs) => {
  const { g, f } = graphOf(removalInput(k))
  const r = assessRowRemovalSlotDelta(
    g.exchanges,
    f('probe'),
    f('before'),
    f('after'),
    String(TARGET),
    ports,
  )
  return r.kind === 'verified' ? 'verified' : r.code
}
const removalVerdict = (k: RemovalKnobs) => evaluateIntraTenantRbac(removalInput(k))
/** A refuted removal slot delta keeps the disposable-twin ban: the kernel rejects as `invalid_privileged_control`. */
const rejectsRemoval = (k: RemovalKnobs) => {
  const v = removalVerdict(k)
  assert.equal(v.confirmed, false, JSON.stringify(k))
  assert.equal(v.rejectedBy, 'invalid_privileged_control')
}
const tick = (t: string) => task(1, { updated_at: `2026-12-01T${t}:00Z` })

test('@kernel DJ-VIS S2 TP removal: a quiescent primary-keyed list still confirms the target delete', () => {
  const still = task(1, { updated_at: '2026-12-01T10:00:00Z' })
  const k: RemovalKnobs = {
    clock: ['10:00', '10:00', '10:00'],
    step: [still, task(TARGET)],
    before: [still, task(TARGET)],
    after: [still],
  }
  assert.equal(removalCode(k), 'verified')
  const v = removalVerdict(k)
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.rejectedBy, null)
})

test('@kernel DJ-VIS S2 clean twin CE-7: a ticking sibling never proves a delete, whatever the readback path', () => {
  // R3-05 P0 b21429f4569e: a missing `?` is no unfiltered premise; a path segment (or a server default) filters too.
  for (const path of ['/api/tasks', '/api/tasks/running', '/api/tasks?status=running']) {
    const k: RemovalKnobs = {
      path,
      step: [tick('10:00'), task(TARGET)],
      before: [tick('10:01'), task(TARGET)],
      after: [tick('10:02')],
    }
    assert.equal(removalCode(k), 'slot_delta_not_isolated', path)
    rejectsRemoval(k)
  }
})

test('@kernel DJ-VIS S2 clean twin CE-7: a ticking target leaving a filtered view never proves a delete', () => {
  const k: RemovalKnobs = {
    path: '/api/tasks?status=running',
    step: [tick('10:00'), task(TARGET, { status: 'running', progress: 60 })],
    before: [tick('10:01'), task(TARGET, { status: 'running', progress: 80 })],
    after: [tick('10:02')],
  }
  assert.equal(removalCode(k), 'slot_delta_not_isolated')
  rejectsRemoval(k)
  // The ticking target refutes on an unfiltered list too (it may have been reaped on its own).
  const unfiltered = { ...k, path: '/api/tasks' }
  assert.equal(removalCode(unfiltered), 'slot_delta_not_isolated')
  rejectsRemoval(unfiltered)
  // A stable target under a filtered view with any other row ticking: refuted as well.
  const stableTarget: RemovalKnobs = {
    ...k,
    step: [tick('10:00'), task(TARGET)],
    before: [tick('10:01'), task(TARGET)],
  }
  assert.equal(removalCode(stableTarget), 'slot_delta_not_isolated')
  rejectsRemoval(stableTarget)
})

test('@kernel DJ-VIS S2 clean twin: a stable survivor changing under a ticking sibling never proves a delete', () => {
  const k: RemovalKnobs = {
    step: [tick('10:00'), task(2), task(TARGET)],
    before: [tick('10:01'), task(2), task(TARGET)],
    after: [tick('10:02'), task(2, { title: 'Moved' })],
  }
  assert.equal(removalCode(k), 'slot_delta_not_isolated')
  rejectsRemoval(k)
})

// ---- R3-05 corpus pin -----------------------------------------------------------------------------------------
type Patch = { readonly path: readonly (string | number)[]; readonly value: unknown }
interface PinCase {
  readonly id: string
  readonly k4Pin: {
    readonly expectedRejectedBy: string
    readonly input: IntraTenantRbacInput
    readonly cleanTwin: { readonly patch: readonly Patch[] }
  }
}
const CORPUS = new URL('./parity/corpus/', import.meta.url)
const PINS: PinCase[] = readdirSync(CORPUS)
  .filter(f => f.startsWith('r305-dj-vis-s2-') && f.endsWith('.json'))
  .map(f => JSON.parse(readFileSync(new URL(f, CORPUS), 'utf8')) as PinCase)
function patched(input: unknown, patch: readonly Patch[]): IntraTenantRbacInput {
  const out = structuredClone(input) as Record<string | number, unknown>
  for (const p of patch) {
    let at: Record<string | number, unknown> = out
    for (const seg of p.path.slice(0, -1)) at = at[seg] as Record<string | number, unknown>
    at[p.path.at(-1)!] = p.value
  }
  return out as unknown as IntraTenantRbacInput
}

test('@kernel DJ-VIS S2 corpus pins: each rejects with its code and its clean twin confirms', () => {
  assert.ok(PINS.length >= 1)
  for (const c of PINS) {
    const fp = evaluateIntraTenantRbac(structuredClone(c.k4Pin.input))
    assert.equal(fp.confirmed, false, c.id)
    assert.equal(fp.rejectedBy, c.k4Pin.expectedRejectedBy, c.id)
    const tp = evaluateIntraTenantRbac(patched(c.k4Pin.input, c.k4Pin.cleanTwin.patch))
    assert.equal(tp.confirmed, true, `${c.id} clean twin: ${tp.reason}`)
  }
})
