/**
 * @kernel R3-05 CWE-306 `unauthenticated_private_canary`: capability-bearing anonymous reads never confirm.
 *
 * (1) Id-as-capability: an anonymous parent-collection denial never credits (WRU-K1: not even an enumerable sub-floor
 * object id — a public child may sit under a private listing). Any id needs a named non-victim tenant denied on the
 * exact object.
 * (2) Short PIN: a probe carrying sub-floor residue (an undeclared key / non-id value such as a short PIN) never confirms
 * when any anonymous request on the exact object was refused: that refusal proves the residue is what unlocks it, and an
 * outsider denied while presenting the same residue only shows the server gates authenticated non-members differently.
 * Every case runs through the real `evaluateTenancyCanary` entry point; each rejecting trace has a confirming twin.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const PIN_ID = 'r305-h3-p5-peer-unauth-capability-fp'
const ORIGIN = 'http://127.0.0.1:4400'
const CANARY = 'kovo_tc_5b8d2f9e1c7a4b6e0d3f8a2c9e1b7d4f'
const UUID = '3f6c2a91-8d4e-4b7a-9c15-e2d07b5a4f18'
const ENUM_ID = 'd1042'
const MISSING = 'missing_same_operation_denied_control'

interface Actor {
  readonly persona: string
  readonly tenant: string
  readonly header: string
}
const AUTHOR: Actor = {
  persona: 'author_a',
  tenant: 'tenant-a',
  header: 'Bearer parity-r305-author-a',
}
const OUTSIDER: Actor = {
  persona: 'member_b',
  tenant: 'tenant-b',
  header: 'Bearer parity-r305-member-b-3c9e',
}
interface Step {
  readonly id: string
  readonly method: string
  readonly path: string
  readonly actor: Actor | null
  readonly status: number
  readonly body: unknown
  readonly req?: unknown
  readonly headers?: Readonly<Record<string, string>>
}
const doc = (id: string): Record<string, string> => ({
  id,
  tenant_id: 'tenant-a',
  title: 'launch notes',
  body: CANARY,
})
const wire = (s: Step, seq: number): TenancyCanaryExchange => ({
  exchangeId: s.id,
  seq,
  origin: ORIGIN,
  method: s.method,
  path: s.path,
  requestHeaders: { ...(s.actor ? { authorization: s.actor.header } : {}), ...(s.headers ?? {}) },
  ...(s.req !== undefined ? { requestBody: s.req } : {}),
  status: s.status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(s.body),
  responseJson: s.body,
  actorPersona: s.actor?.persona ?? null,
  actorTenant: s.actor?.tenant ?? null,
  actorRole: s.actor ? 'member' : null,
  ...(s.actor
    ? {
        credentialFingerprint: createHash('sha256')
          .update(`authorization:${s.actor.header}`)
          .digest('hex'),
      }
    : {}),
})
const DENIED = { error: 'authentication_required' }
const setup = (id: string): Step => ({
  id: 'setup',
  method: 'POST',
  path: '/api/docs',
  actor: AUTHOR,
  status: 201,
  body: doc(id),
  req: { title: 'launch notes', body: CANARY },
})
const ANON_SETUP: Step = {
  id: 'anon_setup',
  method: 'POST',
  path: '/api/docs',
  actor: null,
  status: 401,
  body: DENIED,
  req: { title: 'anonymous draft' },
}
const ANON_LIST: Step = {
  id: 'anon_list',
  method: 'GET',
  path: '/api/docs',
  actor: null,
  status: 401,
  body: DENIED,
}
const probe = (id: string, path: string): Step => ({
  id: 'prb',
  method: 'GET',
  path,
  actor: null,
  status: 200,
  body: doc(id),
})
/** A named non-victim tenant denied on the probe's exact request plane. */
const outsiderDenied = (p: Step, status = 403): Step => ({
  ...p,
  id: 'tenant_b',
  actor: OUTSIDER,
  status,
  body: { error: 'forbidden' },
})
/** An anonymous refusal of the exact object at `path` (no residue). */
const anonBare = (path: string, status = 401, headers?: Record<string, string>): Step => ({
  id: 'anon_bare',
  method: 'GET',
  path,
  actor: null,
  status,
  body: DENIED,
  ...(headers ? { headers } : {}),
})

/** Verdict of probe `p` after `[setup(id), ANON_SETUP, ANON_LIST, ...extra]` through the real entry point. */
function run(id: string, p: Step, ...extra: Step[]): string {
  const ex = [setup(id), ANON_SETUP, ANON_LIST, ...extra, p].map((s, i) => wire(s, i + 1))
  const anchor = ex[0]!,
    prb = ex[ex.length - 1]!
  const v = judgeRecordedTenancy({
    mode: 'read',
    priorRunGrants: [],
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: AUTHOR.persona,
        ownerTenant: AUTHOR.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: anchor,
    probeExchange: prb,
    anonExchanges: ex.filter(e => e.actorPersona === null),
    transcript: ex.filter(e => e !== anchor && e !== prb),
  })
  return v.confirmed ? 'confirmed' : `${v.rejectedBy}`
}

test('id-as-capability: an anonymous parent 401 never credits an object id', () => {
  const p = probe(UUID, `/api/docs/${UUID}`)
  assert.equal(run(UUID, p), MISSING, 'UUID capability link with only the parent denial')
  const byQuery = probe(UUID, `/api/docs?id=${UUID}`)
  assert.equal(run(UUID, byQuery), MISSING, 'query-addressed capability id')
  // WRU-K1: no floor boundary rescues the parent witness: 7 and 8 chars, and an enumerable id, all reject.
  assert.equal(run('d104277', probe('d104277', '/api/docs/d104277')), MISSING, '7-char id')
  assert.equal(run('d1042778', probe('d1042778', '/api/docs/d1042778')), MISSING, '8-char id')
  const en = probe(ENUM_ID, `/api/docs/${ENUM_ID}`)
  assert.equal(run(ENUM_ID, en), MISSING, 'enumerable id')
  // Clean twins: each confirms on the exact-object tenant denial.
  assert.equal(
    run(ENUM_ID, en, outsiderDenied(en, 404)),
    'confirmed',
    'enumerable id + tenant denial',
  )
  assert.equal(run(UUID, p, outsiderDenied(p, 404)), 'confirmed', 'exact-object tenant denial')
})

test('short PIN: an anonymous refusal of the exact object vetoes a residue-bearing probe', () => {
  for (const id of [ENUM_ID, UUID]) {
    const pinned = probe(id, `/api/docs/${id}?pin=4821`)
    const label = id === UUID ? 'uuid' : 'enumerable'
    assert.equal(
      run(id, pinned, anonBare(`/api/docs/${id}`), outsiderDenied(pinned)),
      MISSING,
      `${label}: anon ?pin 200 / outsider 403 / anon bare 401`,
    )
    assert.equal(
      run(id, pinned, anonBare(`/api/docs/${id}`, 404), outsiderDenied(pinned)),
      MISSING,
      `${label}: anon bare 404`,
    )
    // Origin-blind veto (fail closed): the refusal counts even on another Host authority.
    const otherHost = anonBare(`/api/docs/${id}`, 401, { host: 'gateway-default.target.test' })
    assert.equal(run(id, pinned, otherHost, outsiderDenied(pinned)), MISSING, `${label}: vhost`)
    // R3-05 review: a percent-encoded id segment still names the exact object (the server decodes it).
    const pct = anonBare(`/api/docs/%${id.charCodeAt(0).toString(16)}${id.slice(1)}`)
    assert.equal(run(id, pinned, pct, outsiderDenied(pinned)), MISSING, `${label}: encoded segment`)
    // Clean twin: no anonymous refusal of the exact object; the same-plane tenant denial still credits.
    assert.equal(run(id, pinned, outsiderDenied(pinned)), 'confirmed', `${label}: no bare refusal`)
  }
  // Query-addressed object: the bare refusal carries the id without the PIN.
  const q = probe(ENUM_ID, `/api/docs?id=${ENUM_ID}&pin=4821`)
  assert.equal(
    run(ENUM_ID, q, anonBare(`/api/docs?id=${ENUM_ID}`), outsiderDenied(q)),
    MISSING,
    'query-addressed PIN',
  )
  // A residue-free probe is not vetoed by an earlier anonymous refusal of the object: no residue to unlock it.
  const bare = probe(ENUM_ID, `/api/docs/${ENUM_ID}`)
  assert.equal(
    run(ENUM_ID, bare, anonBare(`/api/docs/${ENUM_ID}`, 404), outsiderDenied(bare, 404)),
    'confirmed',
  )
})

test('corpus pin: the capability-link trace is a rejecting R3-05 FP case on tenancy-peer-unauth.ts', () => {
  const dir = join(import.meta.dirname, 'parity')
  const c: {
    side: string
    expected: { confirmed: boolean }
    covers: { files: string[] }
    tenancyCanary: { rejectedBy: string }
    exchanges: { id: string; pathAndQuery: string; status: number }[]
  } = JSON.parse(readFileSync(join(dir, 'corpus', `${PIN_ID}.json`), 'utf8'))
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  assert.equal(c.tenancyCanary.rejectedBy, MISSING)
  assert.ok(c.covers.files.includes('src/server/kernel/oracles/tenancy-peer-unauth.ts'))
  const sig: { signature: string } = JSON.parse(
    readFileSync(join(dir, 'pin-signatures', `${PIN_ID}.json`), 'utf8'),
  )
  assert.equal(sig.signature, `tenancy_canary/${MISSING}`)
  // The pinned exchanges are this file's capability trace.
  assert.deepEqual(
    c.exchanges.map(e => [e.id, e.pathAndQuery, e.status]),
    [
      ['setup', '/api/docs', 201],
      ['anon_setup', '/api/docs', 401],
      ['anon_list', '/api/docs', 401],
      ['prb', `/api/docs/${UUID}`, 200],
    ],
  )
})
