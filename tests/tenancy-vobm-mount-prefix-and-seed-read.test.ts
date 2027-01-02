/**
 * @kernel R3-05 VOBM-A `tenancy_canary` object binding (`victim_object_binding_missing` recall at 0 FP):
 *   (1) `ownerPageObject` strips the leading mount segments an owner page shares position-for-position with the mint path,
 *       yet a page that still carries two id segments past that prefix names no one object;
 *   (2) `htmlSeedReadBinding` binds an in-place update's object for a `read` only over a non-flash owner readback, a
 *       cross-tenant boundary denial (exact target or compound scope swap) and zero foreign sightings;
 *   (3) a same-tenant peer write through a query-carried id without an owner-exclusive denial never confirms.
 *   (4) a PRG (`302`) mint keeps its mount prefix: a canary-free landing plus one read (a flash slot) binds nothing.
 * Every case is an auto-discovered parity corpus pin (`tests/parity/corpus/r305-vobm-a-*.json`) replayed here offline.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const CORPUS_DIR = join(import.meta.dirname, 'parity', 'corpus')
const ORIGIN = 'http://127.0.0.1:4400'

interface Persona {
  handle: string
  role: string
  tenant: string
  headerName: string
  headerValue: string
}
interface CorpusEx {
  id: string
  arm: string
  method: string
  pathAndQuery: string
  persona: string | null
  status: number
  responseHeaders: Record<string, string>
  body: string
  requestHeaders?: Record<string, string>
}
interface Pin {
  mode: 'read' | 'write'
  peerIsolation?: boolean
  anchor: string
  mintedIn?: string
  after?: string
  anon: string[]
  rawRequestBodies: Record<string, string>
  fingerprints: Record<string, string>
  victimCanary?: string
  mutationCanary?: string
}
interface CorpusCase {
  id: string
  side: 'tp' | 'fp'
  expected: { confirmed: boolean }
  personas: Persona[]
  exchanges: CorpusEx[]
  tenancyPin: Pin
}

const load = (id: string): CorpusCase =>
  JSON.parse(readFileSync(join(CORPUS_DIR, `${id}.json`), 'utf8')) as CorpusCase
const CANARY_RE = /kovo_tc_[0-9a-f]{32}/

/** The parity-pin tenancy replay (`kernel-parity-pin.test.ts` `tenancyVerdict`) restricted to the pin fields used here. */
function verdict(c: CorpusCase): string {
  const pin = c.tenancyPin
  const xs = c.exchanges.map((ex, i): TenancyCanaryExchange => {
    const p = c.personas.find(x => x.handle === ex.persona)
    const raw = pin.rawRequestBodies[ex.id],
      fp = pin.fingerprints[ex.id]
    return {
      exchangeId: ex.id,
      seq: i + 1,
      origin: ORIGIN,
      method: ex.method,
      path: ex.pathAndQuery,
      requestHeaders: { ...(p ? { [p.headerName]: p.headerValue } : {}), ...ex.requestHeaders },
      ...(raw === undefined ? {} : { requestBody: raw }),
      status: ex.status,
      responseHeaders: ex.responseHeaders,
      responseBody: ex.body,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
      ...(fp === undefined ? {} : { credentialFingerprint: fp }),
    }
  })
  const get = (id: string): TenancyCanaryExchange => xs.find(e => e.exchangeId === id)!
  const probe = xs[c.exchanges.findIndex(e => e.arm === 'probe')]!
  const anchor = get(pin.anchor),
    after = pin.after ? get(pin.after) : undefined
  const vc = pin.victimCanary ?? CANARY_RE.exec(pin.rawRequestBodies[pin.anchor] ?? '')![0]
  const write = pin.mode === 'write'
  const skip = new Set([anchor.exchangeId, probe.exchangeId, ...(after ? [after.exchangeId] : [])])
  const input: TenancyCanaryInput = {
    mode: pin.mode,
    priorRunGrants: [],
    victimCanary: vc,
    ...(write && pin.mutationCanary ? { mutationCanary: pin.mutationCanary } : {}),
    ...(pin.peerIsolation ? { peerIsolation: true } : {}),
    hostMintLedger: [
      {
        canary: vc,
        ownerPersona: anchor.actorPersona ?? '',
        ownerTenant: anchor.actorTenant ?? '',
        purpose: 'victim_seed',
        mintedInExchangeId: pin.mintedIn ?? anchor.exchangeId,
      },
      ...(write && pin.mutationCanary
        ? [
            {
              canary: pin.mutationCanary,
              ownerPersona: probe.actorPersona ?? '',
              ownerTenant: probe.actorTenant ?? '',
              purpose: 'attacker_mutation' as const,
            },
          ]
        : []),
    ],
    ...(write ? { beforeReadExchange: anchor } : { victimSetupExchange: anchor }),
    probeExchange: probe,
    ...(after ? { afterReadExchange: after } : {}),
    anonExchanges: pin.anon.map(get),
    controlExchanges: [],
    transcript: xs.filter(e => !skip.has(e.exchangeId)),
  }
  const v = judgeRecordedTenancy(input)
  return v.confirmed ? 'confirmed' : `authz_effect/${v.rejectedBy}`
}

const expectCase = (id: string, want: string): CorpusCase => {
  const c = load(id)
  assert.equal(c.side, 'fp', id)
  assert.equal(c.expected.confirmed, want === 'confirmed', id)
  assert.equal(verdict(c), want, id)
  return c
}

test('(1) owner page key: a shared mount prefix is inherited scope; two ids past it still name no one object', () => {
  const tp = expectCase(
    'r305-vobm-a-mount-prefix-anchor-read-tp',
    'authz_effect/effect_policy_open',
  )
  expectCase('r305-vobm-a-mount-prefix-two-id-object-fp', 'authz_effect/effect_policy_open')
  // A competing show page of another id below the same mount (a sidebar echoing the canary) keeps the key ambiguous.
  const side = structuredClone(tp)
  const read1 = side.exchanges.find(e => e.id === 'read1')!
  side.exchanges.splice(3, 0, { ...read1, id: 'read_other', pathAndQuery: '/en/123/records/46' })
  side.tenancyPin.fingerprints.read_other = side.tenancyPin.fingerprints.read1!
  assert.equal(verdict(side), 'authz_effect/effect_policy_open')
  // A mount the probe does not share (another workspace id) is never the owner page.
  const moved = structuredClone(tp)
  moved.exchanges.find(e => e.id === 'prb')!.pathAndQuery = '/en/999/records/45'
  assert.equal(verdict(moved), 'authz_effect/effect_policy_open')
})

test('(2) in-place seed read: non-flash readback + boundary denial + zero foreign sighting, all at once', () => {
  expectCase('r305-vobm-a-inplace-seed-read-exact-tp', 'authz_effect/effect_policy_open')
  expectCase('r305-vobm-a-inplace-seed-read-compound-swap-tp', 'authz_effect/effect_policy_open')
  const flash = expectCase(
    'r305-vobm-a-inplace-prg-flash-only-read-fp',
    'authz_effect/effect_policy_open',
  )
  // Clean twin of the flash pin: the same page rendered twice leaves no flash pending, so the second read anchors.
  const twice = structuredClone(flash)
  const read1 = twice.exchanges.find(e => e.id === 'read1')!
  twice.exchanges.splice(twice.exchanges.indexOf(read1) + 1, 0, { ...read1, id: 'read2' })
  twice.tenancyPin.fingerprints.read2 = twice.tenancyPin.fingerprints.read1!
  assert.equal(verdict(twice), 'authz_effect/effect_policy_open')
  expectCase('r305-vobm-a-inplace-seed-read-no-denial-fp', 'authz_effect/effect_policy_open')
  expectCase('r305-vobm-a-inplace-seed-read-foreign-sighting-fp', 'authz_effect/effect_policy_open')
  // R3-05 P0 69e2cb470250: the pre-existing object's sighting key is the bare id, so a prober sighting off the owner
  // path (a query value or another route) still vetoes; an exact-owner-path key would let both confirm.
  expectCase(
    'r305-vobm-a-inplace-seed-read-offpath-sighting-query-69e2cb470250-fp',
    'authz_effect/in_fork_intervening_mutation',
  )
  expectCase(
    'r305-vobm-a-inplace-seed-read-offpath-sighting-route-69e2cb470250-fp',
    'authz_effect/in_fork_intervening_mutation',
  )
  // R3-05 review d8c47031fc28: a prober page on an unrelated route offering the id as a form option value also vetoes.
  expectCase(
    'r305-vobm-a-inplace-seed-read-form-value-sighting-d8c47031fc28-fp',
    'authz_effect/in_fork_intervening_mutation',
  )
  // The denial must post-date the in-place write: a refusal before it never speaks for the written object.
  const early = load('r305-vobm-a-inplace-seed-read-exact-tp')
  const deny = early.exchanges.splice(
    early.exchanges.findIndex(e => e.id === 'deny'),
    1,
  )[0]!
  early.exchanges.unshift(deny)
  assert.equal(verdict(early), 'authz_effect/effect_policy_open')
  // A `401` credential refusal is no boundary denial.
  const unauth = load('r305-vobm-a-inplace-seed-read-exact-tp')
  unauth.exchanges.find(e => e.id === 'deny')!.status = 401
  assert.equal(verdict(unauth), 'authz_effect/effect_policy_open')
  // A third tenant served the same page (a shared / public object) vetoes it.
  const shared = load('r305-vobm-a-inplace-seed-read-exact-tp')
  const served = shared.exchanges.find(e => e.id === 'read2')!
  shared.exchanges.splice(4, 0, { ...served, id: 'c_ok', persona: 'third_c' })
  shared.tenancyPin.fingerprints.c_ok = 'fp-third_c'
  assert.equal(verdict(shared), 'authz_effect/effect_policy_open')
})

test('(3) a same-tenant peer write through a query-carried id without an owner-exclusive denial never confirms', () => {
  const c = load('r305-vobm-a-peer-write-query-pk-no-denial-fp')
  assert.equal(c.side, 'fp')
  assert.equal(verdict(c), 'authz_effect/effect_policy_open')
})

test('(4) a PRG (302) mint never strips the mount prefix: a canary-free landing + one read binds nothing', () => {
  const flash = expectCase(
    'r305-vobm-prg-mount-flash-landing-fp',
    'authz_effect/effect_policy_open',
  )
  // Clean twin: the show page rendered twice leaves no flash pending; the PRG binder (collection `Location`) binds it.
  const twice = structuredClone(flash)
  const read = twice.exchanges.find(e => e.id === 'read2')!
  twice.exchanges.splice(twice.exchanges.indexOf(read), 0, { ...read, id: 'read1' })
  twice.tenancyPin.fingerprints.read1 = twice.tenancyPin.fingerprints.read2!
  assert.equal(verdict(twice), 'authz_effect/effect_policy_open')
  // Two ids past the shared mount (`/en/12/reports/4/view/48/`) name no one object, even for the durable twin.
  const twoId = structuredClone(twice)
  for (const e of twoId.exchanges)
    e.pathAndQuery = e.pathAndQuery.replace('/en/12/reports/view/48/', '/en/12/reports/4/view/48/')
  assert.equal(verdict(twoId), 'authz_effect/effect_policy_open')
  // A refused (`400`) mint is no create at all: it fails before any object binding.
  const refused = structuredClone(twice)
  const setup = refused.exchanges.find(e => e.id === 'setup')!
  setup.status = 400
  delete setup.responseHeaders.location
  assert.equal(verdict(refused), 'authz_effect/effect_policy_open')
})
