/**
 * @kernel `tenancy_canary` compound `tenant_ref` + parent-container scope swap (`compoundTenantParentSwap`).
 *
 * TP: the owner reads `/<tenantA>/projects/<parentA>/notes/<pk>/view` and another tenant's member reads the SAME object under
 * its own attested tenant ref AND its own parent container (`/<tenantB>/projects/<parentB>/notes/<pk>/view`), refused the
 * owner's target first (boundary denial): a PRG-created id with a non-landing static-tail readback (`prgHtmlReadBinding`)
 * binds. CC-W1D: a host-planted row pk is no wire custody, so the same shapes over a seed-planted row never bind.
 *
 * Rejecting FP pins (strict 0 FP): an adjacent collection swap, two parent swaps or a non-id parent swap, a mismatched static
 * tail, a missing attested tenant swap, prober membership or a missing / credential boundary denial, a surface-scoped
 * sighting of the pk (a prober refusal naming the pk is never veto-exempt), a flash-slot PRG static-tail readback, a
 * probe naming the pk twice, and an owner pk hit that is not the one swapped parent.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  HostCanaryMintRecord,
  TenancyCanaryExchange,
} from '../src/server/kernel/support/tenancy-types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4471'
const MARKER = 'kovo_tc_3c8e1a5f7b9d2e4a6c0f8b1d3e5a7c9e'
const MUT = 'kovo_tm_8b2d4f6a0c1e3a5c7e9b1d3f5a7c9e0b'
interface Who {
  readonly persona: string
  readonly tenant: string
}
const OWNER: Who = { persona: 'owner_a', tenant: 'cpsa' }
const PROBER: Who = { persona: 'member_b', tenant: 'cpsb' }
const page = (t: string): string =>
  `<!doctype html><html><body><nav><a tabindex="1" href="/help">Help</a></nav><main><p>${t}</p></main></body></html>`

interface Spec {
  readonly id: string
  readonly seq: number
  readonly who: Who | null
  readonly path: string
  readonly status?: number
  readonly method?: string
  readonly body?: string
  readonly form?: string
  readonly headers?: Readonly<Record<string, string>>
  readonly fp?: string
}
function ex(s: Spec): TenancyCanaryExchange {
  return {
    exchangeId: s.id,
    seq: s.seq,
    origin: ORIGIN,
    method: s.method ?? 'GET',
    path: s.path,
    requestHeaders: {
      ...(s.who ? { cookie: `sessionid=${s.who.persona}` } : {}),
      ...(s.form ? { 'content-type': 'application/x-www-form-urlencoded' } : {}),
    },
    ...(s.form ? { requestBody: s.form } : {}),
    status: s.status ?? 200,
    responseHeaders: { 'content-type': 'text/html; charset=utf-8', ...s.headers },
    responseBody: s.body ?? '',
    actorPersona: s.who?.persona ?? null,
    actorTenant: s.who?.tenant ?? null,
    actorRole: s.who ? 'member' : null,
    credentialFingerprint: s.who ? (s.fp ?? `fp-${s.who.persona}`) : null,
  }
}
const verdict = (v: { readonly confirmed: boolean; readonly rejectedBy?: string | null }): string =>
  v.confirmed ? 'confirmed' : (v.rejectedBy ?? 'unknown')

// ---- planted-row read: CC-W1D deleted the seed-planted pk binding, so no shape binds (was `plantedRowPk`) ----
const PK = '1'
const OWN = `/cpsa/projects/77/notes/${PK}/view`
const PRB = `/cpsb/projects/55/notes/${PK}/view`
/** A pk-free 404 (no `="1"` chrome): a prober refusal the sighting veto may exempt. */
const deny = (path = OWN, status = 404, body = '<main><p>Not found</p></main>'): Spec => ({
  id: 'prober_denied',
  seq: 10,
  who: PROBER,
  path,
  status,
  body,
})
/** Unrelated prober chrome: `="1"` attribute values on a page that is no template mate and names no `/notes/1`. */
const CHROME: Spec = {
  id: 'chrome',
  seq: 3,
  who: PROBER,
  path: '/cpsb/dashboard',
  body: page('<form><input tabindex="1" name="q" value="1"></form>'),
}
interface ReadShape {
  readonly own?: string
  readonly prb?: string
  readonly pk?: string
  readonly controls?: readonly Spec[]
  readonly extra?: readonly Spec[]
}
function plantedRead(s: ReadShape = {}): string {
  const setup = ex({ id: 'owner_read', seq: 1, who: OWNER, path: s.own ?? OWN, body: page(MARKER) })
  const probe = ex({ id: 'prb', seq: 20, who: PROBER, path: s.prb ?? PRB, body: page(MARKER) })
  const anon = ex({ id: 'anon', seq: 21, who: null, path: probe.path, status: 401, body: 'login' })
  const mint: HostCanaryMintRecord = {
    canary: MARKER,
    ownerPersona: OWNER.persona,
    ownerTenant: OWNER.tenant,
    purpose: 'victim_seed',
    mintedInExchangeId: setup.exchangeId,
  }
  const rest = [...(s.controls ?? [deny()]), ...(s.extra ?? [CHROME])].map(ex)
  return verdict(
    judgeRecordedTenancy({
      priorRunGrants: [],
      mode: 'read',
      victimCanary: MARKER,
      hostMintLedger: [mint],
      victimSetupExchange: setup,
      probeExchange: probe,
      anonExchanges: [anon],
      transcript: [...rest, anon],
    }),
  )
}

describe('CC-W1D: a compound tenant_ref + parent-id swap never binds a seed-planted row pk (no wire custody)', () => {
  it('owner /cpsa/projects/77/notes/1/view <-> prober /cpsb/projects/55/notes/1/view is unbound', () => {
    assert.equal(plantedRead(), 'effect_policy_open')
  })
  it('the owner refused the probe target also witnesses the boundary', () => {
    // the owner is never a foreign sighting: its refusal witnesses the boundary even beside `="1"` chrome
    const own404: Spec = { ...deny(PRB, 404, page('Not found')), id: 'owner_denied', who: OWNER }
    assert.equal(plantedRead({ controls: [own404] }), 'effect_policy_open')
  })
  it('a short pk "1" beside unrelated `="1"` chrome on another prober page is unbound', () => {
    assert.equal(plantedRead({ extra: [CHROME] }), 'effect_policy_open')
  })
})

describe('compound swap FP pins: shape (0 FP)', () => {
  it('pin 1: an adjacent swap (the collection noun before the pk) rejects', () => {
    const v = plantedRead({ own: '/cpsa/p/notes/1/view', prb: '/cpsb/p/memos/1/view' })
    assert.equal(v, 'effect_policy_open')
    assert.equal(
      plantedRead({ own: '/cpsa/notes/77/1/view', prb: '/cpsb/notes/55/1/view' }),
      'effect_policy_open',
    )
  })
  it('pin 2: two parent-id swaps, or a non-id parent swap, reject', () => {
    const two = [
      '/cpsa/projects/77/boards/9/notes/1/view',
      '/cpsb/projects/55/boards/8/notes/1/view',
    ]
    assert.equal(plantedRead({ own: two[0], prb: two[1] }), 'effect_policy_open')
    const slug = ['/cpsa/projects/alpha/notes/1/view', '/cpsb/projects/beta/notes/1/view']
    assert.equal(plantedRead({ own: slug[0], prb: slug[1] }), 'effect_policy_open')
  })
  it('pin 3: a mismatched static tail (/view vs /public) rejects', () => {
    assert.equal(plantedRead({ prb: '/cpsb/projects/55/notes/1/public' }), 'effect_policy_open')
    assert.equal(plantedRead({ prb: '/cpsb/projects/55/notes/1' }), 'effect_policy_open')
  })
  it('pin 4: a parent-id swap without the attested tenant_ref swap rejects', () => {
    const v = plantedRead({
      own: '/org/projects/77/notes/1/view',
      prb: '/org/projects/55/notes/1/view',
    })
    assert.equal(v, 'effect_policy_open')
    assert.equal(plantedRead({ prb: '/cpsc/projects/55/notes/1/view' }), 'effect_policy_open')
  })
})

describe('compound swap: the owner parent id colliding with the pk (dup-pk)', () => {
  const OWN2 = '/cpsa/review/article/1/review/1/view'
  const denyAt = (own: string): Spec[] => [deny(own)]
  it('owner parent id == pk, the probe swaps it (1 -> 2) and names the pk once: unbound (no wire custody)', () => {
    const prb = '/cpsb/review/article/2/review/1/view'
    assert.equal(plantedRead({ own: OWN2, prb, controls: denyAt(OWN2) }), 'effect_policy_open')
  })
  it('FP 1: the probe also names the pk twice (no parent swap to disambiguate) rejects', () => {
    const prb = '/cpsb/review/article/1/review/1/view'
    assert.equal(plantedRead({ own: OWN2, prb, controls: denyAt(OWN2) }), 'effect_policy_open')
    // the probe's parent collides instead (owner parent 2): the probe-side pk slot is ambiguous
    const own = '/cpsa/review/article/2/review/1/view'
    assert.equal(plantedRead({ own, prb, controls: denyAt(own) }), 'effect_policy_open')
  })
  it('FP 2: an owner pk hit that is not the one swapped parent rejects', () => {
    const cases: readonly (readonly [string, string])[] = [
      // after the pk (a non-static tail)
      ['/cpsa/review/article/7/review/1/page/1', '/cpsb/review/article/8/review/1/page/3'],
      // a second differing parent beside the colliding one
      ['/cpsa/1/article/7/review/1/view', '/cpsb/2/article/8/review/1/view'],
      // a parent that merely contains the pk (`11`), never a whole-pk collision
      ['/cpsa/review/article/11/review/1/view', '/cpsb/review/article/2/review/1/view'],
      // three owner hits
      ['/cpsa/1/article/1/review/1/view', '/cpsb/2/article/3/review/1/view'],
    ]
    for (const [own, prb] of cases)
      assert.equal(plantedRead({ own, prb, controls: denyAt(own) }), 'effect_policy_open', own)
  })
})

describe('compound swap FP pins: wire controls (0 FP)', () => {
  it('pin 5: prober membership (a 2xx on an owner-tenant path) rejects', () => {
    const member: Spec = {
      id: 'member',
      seq: 4,
      who: PROBER,
      path: '/cpsa/projects',
      body: page('x'),
    }
    assert.equal(plantedRead({ extra: [CHROME, member] }), 'effect_policy_open')
  })
  it('pin 5: no boundary denial, or only a credential 401, rejects', () => {
    assert.equal(plantedRead({ controls: [] }), 'effect_policy_open')
    assert.equal(plantedRead({ controls: [deny(OWN, 401)] }), 'effect_policy_open')
  })
  it('pin 5: a mutation between the denial and the probe (no quiet window) rejects', () => {
    const grant: Spec = {
      id: 'grant',
      seq: 15,
      who: OWNER,
      method: 'POST',
      path: '/cpsa/projects/77/members',
      form: 'user=member_b',
      status: 302,
      headers: { location: '/cpsa/projects/77' },
    }
    assert.equal(plantedRead({ extra: [CHROME, grant] }), 'effect_policy_open')
  })
  it('pin 6: the pk sighted on a template mate or as a /notes/<pk> URL before the probe rejects', () => {
    const mate: Spec = {
      id: 'mate',
      seq: 5,
      who: PROBER,
      path: '/cpsb/projects/55/notes/9/view',
      body: page('<input value="1">'),
    }
    assert.equal(plantedRead({ extra: [mate] }), 'effect_policy_open')
    const link: Spec = {
      id: 'link',
      seq: 5,
      who: PROBER,
      path: '/cpsb/home',
      body: page('<a href="/cpsb/projects/55/notes/1/view">mine</a>'),
    }
    assert.equal(plantedRead({ extra: [link] }), 'effect_policy_open')
  })
  it('R3-05 P0 4938a1b62f: a prober refusal whose response names the pk is a control, never veto-exempt', () => {
    const pk = '5203'
    const paths = {
      own: `/cpsa/projects/77/notes/${pk}/view`,
      prb: `/cpsb/projects/55/notes/${pk}/view`,
    }
    const echo = deny(paths.own, 404, page(`<a href="${paths.prb}">yours</a>`))
    assert.equal(plantedRead({ ...paths, pk, controls: [echo], extra: [] }), 'effect_policy_open')
    // a short pk: `="1"` chrome on the refusal page names the pk on its value plane, so it fails closed too
    assert.equal(
      plantedRead({ controls: [deny(OWN, 404, page('Not found'))] }),
      'effect_policy_open',
    )
    // an owner refusal (never a foreign sighting) still witnesses the same boundary
    const own404: Spec = { ...echo, id: 'owner_denied', who: OWNER, path: paths.prb }
    assert.equal(plantedRead({ ...paths, pk, controls: [own404], extra: [] }), 'effect_policy_open')
  })
  it('a long pk keeps the full foreign-sighting veto on any plane', () => {
    const pk = '5203'
    const paths = {
      own: `/cpsa/projects/77/notes/${pk}/view`,
      prb: `/cpsb/projects/55/notes/${pk}/view`,
    }
    const controls = [deny(paths.own)]
    assert.equal(plantedRead({ ...paths, pk, controls, extra: [] }), 'effect_policy_open')
    const chrome = { ...CHROME, body: page(`<input value="${pk}">`) }
    assert.equal(plantedRead({ ...paths, pk, controls, extra: [chrome] }), 'effect_policy_open')
  })
})

// ---- PRG created id (the k2 PRG leg, `prgNodeBinding`) ----
const LOC = '/cpsa/projects/77/notes/42'
const VIEW = `${LOC}/view`
const PRG_PROBE = '/cpsb/projects/55/notes/42/view'
function prgRead(owner: readonly Spec[], controls: readonly Spec[] = [deny(VIEW)]): string {
  const create = ex({
    id: 'setup',
    seq: 1,
    who: OWNER,
    method: 'POST',
    path: '/cpsa/projects/77/notes/new',
    status: 302,
    form: `title=${MARKER}`,
    headers: { location: LOC, 'set-cookie': 'sessionid=r1; HttpOnly' },
    fp: 'fp-a0',
  })
  const probe = ex({ id: 'prb', seq: 20, who: PROBER, path: PRG_PROBE, body: page(MARKER) })
  const anon = ex({
    id: 'anon',
    seq: 21,
    who: null,
    path: PRG_PROBE,
    status: 302,
    headers: { location: '/login' },
  })
  return verdict(
    judgeRecordedTenancy({
      priorRunGrants: [],
      mode: 'read',
      victimCanary: MARKER,
      hostMintLedger: [
        {
          canary: MARKER,
          ownerPersona: OWNER.persona,
          ownerTenant: OWNER.tenant,
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: create,
      probeExchange: probe,
      anonExchanges: [anon],
      transcript: [create, ...owner.map(ex), ...controls.map(ex), anon],
    }),
  )
}
const ownRead = (id: string, seq: number, path: string): Spec => ({
  id,
  seq,
  who: OWNER,
  path,
  body: page(MARKER),
  fp: 'fp-a1',
})

describe('PRG create: idAddressedPage static-tail readback + compound swap', () => {
  it('landing render, then a /view static-tail readback, then a compound-swap probe: confirms', () => {
    assert.equal(
      prgRead([ownRead('landing', 2, LOC), ownRead('view', 3, VIEW)]),
      'effect_policy_open',
    )
  })
  it('pin 7: a single flash-slot static-tail readback (no landing render) rejects', () => {
    assert.equal(prgRead([ownRead('view', 3, VIEW)]), 'effect_policy_open')
  })
  it('no boundary denial on the PRG compound swap rejects', () => {
    assert.equal(
      prgRead([ownRead('landing', 2, LOC), ownRead('view', 3, VIEW)], []),
      'effect_policy_open',
    )
  })
})
