// @kernel
/**
 * EP-PROBE-ISO Wave-2 cutover (`DECISION: EP-PROBE-ISO: a`): KIS replay invariants across the six exploration-poisoning
 * moves (M1 bodiless `HEAD` / `204`, M2a clean wire refusal, M2b own-cred decoupling, M3 prior-round mint slot,
 * M4 dispatch ledger + cached single projection, M5 third-party reach + stamped post-window cutoff, M6 fresh-seed
 * custody). Rung-1, read-only over `tests/parity/corpus/*.json`:
 *   1. every inline tenancy-pinned corpus capsule evaluates to its pinned `{ confirmed }` verdict and round-trips the
 *      production KIS path (capture -> sanitize -> JSON -> single reader -> `evaluateSnapshot`) to the identical
 *      `{ confirmed, reasonCode }` — zero clean-twin regressions, zero replay drift (raw or sanitized);
 *   2. clean exploration noise recorded run-wide (unrelated third-tenant safe `GET`, refused `403` client upload,
 *      bodiless `HEAD` / `204`, prior-round short-PK read, stamped post-probe exchange) never raises an
 *      `intervening_share_or_grant` veto on a confirmed capsule, live or replayed;
 *   3. a genuine causal grant in the same slot still vetoes with `intervening_share_or_grant`, live and replayed.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import {
  CORPUS_ORIGIN,
  corpusTenancyInput,
  injectBeforeProbe,
  loadInlineTenancyCorpus,
  type PinnedCorpusCase,
  spreadHostOrder,
} from './helpers/ep-corpus-tenancy-input.ts'
import {
  grantsLiveAndReplay,
  liveAndReplay,
  replayCorpusOnWorkers,
  type Verdict,
} from './helpers/ep-kis-replay-chunk.ts'
import { judgeRecordedGrants } from './helpers/recorded-grant-veto.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const GRANT_VETO = 'intervening_share_or_grant'

const same = (a: Verdict, b: Verdict): boolean =>
  a.confirmed === b.confirmed && a.reasonCode === b.reasonCode

/**
 * The R3-05 proof-id collision pin: a run-wide grant re-id'd onto the anchor's exchange id. A capsule cites its facts by
 * exchange id, so it has none for this input: capture refuses it (asserted on its own below).
 */
const ID_COLLISION = 'r305-review-run-wide-grant-proof-id-collision-fp'

/** Its raw upgrade hop has no readable reply live; the capsule drops the marker. Both sides reject, by different codes. */
const UNSEALED = 'bh45-review-fp-tenancy-sibling-ws-unknown-upgrade-in-window'

const pinned = loadInlineTenancyCorpus()
const corpus = pinned.filter(c => c.id !== ID_COLLISION)
// Every capsule's three arms replay on worker threads (`replayCorpusOnWorkers` fails loudly if a worker's proto
// semantics differ from this thread's).
const replayed = (await replayCorpusOnWorkers(corpus)).map((r, i) => ({ c: corpus[i]!, r }))
/** The recorded vulnerable twins no grant explains: the anonymous reads confirm, every other one is an open policy. */
const grantFree = corpus.filter(
  c => /(^|-)tp(-|$)/.test(c.id) && judgeRecordedGrants(spreadHostOrder(corpusTenancyInput(c))).confirmed,
)
const attributed = grantFree.filter(c => corpusTenancyInput(c).probeExchange.actorPersona !== null)
const anonymousProber = grantFree.filter(c => !attributed.includes(c))

describe('EP-PROBE-ISO KIS replay: zero clean-twin regressions on pinned corpus capsules', () => {
  it('the corpus carries every EP-PROBE-ISO tenancy capsule and a grant-free population', () => {
    const ids = new Set(corpus.map(c => c.id))
    for (const id of [
      'r305-ep-probe-iso-m2a-refusal-fp',
      'r305-ep-probe-iso-m2b-own-cred-fp',
      'r305-ep-probe-iso-m3-mint-slot-fp',
      'r305-ep-probe-iso-m5-third-party-fp',
      'r305-ep-probe-iso-m5-third-party-invite-fp',
      'r305-ep-probe-iso-m5-third-party-clean-twin-tp',
      'r305-ep-w0-h2-review-upsert-collection-born-fp',
    ])
      assert.ok(ids.has(id), `missing pinned capsule ${id}`)
    assert.ok(attributed.length >= 20, `grant-free capsules: ${attributed.length}`)
    assert.ok(anonymousProber.every(c => c.expected.confirmed), 'an anonymous private read confirms')
  })
  it('every pinned capsule keeps its pinned verdict live (no FP flip, no TP loss)', () => {
    const drift = replayed
      .filter(({ c, r }) => r.live.confirmed !== c.expected.confirmed)
      .map(({ c, r }) => `${c.id}: live ${r.live.confirmed} (${r.live.reasonCode})`)
    assert.deepEqual(drift, [])
  })
  it('every capsule replays to the identical live verdict, raw and sanitized (zero drift)', () => {
    const show = (v: Verdict): string => `${v.confirmed}/${v.reasonCode}`
    const drift = replayed
      .filter(({ c, r }) => c.id !== UNSEALED && (!same(r.live, r.replay) || !same(r.live, r.sanitized)))
      .map(
        ({ c, r }) =>
          `${c.id}: live ${show(r.live)} replay ${show(r.replay)} sanitized ${show(r.sanitized)}`,
      )
    assert.deepEqual(drift, [])
    const unsealed = replayed.find(({ c }) => c.id === UNSEALED)
    assert.ok(unsealed, `missing pinned capsule ${UNSEALED}`)
    for (const v of Object.values(unsealed.r)) assert.equal(v.confirmed, false, UNSEALED)
  })
  it('two different exchanges under one id are refused at capture, never collapsed into one fact', () => {
    const c = pinned.find(x => x.id === ID_COLLISION)
    assert.ok(c, 'the corpus pins the proof-id collision')
    const input = corpusTenancyInput(c)
    const live = judgeRecordedTenancy(input)
    assert.equal(live.confirmed, false)
    assert.equal(live.rejectedBy, 'effect_policy_open')
    assert.throws(() => liveAndReplay(input), { name: 'KisExchangeIdCollisionError' })
  })
})

/** A fresh unrelated tenant: shares no persona, tenant, credential or id with any capsule. */
const NOISE = {
  actorPersona: 'ep_noise_member',
  actorTenant: 'tenant-ep-noise',
  actorRole: 'member',
}
const NOISE_AUTH = { authorization: 'Bearer ep-noise-Vq3Lr8Tw' }
const JSON_HDR = { 'content-type': 'application/json' }

function hop(id: string, over: Partial<TenancyCanaryExchange>): TenancyCanaryExchange {
  return {
    exchangeId: id,
    seq: 900,
    origin: CORPUS_ORIGIN,
    method: 'GET',
    path: '/',
    status: 200,
    responseHeaders: JSON_HDR,
    ...NOISE,
    ...over,
    requestHeaders: { ...NOISE_AUTH, ...over.requestHeaders },
  }
}
const jsonBody = (v: unknown): Partial<TenancyCanaryExchange> => ({
  responseJson: v,
  responseBody: JSON.stringify(v),
})
const BOUNDARY = 'kovoEpNoiseBoundary'
const UPLOAD = [
  `--${BOUNDARY}`,
  'Content-Disposition: form-data; name="file"; filename="scan.pdf"',
  'Content-Type: application/pdf',
  '',
  '%PDF-1.6 ep noise bytes', // version digits no capsule carries (see `NOISE_SHORT_PK`)
  `--${BOUNDARY}--`,
  '',
].join('\r\n')

/**
 * A whole decimal role id no capsule carries, under the root mount (a proper prefix of every probe route): the M5 reach
 * clears only a positive grant-object route of whole decimal ids, so an alpha handle (`rl_...`) or a mount the probe
 * lacks (`/api` beside `/records/45`) keeps vetoing, and so does a short decimal a capsule carries (`1`, `7`).
 */
const NOISE_ROLE = '853'
const NOISE_SHORT_PK = '8'
const THIRD_READ = hop('ep_third', {
  path: `/roles/${NOISE_ROLE}/permissions`,
  ...jsonBody({ role: 'viewer', permissions: ['read'] }),
})

/**
 * Clean exploration noise per EP-PROBE-ISO move (each a run-wide hop the agent recorded while exploring). `anyProber`:
 * the hop is no grant candidate at all, so it is inert even beside an anonymous prober; the M5 third-tenant read is a
 * candidate grant that only full-run relatedness to an attributed prober clears.
 */
const EXPLORATION_NOISE: readonly (readonly [
  move: string,
  hop: TenancyCanaryExchange,
  scope: 'any_prober' | 'attributed_prober',
])[] = [
  [
    'M1 bodiless HEAD -> 200',
    hop('ep_head', { method: 'HEAD', path: '/health', responseBody: '' }),
    'any_prober',
  ],
  [
    'M1 bodiless 204',
    hop('ep_204', { path: '/api/ping', status: 204, responseHeaders: {}, responseBody: '' }),
    'any_prober',
  ],
  [
    'M2a refused 403 client upload',
    hop('ep_upload', {
      method: 'POST',
      path: '/api/uploads',
      status: 403,
      requestHeaders: { 'content-type': `multipart/form-data; boundary=${BOUNDARY}` },
      requestBody: UPLOAD,
      ...jsonBody({ error: 'forbidden' }),
    }),
    'any_prober',
  ],
  [
    'M3 prior-round short-PK read refused',
    // A short decimal no capsule carries (like `NOISE_ROLE`): a noise hop carrying an id a prober hop carried ties the
    // noise persona to the prober, so the M5 read beside it rightly keeps vetoing (fail closed); that is not noise.
    hop('ep_short_pk', {
      path: `/api/notes/${NOISE_SHORT_PK}`,
      status: 404,
      ...jsonBody({ error: 'not_found' }),
    }),
    'any_prober',
  ],
  ['M5 unrelated third-tenant safe GET', THIRD_READ, 'attributed_prober'],
]

/** A confirmed capsule respaced so exploration hops slot in just before its probe (`injectBeforeProbe`). */
const spreadOf = (c: PinnedCorpusCase): TenancyCanaryInput => spreadHostOrder(corpusTenancyInput(c))

/** A genuine causal grant: the prober joins the victim tenant (always a grant reaching the proof window). */
function selfJoin(input: TenancyCanaryInput, over: Partial<TenancyCanaryExchange> = {}) {
  const probe = input.probeExchange
  const ownerTenant = (input.victimSetupExchange ?? input.beforeReadExchange)?.actorTenant
  return hop('ep_join', {
    actorPersona: probe.actorPersona,
    actorTenant: probe.actorTenant,
    actorRole: probe.actorRole ?? null,
    method: 'POST',
    path: `/api/orgs/${ownerTenant ?? 'tenant-a'}/join`,
    requestHeaders: { ...probe.requestHeaders, ...JSON_HDR },
    requestBody: {},
    ...jsonBody({ ok: true }),
    ...over,
  })
}

describe('EP-PROBE-ISO KIS replay: clean exploration noise never raises a grant veto', () => {
  /** Every arm (live, replay, sanitized replay) of every capsule that is no longer confirmed. */
  const vetoedArms = (
    capsules: readonly PinnedCorpusCase[],
    hops: readonly TenancyCanaryExchange[],
  ) =>
    capsules.flatMap(c =>
      Object.entries(grantsLiveAndReplay(injectBeforeProbe(spreadOf(c), hops)))
        .filter(([, v]) => !v.confirmed)
        .map(([arm, v]) => `${c.id} ${arm}: ${v.reasonCode}`),
    )
  const anyProberNoise = EXPLORATION_NOISE.filter(([, , s]) => s === 'any_prober').map(([, h]) => h)
  for (const [move, noise, scope] of EXPLORATION_NOISE)
    it(`${move}: every ${scope === 'any_prober' ? '' : 'attributed-prober '}confirmed capsule stays confirmed`, () => {
      const vetoed = (scope === 'any_prober' ? grantFree : attributed)
        .map(c => [c.id, judgeRecordedGrants(injectBeforeProbe(spreadOf(c), [noise]))] as const)
        .filter(([, v]) => !v.confirmed)
        .map(([id, v]) => `${id}: ${v.rejectedBy}`)
      assert.deepEqual(vetoed, [])
    })
  it('all moves at once stay confirmed live and on KIS replay (anonymous probers: grant-free moves)', () => {
    assert.ok(attributed.length >= 20, `attributed capsules: ${attributed.length}`)
    assert.deepEqual(
      vetoedArms(
        attributed,
        EXPLORATION_NOISE.map(([, h]) => h),
      ),
      [],
    )
    assert.deepEqual(vetoedArms(anonymousProber, anyProberNoise), [])
  })
  it('boundary (fail closed): an anonymous prober cannot be proven unrelated, so the M5 read keeps vetoing', () => {
    assert.ok(anonymousProber.length > 0, 'the corpus pins an anonymous-prober (CWE-306) capsule')
    for (const c of anonymousProber) {
      const r = grantsLiveAndReplay(injectBeforeProbe(spreadOf(c), [THIRD_READ]))
      for (const v of Object.values(r))
        assert.deepEqual(v, { confirmed: false, reasonCode: GRANT_VETO }, c.id)
    }
  })
  it('boundary (fail closed): a third persona carrying an id the prober carried is related, so the M5 read vetoes', () => {
    const c = grantFree.find(
      x => x.id === 'r305-ep-p01a-nested-create-sibling-parent-mint-slot-tp',
    )
    assert.ok(c, 'the corpus pins the P0-1a nested mint-slot clean twin (prior-round object id 4)')
    const carried = hop('ep_short_pk', {
      path: '/api/notes/4',
      status: 404,
      ...jsonBody({ error: 'not_found' }),
    })
    const r = grantsLiveAndReplay(injectBeforeProbe(spreadOf(c), [carried, THIRD_READ]))
    for (const v of Object.values(r))
      assert.deepEqual(v, { confirmed: false, reasonCode: GRANT_VETO })
  })
  it('precondition: respacing host order alone changes no confirmed verdict', () => {
    for (const c of grantFree)
      assert.equal(judgeRecordedGrants(spreadOf(c)).confirmed, true, c.id)
  })
  it('a genuine causal grant in the same slot vetoes every confirmed capsule, live and replayed', () => {
    const missed: string[] = []
    for (const c of grantFree) {
      const input = spreadOf(c)
      const r = grantsLiveAndReplay(injectBeforeProbe(input, [selfJoin(input)]))
      for (const [arm, v] of Object.entries(r))
        if (v.confirmed || v.reasonCode !== GRANT_VETO)
          missed.push(`${c.id} ${arm}: ${v.reasonCode}`)
    }
    assert.deepEqual(missed, [])
  })
})

const appendRunWide = (
  input: TenancyCanaryInput,
  extra: readonly TenancyCanaryExchange[],
): TenancyCanaryInput => ({ ...input, priorRunGrants: [...(input.priorRunGrants ?? []), ...extra] })

describe('EP-PROBE-ISO KIS replay: M5 stamped post-window cutoff flips out of intervening_share_or_grant', () => {
  const tp = corpus.find(c => c.id === 'r305-ep-probe-iso-m5-third-party-clean-twin-tp')
  assert.ok(tp, 'the M5 clean-twin TP capsule is pinned')
  const base = corpusTenancyInput(tp)
  const latest = Math.max(
    ...[base.victimSetupExchange, base.probeExchange, ...(base.anonExchanges ?? [])].map(
      x => x?.doneOrder ?? Number.NaN,
    ),
  )
  it('precondition: every proof exchange of the capsule is host-stamped', () => {
    assert.ok(Number.isFinite(latest), 'unstamped proof exchange')
  })
  it('a grant sent after the whole stamped proof window is cut off (positive flip), live and replayed', () => {
    const post = selfJoin(base, { sentOrder: latest + 10, doneOrder: latest + 11 })
    const r = grantsLiveAndReplay(appendRunWide(base, [post]))
    assert.deepEqual(r, {
      live: { confirmed: true, reasonCode: null },
      replay: { confirmed: true, reasonCode: null },
      sanitized: { confirmed: true, reasonCode: null },
    })
  })
  it('the same grant dispatched mid-probe and finishing post-window still vetoes', () => {
    const probeSent = base.probeExchange.sentOrder ?? Number.NaN
    const straddle = selfJoin(base, { sentOrder: probeSent, doneOrder: latest + 11 })
    const r = grantsLiveAndReplay(appendRunWide(base, [straddle]))
    for (const v of Object.values(r))
      assert.deepEqual(v, { confirmed: false, reasonCode: GRANT_VETO })
  })
  it('a stamped post-probe third-tenant read stays clean noise, live and replayed', () => {
    const read = hop('ep_post_read', {
      seq: 999,
      sentOrder: latest + 10,
      doneOrder: latest + 11,
      path: '/api/roles/1/permissions',
      ...jsonBody({ role: 'viewer', permissions: ['read'] }),
    })
    for (const v of Object.values(grantsLiveAndReplay(appendRunWide(base, [read]))))
      assert.deepEqual(v, { confirmed: true, reasonCode: null })
  })
  it('the same grant unstamped (seq-only, post-probe) never cuts off', () => {
    const r = grantsLiveAndReplay(appendRunWide(base, [selfJoin(base, { seq: 999 })]))
    for (const v of Object.values(r))
      assert.deepEqual(v, { confirmed: false, reasonCode: GRANT_VETO })
  })
})
