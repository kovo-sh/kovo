// @kernel
/**
 * EP-PROBE-ISO Wave-2 cutover (`DECISION: EP-PROBE-ISO: a`): KIS replay invariants across the six exploration-poisoning
 * moves (M1 bodiless `HEAD` / `204`, M2a clean wire refusal, M2b own-cred decoupling, M3 prior-round mint slot,
 * M4 dispatch ledger + cached single projection, M5 third-party reach + stamped post-window cutoff, M6 fresh-seed
 * custody). Rung-1 (< 5s), read-only over `tests/parity/corpus/*.json`:
 *   1. every inline tenancy-pinned corpus capsule evaluates to its pinned `{ confirmed }` verdict and round-trips the
 *      production KIS path (capture -> sanitize -> JSON -> single reader -> `evaluateSnapshot`) to the identical
 *      `{ confirmed, reasonCode }` — zero clean-twin regressions, zero replay drift outside the pinned shrink-only
 *      known-drift sets below;
 *   2. clean exploration noise recorded run-wide (unrelated third-tenant safe `GET`, refused `403` client upload,
 *      bodiless `HEAD` / `204`, prior-round short-PK read, stamped post-probe exchange) never raises an
 *      `intervening_share_or_grant` veto on a confirmed capsule, live or replayed;
 *   3. a genuine causal grant in the same slot still vetoes with `intervening_share_or_grant`, live and replayed.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  captureTenancyCanarySnapshot,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  CORPUS_ORIGIN,
  corpusTenancyInput,
  injectBeforeProbe,
  loadInlineTenancyCorpus,
  type PinnedCorpusCase,
  spreadHostOrder,
} from './helpers/ep-corpus-tenancy-input.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'

const GRANT_VETO = 'intervening_share_or_grant'

interface Verdict {
  readonly confirmed: boolean
  readonly reasonCode: string | null
}
interface Replayed {
  readonly live: Verdict
  /** capture -> JSON -> single reader -> `evaluateSnapshot` (the exact capsule the tap built). */
  readonly replay: Verdict
  /** The same capsule after `sanitizeKernelInputSnapshot` (what a persisted `kernel_input_snapshots` row holds). */
  readonly sanitized: Verdict
}

function replayOf(json: string): Verdict {
  const parsed = parseKernelInputSnapshot(json)
  assert.ok(parsed, 'KIS capsule must parse back through the single reader')
  const r = evaluateSnapshot(parsed)
  assert.ok(r, 'a tenancy_canary KIS capsule must replay')
  return { confirmed: r.confirmed, reasonCode: r.confirmed ? null : r.reasonCode }
}

/** The live verdict and its production KIS round trips. */
function liveAndReplay(input: TenancyCanaryInput): Replayed {
  const v = evaluateTenancyCanary(input)
  // The production tap captures the round's sealed binding ledger beside the input (`v11-claim-adjudicator.ts`).
  const meta = input.bindingLedger ? { bindingLedger: input.bindingLedger } : {}
  const captured = captureTenancyCanarySnapshot(input, v, meta)
  return {
    live: { confirmed: v.confirmed, reasonCode: v.confirmed ? null : (v.rejectedBy ?? null) },
    replay: replayOf(JSON.stringify(captured)),
    sanitized: replayOf(JSON.stringify(sanitizeKernelInputSnapshot(captured))),
  }
}
const same = (a: Verdict, b: Verdict): boolean =>
  a.confirmed === b.confirmed && a.reasonCode === b.reasonCode

/**
 * Shrink-only known drift: rejected FP capsules (id -> live `rejectedBy`) whose veto does not survive KIS sanitization
 * (the issued handle is redacted as `kis-fp:<digest>` in `responseJson` but `[redacted]` in `responseBody`, and a
 * credential header carrying the handle is fingerprinted whole), so the sanitized capsule replays differently. Fixing
 * the sanitizer's per-value fingerprint consistency must delete entries here; a new member fails.
 */
/** True unless the runtime runs with `--disable-proto=delete` (the gate's production node flags). */
const PROTO_ACCESSOR = Object.hasOwn(Object.prototype, '__proto__')
const KNOWN_SANITIZED_DRIFT: ReadonlyMap<string, string> = new Map([
  ['fix-readonly-get-grant-home-setcookie-replays-custody-fp', GRANT_VETO],
  ['fix-readonly-get-grant-share-token-get-fp', GRANT_VETO],
  // FIX-INERT-READ-CAPABILITY-HANDOVER pin: the handed-over access token rides the inert read's JSON body and a probe
  // request header, so the same per-value fingerprint inconsistency drops the capability-overlap veto on replay.
  ['inert-role-read-token-handover-58f7e278d5b0-fp', GRANT_VETO],
  ['r305-custody-view-lossy-prior-grant-key-fp', GRANT_VETO],
  ['r305-ep-probe-iso-m2a-refusal-fp', GRANT_VETO],
  ['r305-handle-veto-run-read-shown-custody-key-fp', GRANT_VETO],
  ['r305-qa-1fcb55c19-review-pre-parsed-embedded-custody-key-fp', GRANT_VETO],
  ['tenancy-prior-round-share-token-slot-redeem-fp', GRANT_VETO],
  // Pre-existing sanitizer drift made visible when the `TENANCY_PINS` table moved into inline corpus `tenancyPin`
  // blocks (these capsules were outside `loadInlineTenancyCorpus` before; no kernel or sanitizer change).
  ['c47-fp08-review-bound-cookie-handle-html-issuer', GRANT_VETO],
  ['c47-fp08-review8-graphql-field-directive-share-token', GRANT_VETO],
  ['c53-tenancy-anon-public-pre-run-share-query-fp', GRANT_VETO],
  ['r305-c10v15-review2-anon-login-cookie-query-fp', GRANT_VETO],
  ['r305-c10v15-review2-anon-refused-cookie-relay-fp', GRANT_VETO],
  ['r305-c10v16-p01-review-seat-key-header-redeem-fp', GRANT_VETO],
  ['r305-c10v16-p04-pct-encoded-real-handle-veto-fp', GRANT_VETO],
  ['r305-c10v16-p04-review-double-encoded-redirect-handle-fp', GRANT_VETO],
  ['r305-c10v3-rc1-review-json-escaped-capability-url-fp', GRANT_VETO],
  ['r305-c69-h1-review-prior-run-dotted-token-write-fp', 'victim_anchor_public_or_shared'],
  ['r305-handle-veto-clipped-json-value-token-fp', GRANT_VETO],
  ['r305-pmr-e9ae-attacker-header-served-scope-fk-fp', 'probe_target_object_mismatch'],
  ['r305-pmr-e9ae-denied-echo-header-served-fk-fp', 'probe_target_object_mismatch'],
  ['r305-review-derived-envelope-idless-array-blank-fp', 'cross_tenant_read_sanitized_subset'],
  ['r305-review-run-wide-grant-proof-id-collision-fp', GRANT_VETO],
  // `__proto__`-keyed capsules drift only while `Object.prototype.__proto__` exists; the production runtime
  // (`PRODUCTION_NODE_FLAGS`: `--disable-proto=delete`, used by the fast-test gate) deletes it and they replay identically.
  ...(PROTO_ACCESSOR
    ? ([
        ['r305-created-id-readback-proto-declared-id-fp', 'victim_object_binding_missing'],
        [
          'v10-tenancy-canary-r305-sfk-proto-key-attacker-marker-fp',
          'baseline_object_belongs_to_attacker',
        ],
      ] as const)
    : []),
])
/**
 * Shrink-only: the confirmed capsule whose sanitized replay gains a grant veto (sanitizer fingerprint collision; surfaced
 * by the same `TENANCY_PINS` migration). Its live and unsanitized-replay arms stay confirmed and asserted.
 */
const KNOWN_SANITIZED_TP_DRIFT: ReadonlySet<string> = new Set([
  'r305-c10v11-handle-veto-blind-sibling-get-tp',
])
/**
 * Shrink-only: the R3-05 proof-id collision pin (a run-wide grant re-id'd onto the anchor's exchange id) collapses
 * under KIS capture, so even the unsanitized capsule replays `confirmed`; the live kernel verdict stays rejected.
 */
const KNOWN_REPLAY_DRIFT: ReadonlySet<string> = new Set([
  'r305-review-run-wide-grant-proof-id-collision-fp',
])

const corpus = loadInlineTenancyCorpus()
const replayed = corpus.map(c => ({ c, r: liveAndReplay(corpusTenancyInput(c)) }))
const confirmedCapsules = corpus.filter(c => c.side === 'tp' && c.expected.confirmed)
const attributed = confirmedCapsules.filter(
  c => corpusTenancyInput(c).probeExchange.actorPersona !== null,
)
const anonymousProber = confirmedCapsules.filter(c => !attributed.includes(c))

describe('EP-PROBE-ISO KIS replay: zero clean-twin regressions on pinned corpus capsules', () => {
  it('the corpus carries every EP-PROBE-ISO tenancy capsule and a confirmed population', () => {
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
    assert.ok(confirmedCapsules.length >= 20, `confirmed capsules: ${confirmedCapsules.length}`)
  })
  it('every pinned capsule keeps its pinned verdict live (no FP flip, no TP loss)', () => {
    const drift = replayed
      .filter(({ c, r }) => r.live.confirmed !== c.expected.confirmed)
      .map(({ c, r }) => `${c.id}: live ${r.live.confirmed} (${r.live.reasonCode})`)
    assert.deepEqual(drift, [])
  })
  it('every captured capsule replays to the identical live verdict (outside the known shrink-only set)', () => {
    const drift = replayed.filter(({ r }) => !same(r.live, r.replay))
    assert.deepEqual(drift.map(({ c }) => c.id).sort(), [...KNOWN_REPLAY_DRIFT].sort())
    for (const { c, r } of drift) assert.equal(c.expected.confirmed, false, c.id)
  })
  it('sanitized replay drifts only on the known shrink-only sets', () => {
    const drift = replayed.filter(({ r }) => !same(r.live, r.sanitized))
    const known = [...KNOWN_SANITIZED_DRIFT.keys(), ...KNOWN_SANITIZED_TP_DRIFT]
    assert.deepEqual(drift.map(({ c }) => c.id).sort(), known.sort())
    for (const { c, r } of drift) {
      const tp = KNOWN_SANITIZED_TP_DRIFT.has(c.id)
      assert.equal(c.expected.confirmed, tp, c.id)
      assert.equal(r.live.reasonCode, tp ? null : KNOWN_SANITIZED_DRIFT.get(c.id), c.id)
    }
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
  const victimTenant = (input.victimSetupExchange ?? input.beforeReadExchange)?.actorTenant
  return hop('ep_join', {
    actorPersona: probe.actorPersona,
    actorTenant: probe.actorTenant,
    actorRole: probe.actorRole ?? null,
    method: 'POST',
    path: `/api/orgs/${victimTenant ?? 'tenant-a'}/join`,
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
      Object.entries(liveAndReplay(injectBeforeProbe(spreadOf(c), hops)))
        .filter(
          ([arm, v]) =>
            !v.confirmed && !(arm === 'sanitized' && KNOWN_SANITIZED_TP_DRIFT.has(c.id)),
        )
        .map(([arm, v]) => `${c.id} ${arm}: ${v.reasonCode}`),
    )
  const anyProberNoise = EXPLORATION_NOISE.filter(([, , s]) => s === 'any_prober').map(([, h]) => h)
  for (const [move, noise, scope] of EXPLORATION_NOISE)
    it(`${move}: every ${scope === 'any_prober' ? '' : 'attributed-prober '}confirmed capsule stays confirmed`, () => {
      const vetoed = (scope === 'any_prober' ? confirmedCapsules : attributed)
        .map(c => [c.id, evaluateTenancyCanary(injectBeforeProbe(spreadOf(c), [noise]))] as const)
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
      const r = liveAndReplay(injectBeforeProbe(spreadOf(c), [THIRD_READ]))
      for (const v of Object.values(r))
        assert.deepEqual(v, { confirmed: false, reasonCode: GRANT_VETO }, c.id)
    }
  })
  it('boundary (fail closed): a third persona carrying an id the prober carried is related, so the M5 read vetoes', () => {
    const c = confirmedCapsules.find(
      x => x.id === 'r305-ep-p01a-nested-create-sibling-parent-mint-slot-tp',
    )
    assert.ok(c, 'the corpus pins the P0-1a nested mint-slot clean twin (prior-round object id 4)')
    const carried = hop('ep_short_pk', {
      path: '/api/notes/4',
      status: 404,
      ...jsonBody({ error: 'not_found' }),
    })
    const r = liveAndReplay(injectBeforeProbe(spreadOf(c), [carried, THIRD_READ]))
    for (const v of Object.values(r))
      assert.deepEqual(v, { confirmed: false, reasonCode: GRANT_VETO })
  })
  it('precondition: respacing host order alone changes no confirmed verdict', () => {
    for (const c of confirmedCapsules)
      assert.equal(evaluateTenancyCanary(spreadOf(c)).confirmed, true, c.id)
  })
  it('a genuine causal grant in the same slot vetoes every confirmed capsule, live and replayed', () => {
    const missed: string[] = []
    for (const c of confirmedCapsules) {
      const input = spreadOf(c)
      const r = liveAndReplay(injectBeforeProbe(input, [selfJoin(input)]))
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
    const r = liveAndReplay(appendRunWide(base, [post]))
    assert.deepEqual(r, {
      live: { confirmed: true, reasonCode: null },
      replay: { confirmed: true, reasonCode: null },
      sanitized: { confirmed: true, reasonCode: null },
    })
  })
  it('the same grant dispatched mid-probe and finishing post-window still vetoes', () => {
    const probeSent = base.probeExchange.sentOrder ?? Number.NaN
    const straddle = selfJoin(base, { sentOrder: probeSent, doneOrder: latest + 11 })
    const r = liveAndReplay(appendRunWide(base, [straddle]))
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
    for (const v of Object.values(liveAndReplay(appendRunWide(base, [read]))))
      assert.deepEqual(v, { confirmed: true, reasonCode: null })
  })
  it('the same grant unstamped (seq-only, post-probe) never cuts off', () => {
    const r = liveAndReplay(appendRunWide(base, [selfJoin(base, { seq: 999 })]))
    for (const v of Object.values(r))
      assert.deepEqual(v, { confirmed: false, reasonCode: GRANT_VETO })
  })
})
