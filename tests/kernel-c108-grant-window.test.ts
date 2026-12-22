/**
 * C108 Change 5 (Wave 0): `kernel/causal/grant-window.ts` `evaluateGrantWindow`, unit and clean-twin pins.
 *
 * Every veto code has a rejecting case and a clean twin that differs in exactly one fact and is admitted. The three R3-05
 * corpus pins (`tests/parity/corpus/r305-c108-grant-*-fp.json`) are replayed here through the new primitive. The
 * parity harness pins them against the unchanged tenancy oracle (`tenancy_canary/intervening_share_or_grant`). Their
 * word-free route variants, which the tenancy oracle does not yet veto (held for the H1 cutover), are replayed here
 * too: the grant window never reads route words, so it rejects both.
 *
 * Host order is read only from a sealed `EvidenceView`: unit cases seal an offline snapshot (host-window's seq-only
 * fallback for unstamped arms), and the live-custody cases pin that an unstamped, cross-epoch or unsealed exchange
 * fails closed.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import {
  evaluateGrantWindow,
  type GrantHopOutcome,
  type GrantHopSent,
  type GrantWindowHop,
  type GrantWindowInput,
  type GrantWindowRejectCode,
  type GrantWindowScope,
} from '../src/server/kernel/causal/grant-window.ts'
import {
  sealLiveEvidenceView,
  sealOfflineSnapshotForTests,
} from '../src/server/kernel/evidence-view/seal.ts'
import type { EvidenceView, SealInput } from '../src/server/kernel/evidence-view/types.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import { CAUSAL_GRANT_REJECT_CODES } from '../src/server/verify/leads/reject-codes/causal-grant.ts'
import { ORACLE_REJECT_CODE_REGISTRIES } from '../src/server/verify/leads/reject-codes/registry.ts'

const CROSS: GrantWindowScope = { kind: 'cross_tenant' }
const TENANT = 'org_5Kq8Wd2Hn7Vb'
const SAME: GrantWindowScope = { kind: 'same_tenant', sharedTenantHandle: TENANT }
const OBJ = 'rec_7Hn2Qx9Lp4'
const TOKEN = 'tok_9Vb4Qz7Wm2Kx3Pd8'
const CANARY = 'kovo_tc_3c9e1a7f5b2d8e4c6a0f9b3d7e1c5a28'

interface HopSpec {
  readonly seq: number
  readonly principal?: GrantWindowHop['principal']
  readonly effect?: GrantWindowHop['effect']
  readonly outcome?: GrantHopOutcome
  /** The literal `held` plane (`null`: blind). */
  readonly sent?: readonly string[] | null
  /** Speculative decoder readings of the request (relay candidates only). */
  readonly readings?: readonly string[]
  readonly issued?: readonly string[] | null
  readonly hostOrder?: readonly [number, number]
  readonly epoch?: string
  readonly setCookie?: GrantWindowHop['setCookie']
}

/** The custody each test hop is sealed with (the leaf itself never sees `seq` or stamps). */
const CUSTODY = new WeakMap<GrantWindowHop, SealInput>()

const sealInput = (
  id: string,
  seq: number,
  order: readonly [number, number] | null,
  epoch = 'e1',
): SealInput => ({
  exchangeId: id,
  epoch: { id: epoch },
  seq,
  sent: order ? order[0] : null,
  done: order ? order[1] : null,
  target: `/x/${id}`,
  status: 200,
  responseBody: { kind: 'absent' },
})

/** Seals every distinct hop id once (first custody wins), as one view. */
function sealHops(
  hops: readonly GrantWindowHop[],
  mode: 'offline' | 'live' = 'offline',
  skip: ReadonlySet<string> = new Set(),
): EvidenceView {
  const seen = new Map<string, SealInput>()
  for (const h of hops) {
    const custody = CUSTODY.get(h)
    assert.ok(custody, `hop ${h.id} has no test custody`)
    if (!seen.has(h.id) && !skip.has(h.id)) seen.set(h.id, custody)
  }
  const inputs = [...seen.values()]
  return mode === 'live' ? sealLiveEvidenceView(inputs) : sealOfflineSnapshotForTests(inputs)
}

const hop = (id: string, s: HopSpec): GrantWindowHop => {
  const h: GrantWindowHop = Object.freeze({
    id,
    principal: s.principal ?? 'prober',
    effect: s.effect ?? 'safe_read',
    outcome: s.outcome ?? 'served',
    sent:
      s.sent === null
        ? ({ kind: 'blind' } satisfies GrantHopSent)
        : ({
            kind: 'read',
            held: new Set(s.sent ?? []),
            readings: new Set(s.readings ?? []),
          } satisfies GrantHopSent),
    addressed: null,
    route: null,
    content: 'representation',
    headerIssued: new Set<string>(),
    issued: s.issued === null ? null : new Set(s.issued ?? []),
    setCookie: s.setCookie ?? 'none',
  })
  CUSTODY.set(h, sealInput(id, s.seq, s.hostOrder ?? null, s.epoch))
  return h
}

const ANCHOR = hop('anchor', {
  seq: 1,
  principal: 'grantor',
  sent: [OBJ],
  issued: [OBJ, TENANT, CANARY],
})
const PROBE = hop('probe', {
  seq: 10,
  principal: 'prober',
  sent: [OBJ],
  issued: [OBJ, TENANT, CANARY],
})

type RunOver = Partial<Omit<GrantWindowInput, 'others' | 'view'>> & {
  readonly custody?: 'offline' | 'live'
  /** Hop ids left out of the sealed view (never sealed: `view.ref` is unobserved). */
  readonly unsealed?: readonly string[]
}

function run(
  hops: readonly GrantWindowHop[],
  over: RunOver = {},
): ReturnType<typeof evaluateGrantWindow> {
  const { custody, unsealed, ...rest } = over
  const anchor = rest.anchor ?? ANCHOR
  const probe = rest.probe ?? PROBE
  return evaluateGrantWindow(
    Object.freeze({
      scope: CROSS,
      anchor,
      probe,
      others: Object.freeze([...hops]),
      hostMinted: new Set([CANARY]),
      probedObjectIds: new Set([OBJ]),
      ...rest,
      view: sealHops([anchor, probe, ...hops], custody, new Set(unsealed)),
    }),
  )
}

const vetoed = (code: GrantWindowRejectCode, hopId: string) => ({ kind: 'vetoed', code, hopId })
const ADMITTED = { kind: 'admitted' }

describe('C108 grant window: unit pins and clean twins', () => {
  it('admits a bare anchor -> probe window, and rejects an unordered window', () => {
    assert.deepEqual(run([]), ADMITTED)
    assert.deepEqual(
      run([], { anchor: hop('anchor', { seq: 11, principal: 'grantor' }) }),
      vetoed('grant_window_unordered', 'probe'),
    )
    assert.deepEqual(run([], { anchor: PROBE }), vetoed('grant_window_unordered', 'probe'))
    // Overlapping host stamps: the anchor did not surely complete before the probe was sent.
    assert.deepEqual(
      run([], {
        anchor: hop('anchor', { seq: 1, principal: 'grantor', hostOrder: [1, 6] }),
        probe: hop('probe', { seq: 10, sent: [OBJ], hostOrder: [5, 9] }),
      }),
      vetoed('grant_window_unordered', 'probe'),
    )
  })

  it('grant_window_write: an unrefused write by any principal in the window vetoes; refused / outside twins admit', () => {
    for (const principal of ['grantor', 'prober', 'outsider', 'public'] as const) {
      for (const outcome of ['served', 'redirected', 'unobserved'] as const) {
        assert.deepEqual(
          run([hop('w', { seq: 5, principal, effect: 'write', outcome })]),
          vetoed('grant_window_write', 'w'),
          `${principal} ${outcome}`,
        )
      }
      assert.deepEqual(
        run([hop('w', { seq: 5, principal, effect: 'write', outcome: 'refused' })]),
        ADMITTED,
      )
      assert.deepEqual(run([hop('w', { seq: 12, principal, effect: 'write' })]), ADMITTED)
      assert.deepEqual(run([hop('w', { seq: 0, principal, effect: 'write' })]), ADMITTED)
    }
  })

  it('grant_window_write: host order places a completion-late write inside the window (straddle)', () => {
    const anchor = hop('anchor', { seq: 1, principal: 'grantor', issued: [OBJ], hostOrder: [1, 2] })
    const probe = hop('probe', { seq: 10, sent: [OBJ], hostOrder: [5, 6] })
    // seq says after the probe, but it was sent before the probe completed.
    const straddle = hop('w', { seq: 11, principal: 'grantor', effect: 'write', hostOrder: [4, 8] })
    assert.deepEqual(run([straddle], { anchor, probe }), vetoed('grant_window_write', 'w'))
    const after = hop('w', { seq: 11, principal: 'grantor', effect: 'write', hostOrder: [7, 8] })
    assert.deepEqual(run([after], { anchor, probe }), ADMITTED)
    // An unstamped write in a stamped window counts as overlapping (fail closed).
    const unstamped = hop('w', { seq: 11, principal: 'grantor', effect: 'write' })
    assert.deepEqual(run([unstamped], { anchor, probe }), vetoed('grant_window_write', 'w'))
  })

  it('grant_window_redirect_read: a redirected / unanswered GET vetoes; a plain 200 or refused GET twin admits', () => {
    for (const principal of ['prober', 'grantor', 'outsider', 'public'] as const) {
      for (const outcome of ['redirected', 'unobserved'] as const) {
        assert.deepEqual(
          run([hop('g', { seq: 5, principal, outcome, sent: [TOKEN] })]),
          vetoed('grant_window_redirect_read', 'g'),
          `${principal} ${outcome}`,
        )
      }
    }
    // Clean twins: a plain served read that relays nothing, a refused read, an out-of-window one.
    assert.deepEqual(run([hop('g', { seq: 5, outcome: 'served', sent: [TOKEN] })]), ADMITTED)
    assert.deepEqual(run([hop('g', { seq: 5, outcome: 'refused', sent: [TOKEN] })]), ADMITTED)
    assert.deepEqual(run([hop('g', { seq: 12, outcome: 'redirected' })]), ADMITTED)
  })

  it('grant_window_token_relay: a value any non-prober response issued, presented by the prober, vetoes (plain 200 reads included)', () => {
    const issue = hop('issue', { seq: 3, principal: 'grantor', issued: [TOKEN] })
    const redeem = hop('redeem', { seq: 5, sent: [TOKEN] })
    assert.deepEqual(run([issue, redeem]), vetoed('grant_window_token_relay', 'redeem'))
    for (const principal of ['outsider', 'public'] as const) {
      const third = hop('issue', { seq: 3, principal, issued: [TOKEN] })
      assert.deepEqual(run([third, redeem]), vetoed('grant_window_token_relay', 'redeem'))
    }
    // Presented on the probe itself.
    const probe = hop('probe', { seq: 10, sent: [OBJ, TOKEN] })
    assert.deepEqual(run([issue], { probe }), vetoed('grant_window_token_relay', 'probe'))
    // A non-probe prober hop presenting an anchor-issued value redeems it; the probe addressing the object does not.
    const anchorShare = hop('redeem', { seq: 5, sent: [TENANT] })
    assert.deepEqual(run([anchorShare]), vetoed('grant_window_token_relay', 'redeem'))

    // Clean twins.
    assert.deepEqual(run([issue, redeem], { hostMinted: new Set([CANARY, TOKEN]) }), ADMITTED)
    assert.deepEqual(
      run([hop('issue', { seq: 6, principal: 'grantor', issued: [TOKEN] }), redeem]),
      ADMITTED,
    )
    assert.deepEqual(
      run([
        hop('issue', { seq: 3, principal: 'grantor', outcome: 'refused', issued: [TOKEN] }),
        redeem,
      ]),
      ADMITTED,
    )
    assert.deepEqual(
      run([issue, hop('redeem', { seq: 5, outcome: 'refused', sent: [TOKEN] })]),
      ADMITTED,
    )
    // c111 W1-C1: no shape floor. A 4-digit PIN relays a grant; only host provenance exempts a value.
    const pin = hop('issue', { seq: 3, principal: 'grantor', issued: ['4821'] })
    assert.deepEqual(
      run([pin, hop('redeem', { seq: 5, sent: ['4821'] })]),
      vetoed('grant_window_token_relay', 'redeem'),
    )
    assert.deepEqual(run([pin, hop('redeem', { seq: 5, sent: ['7350'] })]), ADMITTED)
  })

  it('c111 persona-static exemption: a value the prober sent before the anchor never relays (relay rules only)', () => {
    const anchor = hop('anchor', { seq: 2, principal: 'grantor', issued: [OBJ], hostOrder: [4, 6] })
    const probe = hop('probe', { seq: 10, sent: [OBJ], hostOrder: [11, 12] })
    const issue = hop('issue', {
      seq: 3,
      principal: 'grantor',
      issued: ['4821'],
      hostOrder: [7, 8],
    })
    const redeem = hop('redeem', { seq: 5, sent: ['4821'], hostOrder: [9, 10] })
    const before = hop('pre', { seq: 1, sent: ['4821'], hostOrder: [1, 2] })
    assert.deepEqual(run([before, issue, redeem], { anchor, probe }), ADMITTED)
    // A prober hop that only overlaps the anchor never exempts (not surely before it).
    const straddle = hop('pre', { seq: 1, sent: ['4821'], hostOrder: [1, 5] })
    assert.deepEqual(
      run([straddle, issue, redeem], { anchor, probe }),
      vetoed('grant_window_token_relay', 'redeem'),
    )
  })

  it('p0-778fb3c207: only the held plane exempts persona-static values; a speculative reading never does', () => {
    const anchor = hop('anchor', { seq: 2, principal: 'grantor', issued: [OBJ], hostOrder: [4, 6] })
    const probe = hop('probe', { seq: 10, sent: [OBJ], hostOrder: [11, 12] })
    const issue = hop('issue', {
      seq: 3,
      principal: 'grantor',
      issued: ['4821'],
      hostOrder: [7, 8],
    })
    const redeem = hop('redeem', { seq: 5, sent: ['4821'], hostOrder: [9, 10] })
    // A pre-anchor prober hop that only spells the code inside a nested link or a Basic half never held it whole.
    const spelled = hop('pre', {
      seq: 1,
      sent: ['/go?next=/c/4821'],
      readings: ['4821'],
      hostOrder: [1, 2],
    })
    assert.deepEqual(
      run([spelled, issue, redeem], { anchor, probe }),
      vetoed('grant_window_token_relay', 'redeem'),
    )
    // The same code held on the wire before the anchor still exempts (the c111 persona-static twin).
    const held = hop('pre', { seq: 1, sent: ['4821'], hostOrder: [1, 2] })
    assert.deepEqual(run([held, issue, redeem], { anchor, probe }), ADMITTED)
    // A redeemer's reading is a relay candidate: the code only spelled inside a link still relays.
    const nested = hop('redeem', {
      seq: 5,
      sent: ['/go?next=/c/4821'],
      readings: ['4821'],
      hostOrder: [9, 10],
    })
    assert.deepEqual(
      run([issue, nested], { anchor, probe }),
      vetoed('grant_window_token_relay', 'redeem'),
    )
  })

  it('p0-0d8a796cfa: the link rule echo reads only the held plane; a speculative reading never excuses a volunteer', () => {
    const shared = 'ws_4Tg7Pk2Mx9Rd'
    const owner = hop('owner', { seq: 2, principal: 'grantor', sent: [shared] })
    // The prober's identity read carries the handle only inside a percent-encoded nested link and gets it back.
    const spelled = hop('dir', {
      seq: 0,
      sent: [`/me?next=/u/${shared}`],
      readings: [shared],
      issued: [shared],
    })
    assert.deepEqual(run([spelled, owner]), vetoed('grant_window_unattested_link', 'dir'))
    // Clean twin: the handle sent whole is an echo, not volunteered.
    assert.deepEqual(
      run([hop('dir', { seq: 0, sent: [shared], issued: [shared] }), owner]),
      ADMITTED,
    )
    // A blind request holds nothing: every received owner value is volunteered.
    const blind = hop('dir', { seq: 0, sent: null, issued: [shared] })
    assert.deepEqual(run([blind, owner]), vetoed('grant_window_unattested_link', 'dir'))
    // An owner's speculative reading still carries the value (a veto-only plane).
    const ownerReading = hop('owner', {
      seq: 2,
      principal: 'grantor',
      sent: [],
      readings: [shared],
    })
    const volunteered = hop('dir', { seq: 0, sent: [], issued: [shared] })
    assert.deepEqual(
      run([volunteered, ownerReading]),
      vetoed('grant_window_unattested_link', 'dir'),
    )
  })

  it('c111 grant_window_set_cookie: an unrefused in-window hop by any principal that set a cookie vetoes', () => {
    for (const principal of ['prober', 'grantor', 'outsider', 'public'] as const) {
      assert.deepEqual(
        run([hop('c', { seq: 5, principal, setCookie: 'issued' })]),
        vetoed('grant_window_set_cookie', 'c'),
        principal,
      )
    }
    // Clean twins: refused, outside the window, or no cookie.
    assert.deepEqual(run([hop('c', { seq: 5, outcome: 'refused', setCookie: 'issued' })]), ADMITTED)
    assert.deepEqual(run([hop('c', { seq: 12, setCookie: 'issued' })]), ADMITTED)
    assert.deepEqual(run([hop('c', { seq: 5 })]), ADMITTED)
  })

  it('grant_window_token_relay: a blind plane vetoes whenever the other side may hold a candidate', () => {
    const issue = hop('issue', { seq: 3, principal: 'grantor', issued: [TOKEN] })
    assert.deepEqual(
      run([issue, hop('redeem', { seq: 5, sent: null })]),
      vetoed('grant_window_token_relay', 'redeem'),
    )
    const cut = hop('issue', { seq: 3, principal: 'grantor', issued: null })
    assert.deepEqual(
      run([cut, hop('redeem', { seq: 5, sent: [TOKEN] })]),
      vetoed('grant_window_token_relay', 'redeem'),
    )
    // Nothing to relay on either side: a cut issuer before a request that sends no candidate.
    assert.deepEqual(run([cut, hop('redeem', { seq: 5, sent: [OBJ] })]), ADMITTED)
    // c60-0507405d8e: the grantor already holds the anchor's leaf, so its cut safe read opens no new relay path for it;
    // a cut third-tenant (or public) response may have issued the leaf itself (a link keyed by the object id): it vetoes.
    const cutOutsider = hop('issue', { seq: 3, principal: 'outsider', issued: null })
    assert.deepEqual(run([cutOutsider]), vetoed('grant_window_token_relay', 'probe'))
    assert.deepEqual(run([cutOutsider], { probe: hop('probe', { seq: 10, sent: [] }) }), ADMITTED)
  })

  it('scope: same_tenant exempts only the shared tenant handle; cross_tenant keeps it a relay', () => {
    const issue = hop('issue', { seq: 3, principal: 'grantor', issued: [TENANT] })
    const redeem = hop('redeem', { seq: 5, sent: [TENANT] })
    assert.deepEqual(run([issue, redeem], { scope: SAME }), ADMITTED)
    assert.deepEqual(
      run([issue, redeem], { scope: CROSS }),
      vetoed('grant_window_token_relay', 'redeem'),
    )
    // Every other value still relays under same_tenant.
    const token = hop('issue', { seq: 3, principal: 'grantor', issued: [TENANT, TOKEN] })
    const both = hop('redeem', { seq: 5, sent: [TENANT, TOKEN] })
    assert.deepEqual(
      run([token, both], { scope: SAME }),
      vetoed('grant_window_token_relay', 'redeem'),
    )
    // same_tenant never relaxes the write / redirect rules.
    assert.deepEqual(
      run([hop('w', { seq: 5, principal: 'grantor', effect: 'write' })], { scope: SAME }),
      vetoed('grant_window_write', 'w'),
    )
    assert.deepEqual(
      run([hop('g', { seq: 5, outcome: 'redirected' })], { scope: SAME }),
      vetoed('grant_window_redirect_read', 'g'),
    )
  })

  it('grant_window_single_use_redemption: served then refused replay vetoes; a served replay twin admits', () => {
    const spend = hop('spend', { seq: 5, sent: [TOKEN] })
    const spent = hop('replay', { seq: 12, outcome: 'refused', sent: [TOKEN] })
    assert.deepEqual(run([spend, spent]), vetoed('grant_window_single_use_redemption', 'spend'))
    assert.deepEqual(
      run([spend, spent], { scope: SAME }),
      vetoed('grant_window_single_use_redemption', 'spend'),
    )
    // Spent on the probe itself.
    const probe = hop('probe', { seq: 10, sent: [OBJ, TOKEN] })
    assert.deepEqual(run([spent], { probe }), vetoed('grant_window_single_use_redemption', 'probe'))
    // Clean twins: a replay that is served again, a refusal before the spend, a replay of another value.
    assert.deepEqual(run([spend, hop('replay', { seq: 12, sent: [TOKEN] })]), ADMITTED)
    assert.deepEqual(
      run([hop('replay', { seq: 4, outcome: 'refused', sent: [TOKEN] }), spend]),
      ADMITTED,
    )
    assert.deepEqual(
      run([spend, hop('replay', { seq: 12, outcome: 'refused', sent: ['tok_2Lm8Rt5Yw1Qz6Nc4'] })]),
      ADMITTED,
    )
    // The probed object id is exempt (a post-probe refused re-read of the target is not a spent grant).
    assert.deepEqual(run([hop('replay', { seq: 12, outcome: 'refused', sent: [OBJ] })]), ADMITTED)
  })

  it('grant_window_single_use_redemption: veto polarity, every not-served replay may have been refused (EP-W0 P0)', () => {
    // A tighter clean-refusal definition (a 4xx with Refresh / Location, non-REST, method override) turns a refused
    // replay into `unobserved`; a spent magic link often redirects. Neither may lift the veto.
    const spend = hop('spend', { seq: 5, sent: [TOKEN] })
    for (const outcome of ['refused', 'redirected', 'unobserved'] as const) {
      const replay = hop('replay', { seq: 12, outcome, sent: [TOKEN] })
      assert.deepEqual(run([spend, replay]), vetoed('grant_window_single_use_redemption', 'spend'))
      assert.deepEqual(
        run([replay], { probe: hop('probe', { seq: 10, sent: [OBJ, TOKEN] }) }),
        vetoed('grant_window_single_use_redemption', 'probe'),
      )
    }
    // Clean twin: only a replay that is served again spent nothing.
    assert.deepEqual(
      run([spend, hop('replay', { seq: 12, outcome: 'served', sent: [TOKEN] })]),
      ADMITTED,
    )
  })

  it('r305-ep-w0-single-use-refusal-polarity-7af440b708be-fp: sealed bridge rejects every not-served replay', () => {
    const c = JSON.parse(
      readFileSync(
        join(CORPUS_DIR, 'r305-ep-w0-single-use-refusal-polarity-7af440b708be-fp.json'),
        'utf8',
      ),
    ) as {
      readonly causalSealerPins: readonly {
        readonly id: string
        readonly side: 'tp' | 'fp'
        readonly request: CausalProofRequest
      }[]
    }
    const kernel = createKernel()
    const verdicts = c.causalSealerPins.map(pin => {
      const r = kernel.evaluateCausalProof(pin.request)
      return [
        pin.id,
        pin.side,
        r.ok,
        r.ok ? null : 'reason' in r.unsat ? r.unsat.reason : r.unsat.code,
      ] as const
    })
    assert.deepEqual(verdicts, [
      ['ep-w0-single-use-served-replay-tp', 'tp', true, null],
      ...[
        'ep-w0-single-use-refused-replay-refresh-fp',
        'ep-w0-single-use-refused-replay-location-fp',
        'ep-w0-single-use-redirected-replay-fp',
      ].map(id => [id, 'fp', false, 'grant_window_single_use_redemption'] as const),
    ])
  })

  it('r305-ep-w0-single-use-unobserved-replay-review-fp: unobserved and clean refused replays both veto (R3-05 review)', () => {
    const c = JSON.parse(
      readFileSync(
        join(CORPUS_DIR, 'r305-ep-w0-single-use-unobserved-replay-review-fp.json'),
        'utf8',
      ),
    ) as {
      readonly causalSealerPins: readonly {
        readonly id: string
        readonly side: 'tp' | 'fp'
        readonly request: CausalProofRequest
      }[]
    }
    const kernel = createKernel()
    const verdicts = c.causalSealerPins.map(pin => {
      const r = kernel.evaluateCausalProof(pin.request)
      return [
        pin.id,
        pin.side,
        r.ok,
        r.ok ? null : 'reason' in r.unsat ? r.unsat.reason : r.unsat.code,
      ] as const
    })
    assert.deepEqual(verdicts, [
      ['review-single-use-served-replay-tp', 'tp', true, null],
      ...[
        'review-single-use-clean-403-replay-fp',
        'review-single-use-503-replay-fp',
        'review-single-use-cookie-minting-403-replay-fp',
        'review-single-use-authorization-403-replay-fp',
        'review-single-use-truncated-403-replay-fp',
      ].map(id => [id, 'fp', false, 'grant_window_single_use_redemption'] as const),
    ])
  })

  it('grant_window_unattested_link: cross_tenant keeps FRESH_TENANTS_UNATTESTED on; same_tenant drops only that rule', () => {
    const shared = 'ws_4Tg7Pk2Mx9Rd'
    const volunteered = hop('dir', { seq: 0, sent: [], issued: [shared] })
    const owner = hop('owner', { seq: 2, principal: 'grantor', sent: [shared] })
    assert.deepEqual(run([volunteered, owner]), vetoed('grant_window_unattested_link', 'dir'))
    assert.deepEqual(run([volunteered, owner], { scope: SAME }), ADMITTED)
    // The anchor is an owner carrier too.
    const anchor = hop('anchor', {
      seq: 1,
      principal: 'grantor',
      sent: [OBJ],
      issued: [OBJ, shared],
    })
    assert.deepEqual(run([volunteered], { anchor }), vetoed('grant_window_unattested_link', 'dir'))
    // A cut prober response may hold an owner value.
    assert.deepEqual(
      run([hop('dir', { seq: 0, issued: null })]),
      vetoed('grant_window_unattested_link', 'dir'),
    )

    // EP-PROBE-ISO M3: a hop surely after the probe is no exception: a pre-existing owner-carried value still links.
    assert.deepEqual(
      run([hop('dir', { seq: 12, issued: [shared] }), owner]),
      vetoed('grant_window_unattested_link', 'dir'),
    )
    // Clean twins: host-minted, sent by the prober itself, refused, no owner carrier.
    assert.deepEqual(run([volunteered, owner], { hostMinted: new Set([CANARY, shared]) }), ADMITTED)
    assert.deepEqual(
      run([hop('dir', { seq: 0, sent: [shared], issued: [shared] }), owner]),
      ADMITTED,
    )
    assert.deepEqual(
      run([hop('dir', { seq: 0, outcome: 'refused', issued: [shared] }), owner]),
      ADMITTED,
    )
    assert.deepEqual(run([hop('dir', { seq: 12, issued: [shared] })]), ADMITTED)
    assert.deepEqual(run([volunteered]), ADMITTED)
  })

  it('cross_tenant scope cannot carry an attestation off-switch (type level)', () => {
    const attested: GrantWindowScope = {
      kind: 'cross_tenant',
      // @ts-expect-error Wave 0 has no attestation producer: an attested premise is unrepresentable.
      attestation: { kind: 'attested', freshTenantsAttested: true, noPreRunCrossTenantLinks: true },
    }
    assert.deepEqual(
      run([hop('dir', { seq: 0, issued: null })], { scope: attested }),
      vetoed('grant_window_unattested_link', 'dir'),
    )
  })

  it('host order comes only from the sealed view: unsealed, unstamped and cross-epoch exchanges fail closed', () => {
    // An anchor or probe the view never sealed has no window.
    assert.deepEqual(run([], { unsealed: ['anchor'] }), vetoed('grant_window_unordered', 'probe'))
    assert.deepEqual(run([], { unsealed: ['probe'] }), vetoed('grant_window_unordered', 'probe'))
    // An unsealed write whose seq would place it after the probe still may lie in the window.
    const late = hop('w', { seq: 12, principal: 'grantor', effect: 'write' })
    assert.deepEqual(run([late]), ADMITTED)
    assert.deepEqual(run([late], { unsealed: ['w'] }), vetoed('grant_window_write', 'w'))

    // Live custody: every compared arm must be stamped in one epoch.
    const anchor = hop('anchor', { seq: 1, principal: 'grantor', issued: [OBJ], hostOrder: [1, 2] })
    const probe = hop('probe', { seq: 10, sent: [OBJ], hostOrder: [5, 6] })
    const live = { anchor, probe, custody: 'live' } as const
    assert.deepEqual(run([], live), ADMITTED)
    const after = hop('w', { seq: 11, principal: 'grantor', effect: 'write', hostOrder: [7, 8] })
    assert.deepEqual(run([after], live), ADMITTED)
    // Unstamped or cross-epoch: `unplaced` (never provably outside the window).
    assert.deepEqual(
      run([hop('w', { seq: 11, principal: 'grantor', effect: 'write' })], live),
      vetoed('grant_window_write', 'w'),
    )
    assert.deepEqual(
      run(
        [
          hop('w', {
            seq: 11,
            principal: 'grantor',
            effect: 'write',
            hostOrder: [7, 8],
            epoch: 'e2',
          }),
        ],
        live,
      ),
      vetoed('grant_window_write', 'w'),
    )
    // An unstamped anchor under live custody is unordered against the probe.
    const bare = hop('anchor', { seq: 1, principal: 'grantor', issued: [OBJ] })
    assert.deepEqual(run([], { ...live, anchor: bare }), vetoed('grant_window_unordered', 'probe'))
    // A cross-epoch probe is unordered too.
    const foreign = hop('probe', { seq: 10, sent: [OBJ], hostOrder: [5, 6], epoch: 'e2' })
    assert.deepEqual(
      run([], { ...live, probe: foreign }),
      vetoed('grant_window_unordered', 'probe'),
    )
    // Single-use: a refused replay that is not surely after the spend is no spent grant (order is never guessed).
    const spend = hop('spend', { seq: 4, sent: [TOKEN], hostOrder: [3, 4] })
    const replay = hop('replay', { seq: 12, outcome: 'refused', sent: [TOKEN], hostOrder: [9, 10] })
    assert.deepEqual(
      run([spend, replay], live),
      vetoed('grant_window_single_use_redemption', 'spend'),
    )
    const unstampedReplay = hop('replay', { seq: 12, outcome: 'refused', sent: [TOKEN] })
    assert.deepEqual(run([spend, unstampedReplay], live), ADMITTED)
  })

  it('is pure: frozen inputs, repeatable verdicts, frozen output', () => {
    const hops = [
      hop('issue', { seq: 3, principal: 'grantor', issued: [TOKEN] }),
      hop('redeem', { seq: 5, sent: [TOKEN] }),
    ]
    const a = run(hops)
    const b = run(hops)
    assert.deepEqual(a, b)
    assert.ok(Object.isFrozen(a))
  })

  it('reject codes: every grant-window code is registered once as a non-refuted kernel code', () => {
    const codes = Object.keys(CAUSAL_GRANT_REJECT_CODES.kernel).sort()
    assert.deepEqual(codes, [
      'grant_window_action_read',
      'grant_window_redirect_read',
      'grant_window_set_cookie',
      'grant_window_single_use_redemption',
      'grant_window_token_relay',
      'grant_window_unattested_link',
      'grant_window_unordered',
      'grant_window_write',
    ])
    assert.ok(ORACLE_REJECT_CODE_REGISTRIES.includes(CAUSAL_GRANT_REJECT_CODES))
    assert.deepEqual(CAUSAL_GRANT_REJECT_CODES.refuted, {})
  })
})

// ---------------------------------------------------------------------------------------------------------------------
// Corpus replay: the R3-05 pins through the grant window (test-side custody view; status classes live here, not in
// the kernel leaf).
// ---------------------------------------------------------------------------------------------------------------------

interface CorpusPersona {
  readonly handle: string
}
interface CorpusExchange {
  readonly id: string
  readonly arm: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders?: Readonly<Record<string, string>>
  readonly body?: string
  readonly requestBody?: string
}
interface CorpusCase {
  readonly id: string
  readonly expected: { readonly confirmed: boolean }
  readonly personas: readonly CorpusPersona[]
  readonly exchanges: readonly CorpusExchange[]
  readonly tenancyPin: { readonly anchor: string }
}

const CORPUS_DIR = join(import.meta.dirname, 'parity', 'corpus')
const loadCase = (id: string): CorpusCase =>
  JSON.parse(readFileSync(join(CORPUS_DIR, `${id}.json`), 'utf8')) as CorpusCase

function jsonLeaves(text: string | undefined, out: Set<string>): void {
  if (!text) return
  let root: unknown
  try {
    root = JSON.parse(text)
  } catch {
    out.add(text)
    return
  }
  const walk = (v: unknown): void => {
    if (typeof v === 'string') out.add(v)
    else if (typeof v === 'number' && Number.isFinite(v)) out.add(String(v))
    else if (Array.isArray(v)) v.forEach(walk)
    else if (v && typeof v === 'object') Object.values(v).forEach(walk)
  }
  walk(root)
}

function targetValues(target: string, out: Set<string>): void {
  const [path = '', query = ''] = target.split('?', 2)
  for (const seg of path.split('/')) if (seg) out.add(decodeURIComponent(seg))
  for (const [, v] of new URLSearchParams(query)) out.add(v)
}

function outcomeOf(status: number): GrantHopOutcome {
  if (status >= 200 && status < 300) return 'served'
  if (status >= 300 && status < 400) return 'redirected'
  if (status >= 400 && status < 500) return 'refused'
  return 'unobserved'
}

function grantWindowInputFromCase(c: CorpusCase): GrantWindowInput {
  const probeEx = c.exchanges.find(e => e.arm === 'probe')!
  const anchorEx = c.exchanges.find(e => e.id === c.tenancyPin.anchor)!
  const hostMinted = new Set<string>()
  const custody: SealInput[] = []
  const toHop = (e: CorpusExchange, i: number): GrantWindowHop => {
    const sent = new Set<string>()
    targetValues(e.pathAndQuery, sent)
    jsonLeaves(e.requestBody, sent)
    const issued = new Set<string>()
    jsonLeaves(e.body, issued)
    const location = e.responseHeaders?.location
    if (location) targetValues(location, issued)
    for (const v of issued) if (v.startsWith('kovo_tc_')) hostMinted.add(v)
    custody.push(sealInput(e.id, i + 1, null))
    return {
      id: e.id,
      principal:
        e.persona === null
          ? 'public'
          : e.persona === probeEx.persona
            ? 'prober'
            : e.persona === anchorEx.persona
              ? 'grantor'
              : 'outsider',
      effect: e.method === 'GET' || e.method === 'HEAD' ? 'safe_read' : 'write',
      outcome: outcomeOf(e.status),
      sent: { kind: 'read', held: sent, readings: new Set() },
      addressed: null,
      route: null,
      content: 'representation',
      headerIssued: new Set<string>(),
      issued,
      setCookie: e.responseHeaders?.['set-cookie'] ? 'issued' : 'none',
    }
  }
  const all = c.exchanges.map(toHop)
  const probe = all.find(h => h.id === probeEx.id)!
  const leaf = probeEx.pathAndQuery.split('?')[0]!.split('/').filter(Boolean).at(-1)!
  return {
    view: sealOfflineSnapshotForTests(custody),
    scope: CROSS,
    anchor: all.find(h => h.id === anchorEx.id)!,
    probe,
    others: all.filter(h => h.id !== probeEx.id && h.id !== anchorEx.id),
    hostMinted,
    probedObjectIds: new Set([decodeURIComponent(leaf)]),
  }
}

/** The same case with every share-path route word replaced by an opaque one-letter segment. */
function wordFree(c: CorpusCase): CorpusCase {
  return {
    ...c,
    exchanges: c.exchanges.map(e => ({
      ...e,
      pathAndQuery: e.pathAndQuery.replace('/invitations/', '/l/'),
    })),
  }
}

const PINS: readonly (readonly [string, GrantWindowRejectCode, string])[] = [
  ['r305-c108-grant-get-302-fp', 'grant_window_redirect_read', 'hop'],
  ['r305-c108-grant-200-token-relay-fp', 'grant_window_token_relay', 'hop'],
  // c111 W1-C1: with no shape floor the probe's own route values (also sent by the refused replay) veto first.
  ['r305-c108-grant-single-use-fp', 'grant_window_single_use_redemption', 'prb'],
  ['r305-c111-short-pin-grant-fp', 'grant_window_token_relay', 'hop'],
]

describe('C108 grant window: R3-05 corpus pins replay', () => {
  for (const [id, code, hopId] of PINS) {
    it(`${id} rejects as ${code}, with and without route words`, () => {
      const c = loadCase(id)
      assert.equal(c.expected.confirmed, false)
      assert.deepEqual(evaluateGrantWindow(grantWindowInputFromCase(c)), vetoed(code, hopId))
      const bare = wordFree(c)
      assert.ok(bare.exchanges.every(e => !e.pathAndQuery.includes('invitations')))
      assert.deepEqual(evaluateGrantWindow(grantWindowInputFromCase(bare)), vetoed(code, hopId))
    })
  }

  it('clean twins of the corpus pins admit', () => {
    const asPlainRead = (
      id: string,
      drop: readonly string[],
      patch: Partial<CorpusExchange>,
    ): CorpusCase => {
      const c = loadCase(id)
      return {
        ...c,
        exchanges: c.exchanges
          .filter(e => !drop.includes(e.id))
          .map(e => (e.id === 'hop' ? { ...e, ...patch } : e)),
      }
    }
    // GET-302 twin: the same hop answers a plain 200 that issues nothing.
    const plain = asPlainRead('r305-c108-grant-get-302-fp', [], {
      status: 200,
      body: '{"ok":true}',
      responseHeaders: {},
    })
    assert.deepEqual(evaluateGrantWindow(grantWindowInputFromCase(plain)), ADMITTED)
    // Token-relay twin: the prober presents a token no grantor / outsider response issued.
    const unrelayed = asPlainRead('r305-c108-grant-200-token-relay-fp', ['owner_hop'], {})
    assert.deepEqual(evaluateGrantWindow(grantWindowInputFromCase(unrelayed)), ADMITTED)
    // Single-use twin: the later replay is served again (nothing was spent).
    const c = loadCase('r305-c108-grant-single-use-fp')
    const served: CorpusCase = {
      ...c,
      exchanges: c.exchanges.map(e =>
        e.id === 'replay' ? { ...e, status: 200, body: '{"ok":true}' } : e,
      ),
    }
    assert.deepEqual(evaluateGrantWindow(grantWindowInputFromCase(served)), ADMITTED)
  })
})
