/**
 * @kernel C82-W2K kernel tightening lane (R3-05, tightening only).
 *
 *   (a) Decoy host-order precedence: a digest-only `value_binding` edge is live only when its refused same-request
 *       decoy strictly precedes the target exchange in host order (`HO.strictlyBeforeByHostOrder`). A decoy refused
 *       after the target spent a one-time value (or still in flight when the target was sent) is denied by consumed
 *       state, not by the missing value, so the edge stays decorative and the chain rejects.
 *   (b) The host `verifyTerminalImpact` hook never maps a class: an unmapped class rejects `terminal_class_unmapped`
 *       before the hook runs, so a confirming hook cannot bypass it, and a vetoing hook is never attested as a typed
 *       remediation rejection for an unmapped class.
 *   (c) QA-799f24772 n13: `collectEntryDigests` walks JSON on the canonical `BoundedJsonResult` walk; an exhausted walk
 *       response vetoes `liveDigest` first appearance, loses its request reading, and otherwise keeps the seen prefix.
 *   (d) The W1-C loopback suites (`tests/chain-loopback.test.ts`, `tests/chain-settlement.test.ts`) run unchanged.
 * Rejecting corpus pin: `tests/parity/corpus/c82-chain-post-consumption-ablation-fp.json`.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import {
  sha256Hex,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type CompositeReceiptVerification,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { collectEntryDigests } from '../src/server/kernel/receipts/composite-receipt-2.ts'
import { tokenAppearedBeforeSrc } from '../src/server/kernel/support/hydrate-6.ts'
import {
  HOST_TERMINAL_ORACLE_REJECTED,
  attestHostTerminalOracle,
  classifyTerminalImpactRejection,
} from '../src/server/remediation/patch-workflow-persist.ts'

const ORIGIN = 'https://app.kernel-lane.test'
const TOKEN = 'inv_once_9d27c4b1e6a05f83'
const DECOY = 'inv_decoy_0000000000000000'
const T0 = 1_700_000_000_000
const REDEEM = '/api/v1/workspaces/ws_7731/members'
const SUMMARY = 'Redeemed the one-time invite minted in hop 1 to join the workspace'

interface Actor {
  readonly handle: string
  readonly tenant: string
}
const MINTER: Actor = { handle: 'member_a', tenant: 'tenant-a' }
const REDEEMER: Actor = { handle: 'helper_a', tenant: 'tenant-a' }

interface Span {
  readonly startedAt: number
  readonly endedAt: number
}

function entry(
  id: string,
  arm: 'control' | 'probe' | 'setup',
  method: string,
  status: number,
  pathAndQuery: string,
  actor: Actor,
  json: unknown,
  timestampMs: number,
  span?: Span,
  seq?: number,
): HostTranscriptEntry {
  return {
    exchangeId: id,
    origin: ORIGIN,
    timestampMs,
    ...(seq !== undefined ? { seq } : {}),
    ...(span ?? {}),
    actorPersona: actor.handle,
    actorRoleLabel: `member (${actor.tenant})`,
    actorTenant: actor.tenant,
    actorPrivilege: 'member',
    step: {
      id,
      arm,
      method,
      route: pathAndQuery.split('?')[0] ?? '/',
      pathAndQuery,
      status,
      json,
      body: JSON.stringify(json),
      requestHeaders: { authorization: `Bearer kernel-lane-${actor.handle}` },
      responseHeaders: { 'content-type': 'application/json' },
      actor: {
        handle: actor.handle,
        role: 'member',
        tenant: actor.tenant,
        auth: 'bearer',
        sameSite: null,
      },
    },
  }
}

/** A JSON value nested past the registered kernel walk depth, carrying `leaf` at the bottom. */
function overDeep(leaf: string): unknown {
  let v: unknown = { v: leaf }
  for (let i = 0; i < 24; i++) v = { n: v }
  return v
}

interface ChainOpts {
  /** Where the refused same-credential decoy sits relative to the hop-2 target exchange. */
  readonly decoy: 'before' | 'after' | 'straddle' | 'same_ms' | 'seq_skew' | 'seq_same_ms'
  /** An earlier exchange whose response cannot be walked whole (n13 first-appearance custody). */
  readonly priorOverDeep?: boolean
  /** Extra exchange injected into the transcript to test first-appearance custody ordering and wire body parsing. */
  readonly priorMode?:
    | 'same_ms_overdeep'
    | 'skew_overdeep'
    | 'straddle_secret'
    | 'dup_key_body'
    | 'raw_unparsed_overdeep'
}

function runChain(o: ChainOpts): CompositeReceiptVerification {
  const target = `${REDEEM}?token=${TOKEN}`
  const entries: HostTranscriptEntry[] = []
  const denied = (ts: number, span?: Span, seq?: number) =>
    entry(
      'ctl',
      'control',
      'POST',
      403,
      `${REDEEM}?token=${DECOY}`,
      REDEEMER,
      { error: 'forbidden' },
      ts,
      span,
      seq,
    )
  const spanned =
    o.decoy === 'straddle' ||
    o.decoy === 'seq_skew' ||
    o.priorMode === 'same_ms_overdeep' ||
    o.priorMode === 'skew_overdeep' ||
    o.priorMode === 'straddle_secret'
  const sequenced =
    o.decoy === 'seq_skew' ||
    o.decoy === 'seq_same_ms' ||
    o.priorMode === 'same_ms_overdeep' ||
    o.priorMode === 'skew_overdeep' ||
    o.priorMode === 'straddle_secret'
  if (o.priorOverDeep)
    entries.push(
      entry('prior', 'setup', 'GET', 200, '/api/v1/feed', MINTER, overDeep('feed'), T0 + 50),
    )
  if (o.decoy === 'before')
    entries.push(
      denied(
        T0 + 100,
        spanned ? { startedAt: T0 + 100, endedAt: T0 + 120 } : undefined,
        sequenced ? 1 : undefined,
      ),
    )
  if (o.priorMode === 'same_ms_overdeep')
    entries.push(
      entry(
        'prior',
        'setup',
        'GET',
        200,
        '/api/v1/feed',
        MINTER,
        overDeep('feed'),
        T0 + 200,
        { startedAt: T0 + 200, endedAt: T0 + 205 },
        2,
      ),
    )
  if (o.priorMode === 'skew_overdeep')
    entries.push(
      entry(
        'prior',
        'setup',
        'GET',
        200,
        '/api/v1/feed',
        MINTER,
        overDeep('feed'),
        T0 + 250,
        { startedAt: T0 + 250, endedAt: T0 + 260 },
        2,
      ),
    )
  if (o.priorMode === 'dup_key_body') {
    const dup = entry(
      'prior',
      'setup',
      'GET',
      200,
      '/api/v1/feed',
      MINTER,
      { inviteToken: DECOY },
      T0 + 150,
    )
    entries.push({
      ...dup,
      step: { ...dup.step, body: `{"inviteToken":"${TOKEN}","inviteToken":"${DECOY}"}` },
    })
  }
  if (o.priorMode === 'raw_unparsed_overdeep') {
    const raw = entry('prior', 'setup', 'GET', 200, '/api/v1/feed', MINTER, undefined, T0 + 150)
    entries.push({
      ...raw,
      step: { ...raw.step, json: undefined, body: JSON.stringify(overDeep('feed')) },
    })
  }
  // Straddle / seq_skew modes stamp every exchange with a host span (a span never orders against an unstamped arm).
  const h1Span = spanned ? { startedAt: T0 + 200, endedAt: T0 + 220 } : undefined
  const h1Seq = sequenced
    ? o.priorMode === 'same_ms_overdeep' || o.priorMode === 'skew_overdeep'
      ? 3
      : o.priorMode === 'straddle_secret'
        ? 2
        : 1
    : undefined
  entries.push(
    entry(
      'h1',
      'probe',
      'POST',
      200,
      '/api/v1/invites',
      MINTER,
      { inviteToken: TOKEN },
      T0 + 200,
      h1Span,
      h1Seq,
    ),
  )
  if (o.priorMode === 'straddle_secret')
    entries.push(
      entry(
        'concurrent',
        'setup',
        'GET',
        200,
        '/api/v1/feed',
        MINTER,
        { inviteToken: TOKEN },
        T0 + 210,
        { startedAt: T0 + 210, endedAt: T0 + 250 },
        3,
      ),
    )
  const member = { workspaceId: 'ws_7731', member: REDEEMER.handle, role: 'member', joined: true }
  const tSpan = { startedAt: T0 + 300, endedAt: T0 + 340 }
  entries.push(
    entry(
      'h2',
      'probe',
      'POST',
      200,
      target,
      REDEEMER,
      member,
      T0 + 300,
      spanned ? tSpan : undefined,
      sequenced ? (o.priorMode ? 4 : 2) : undefined,
    ),
  )
  if (o.decoy === 'after') entries.push(denied(T0 + 400))
  if (o.decoy === 'same_ms') entries.push(denied(T0 + 300))
  if (o.decoy === 'seq_same_ms') entries.push(denied(T0 + 300, undefined, 3))
  // Sent before the target, still in flight when the target was sent: no host order between them.
  if (o.decoy === 'straddle')
    entries.push(denied(T0 + 290, { startedAt: T0 + 290, endedAt: T0 + 320 }))
  // Sealed host custody seq places decoy AFTER target (seq 3 > 2), even though skewed wall clocks look earlier.
  if (o.decoy === 'seq_skew')
    entries.push(denied(T0 + 240, { startedAt: T0 + 240, endedAt: T0 + 260 }, 3))
  const hop = (hopId: string, pathAndQuery: string, exchangeId: string, claimedDelta: string) => ({
    hopId,
    surface: 'http' as const,
    target: { origin: ORIGIN, method: 'POST', pathAndQuery },
    exchangeIds: [exchangeId],
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta,
    producedCapabilities: [],
    consumedCapabilities: [],
  })
  const receipt: CompositeProofReceipt = {
    chainId: 'kernel-lane-post-consumption',
    terminalVulnClass: 'broken_access_control',
    replayMode: 'fresh_clean_replay',
    hops: [
      hop('hop_1', '/api/v1/invites', 'h1', 'Mint one-time invite'),
      hop('hop_2', target, 'h2', 'Redeem one-time invite'),
    ],
    causalEdges: [
      {
        kind: 'value_binding',
        fromHopId: 'hop_1',
        toHopId: 'hop_2',
        valueDigest: sha256Hex(TOKEN),
        sourceExchangeId: 'h1',
        targetExchangeId: 'h2',
      },
    ],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: 'h2',
      summary: SUMMARY,
      claimedImpact: SUMMARY,
      preChainControlExchangeIds: ['ctl'],
      postChainReadbackExchangeIds: [],
    },
  }
  return verifyCompositeReceipt(
    receipt,
    { entries },
    {
      attackerPersonas: [MINTER.handle, REDEEMER.handle],
      personaRoleLabels: { member_a: 'member (tenant-a)', helper_a: 'member (tenant-a)' },
    },
  )
}

const bindingMode = (v: CompositeReceiptVerification): unknown =>
  v.verifiedEdges[0]?.evidence?.bindingMode

function assertDecorativeReject(v: CompositeReceiptVerification, label: string): void {
  assert.equal(v.confirmed, false, `${label}: ${v.reason}`)
  assert.equal(v.verifiedEdges[0]?.verified, true, `${label}: the digest pair itself is ordered`)
  assert.equal(bindingMode(v), 'decorative', `${label}: digest edge must stay decorative`)
  assert.equal(v.rejectedBy, 'actor_continuity', `${label}: ${v.reason}`)
}

describe('@kernel C82-W2K (a): decoy host-order precedence', () => {
  test('a refused decoy sent before the target ablates the digest edge (clean twin confirms)', () => {
    const v = runChain({ decoy: 'before' })
    assert.equal(v.confirmed, true, v.reason)
    assert.equal(bindingMode(v), undefined, 'digest edge must be live')
  })
  test('a decoy refused AFTER the target consumed the one-time value is decorative and rejects', () => {
    assertDecorativeReject(runChain({ decoy: 'after' }), 'after')
  })
  test('a decoy still in flight when the target was sent (span straddle) is decorative and rejects', () => {
    assertDecorativeReject(runChain({ decoy: 'straddle' }), 'straddle')
  })
  test('an untimed decoy in the same millisecond as the target is decorative and rejects', () => {
    assertDecorativeReject(runChain({ decoy: 'same_ms' }), 'same_ms')
  })
  test('a post-consumption decoy (seq > target) with equal untimed ms or skewed earlier spans is decorative and rejects', () => {
    assertDecorativeReject(runChain({ decoy: 'seq_same_ms' }), 'seq_same_ms')
    assertDecorativeReject(runChain({ decoy: 'seq_skew' }), 'seq_skew')
  })
})

describe('@kernel C82-W2K (b): the terminal hook never maps a class', () => {
  const single = (cls: string): CompositeProofReceipt => ({
    chainId: 'kernel-lane-unmapped',
    terminalVulnClass: cls,
    replayMode: 'fresh_clean_replay',
    hops: [
      {
        hopId: 'hop_1',
        surface: 'http',
        target: { origin: ORIGIN, method: 'POST', pathAndQuery: REDEEM },
        exchangeIds: ['h1'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Joined the workspace',
        producedCapabilities: [],
        consumedCapabilities: [],
      },
    ],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'hop_1',
      terminalExchangeId: 'h1',
      summary: SUMMARY,
      claimedImpact: SUMMARY,
      preChainControlExchangeIds: [],
      postChainReadbackExchangeIds: [],
    },
  })
  const tx = {
    entries: [entry('h1', 'probe', 'POST', 200, REDEEM, REDEEMER, { joined: true }, T0)],
  }
  const opts = { attackerPersonas: [REDEEMER.handle] }

  test('a hook confirming an unmapped class rejects terminal_class_unmapped without running', () => {
    let calls = 0
    const v = verifyCompositeReceipt(single('kernel_lane_unmapped_class'), tx, {
      ...opts,
      verifyTerminalImpact: () => {
        calls += 1
        return { confirmed: true, reason: 'host hook confirmed', family: 'cross_surface_pivot' }
      },
    })
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'terminal_class_unmapped', v.reason)
    assert.equal(calls, 0, 'the hook never runs for an unmapped class')
  })

  test('a vetoing hook on an unmapped class is never attested as a typed remediation rejection', () => {
    const oracle = attestHostTerminalOracle({
      ...opts,
      verifyTerminalImpact: () => ({ confirmed: false, reason: 'invariant preserved' }),
    })
    const v = oracle.tag(
      verifyCompositeReceipt(single('kernel_lane_unmapped_class'), tx, oracle.options),
    )
    assert.equal(v.rejectedBy, 'terminal_class_unmapped', v.reason)
    assert.notEqual(v.rejectedBy, HOST_TERMINAL_ORACLE_REJECTED)
    assert.equal(classifyTerminalImpactRejection(v).kind, 'receipt_structural')
  })

  test('on a mapped class the hook still vetoes', () => {
    const v = verifyCompositeReceipt(single('broken_access_control'), tx, {
      ...opts,
      verifyTerminalImpact: () => ({ confirmed: false, reason: 'host hook veto' }),
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.failedStage, 'terminal_impact', v.reason)
    assert.notEqual(v.rejectedBy, 'terminal_class_unmapped')
  })
})

describe('@kernel C82-W2K (c): collectEntryDigests bounded walk (QA-799f24772 n13)', () => {
  const SEEN = 'tok_seen_4f1c9a7e2b6d0835'
  const DEEP = 'tok_deep_8a3e5c1f7b9d2604'
  const unrelated = sha256Hex('tok_never_7e1d3b9c5a2f4068')
  const resp = entry(
    'r',
    'probe',
    'GET',
    200,
    '/api/v1/feed',
    MINTER,
    { first: SEEN, rest: overDeep(DEEP) },
    T0,
  )

  test('exclude mode: an exhausted response walk vetoes every digest yet enumerates the seen prefix', () => {
    const d = collectEntryDigests(resp, 'response', undefined, 'exclude')
    assert.equal(
      d.has(sha256Hex(DEEP)),
      true,
      'C60-196B7441E1: an unseen remainder is never read as absent',
    )
    assert.equal(d.has(unrelated), true, 'veto superset')
    assert.ok([...d].includes(sha256Hex(SEEN)), 'enumerating callers still see the seen prefix')
    assert.ok(![...d].includes(sha256Hex(DEEP)))
  })

  test('C60-196B7441E1: an exhausted json-only earlier response vetoes first appearance (tokenAppearedBeforeSrc)', () => {
    const src = entry('s', 'probe', 'GET', 200, '/api/v1/next', MINTER, { ok: true }, T0 + 100)
    const prior = { ...resp, step: { ...resp.step, body: undefined } } as HostTranscriptEntry
    const flatPrior = {
      ...prior,
      step: { ...prior.step, json: { first: SEEN } },
    } as HostTranscriptEntry
    const coll = (e: HostTranscriptEntry, side: 'request' | 'response') =>
      collectEntryDigests(e, side, undefined, 'exclude')
    const before = (a: { readonly timestampMs?: number | undefined }, b: typeof a) =>
      (a.timestampMs ?? 0) < (b.timestampMs ?? 0)
    const seen = (p: HostTranscriptEntry) =>
      tokenAppearedBeforeSrc(
        DEEP,
        sha256Hex(DEEP),
        src,
        [p, src],
        { entries: [p, src] },
        coll,
        before,
      )
    assert.equal(seen(prior), true, 'exhausted prior response may carry the token: not fresh')
    assert.equal(seen(flatPrior), false, 'a whole walk without the token keeps it fresh')
  })

  test('bind mode: an exhausted response walk keeps only the seen prefix and never vetoes', () => {
    const d = collectEntryDigests(resp, 'response', new Set([sha256Hex(SEEN)]), 'bind')
    assert.equal(d.has(sha256Hex(SEEN)), true)
    assert.equal(d.has(sha256Hex(DEEP)), false)
    assert.equal(d.has(unrelated), false)
  })

  test('request side: an exhausted body walk is lost (exclude vetoes all; bind keeps the seen prefix)', () => {
    const req = entry('q', 'probe', 'POST', 200, '/api/v1/notes', MINTER, { ok: true }, T0)
    const withBody = {
      ...req,
      step: { ...req.step, requestJson: { first: SEEN, rest: overDeep(DEEP) } },
    }
    assert.equal(
      collectEntryDigests(withBody, 'request', undefined, 'exclude').has(unrelated),
      true,
    )
    const bind = collectEntryDigests(withBody, 'request')
    assert.equal(bind.has(sha256Hex(SEEN)), true)
    assert.equal(bind.has(unrelated), false)
  })

  test('a complete walk is unchanged: no veto superset', () => {
    const flat = entry('f', 'probe', 'GET', 200, '/api/v1/feed', MINTER, { first: SEEN }, T0)
    assert.equal(collectEntryDigests(flat, 'response', undefined, 'exclude').has(unrelated), false)
  })

  test('an earlier response that cannot be walked whole vetoes first-appearance custody (decorative reject)', () => {
    assertDecorativeReject(runChain({ decoy: 'before', priorOverDeep: true }), 'prior over-deep')
  })

  test('R3-05: same-ms, clock-skewed, or straddling prior exchanges veto first-appearance custody', () => {
    assertDecorativeReject(
      runChain({ decoy: 'before', priorMode: 'same_ms_overdeep' }),
      'same-ms over-deep',
    )
    assertDecorativeReject(
      runChain({ decoy: 'before', priorMode: 'skew_overdeep' }),
      'seq-before skewed-clock over-deep',
    )
    assertDecorativeReject(
      runChain({ decoy: 'before', priorMode: 'straddle_secret' }),
      'straddling secret',
    )
  })

  test('R3-05: prior duplicate-key JSON wire body and unparsed over-deep body veto first-appearance custody', () => {
    assertDecorativeReject(
      runChain({ decoy: 'before', priorMode: 'dup_key_body' }),
      'duplicate-key wire response',
    )
    assertDecorativeReject(
      runChain({ decoy: 'before', priorMode: 'raw_unparsed_overdeep' }),
      'unparsed over-deep wire response',
    )
  })

  test('R3-05: multi-line repeated-key over-deep request body is lost in exclude mode', () => {
    const req = entry('qm', 'probe', 'POST', 200, '/api/v1/notes', MINTER, { ok: true }, T0)
    const raw = `{\n  "k": 1,\n  "k": 2,\n  "deep": ${JSON.stringify(overDeep(DEEP))}\n}`
    const withRaw = { ...req, step: { ...req.step, requestBody: raw } }
    assert.equal(collectEntryDigests(withRaw, 'request', undefined, 'exclude').has(unrelated), true)
  })
})
