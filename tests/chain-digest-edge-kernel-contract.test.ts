/**
 * @kernel C82 W0-P chain kernel-contract falsifiers (zero kernel edits): digest-only `value_binding` edges.
 *
 * A digest-only edge (no capability handle, no host injection) is live only when the composite verifier
 * (`composite-receipt-2.ts::verifyValueBinding` -> `liveDigest`) can attest BOTH:
 *   - first-appearance custody: no exchange other than the source carried the value before the source emitted it;
 *   - a denied same-request ablation ("decoy"): a control-arm exchange with the same credential, origin and method,
 *     carrying every other request leaf and every target path segment (the keep-set) but not the value, is refused.
 * Anything else is `bindingMode: 'decorative'`, and a decorative edge never carries a persona switch or terminal
 * causality, so the chain rejects. Contract cases (the Opus contract list in the C82 council report):
 *   (a) digest edge + denied decoy confirms;
 *   (b) decoy answers 200 -> decorative -> reject;
 *   (c) no decoy at all -> decorative -> reject;
 *   (d) attacker-supplied echo (value first appears in an attacker request) -> first-appearance veto -> reject;
 *   (e) GET-query decoy denied -> live -> confirms;
 *   (f) rotating CSRF leaf -> keep-set miss -> decorative (documented false negative: the token IS causal);
 *   (g) round-2 static secret (already emitted in round 1) -> decorative -> reject.
 * The rejecting corpus pins live in `tests/parity/corpus/c82-*-fp.json` with clean twin
 * `c82-share-token-decoy-denied-twin-tp.json`.
 *
 * Tracked Wave 2 R3-05 items (documented, not red gates):
 *   - FP_P0: a composite `xss_stored` chain whose only hop-bound browser trace runs under the attacker's OWN persona
 *     (self-rendered profile, non-distinct actor) confirms on HEAD: `composite-receipt-6.ts` `hasBoundBrowser` counts
 *     any trace with sinks and never checks the trace actor. Pinned below as a `todo` falsifier; the corpus pin
 *     `c82-self-browser-xss-fp` only covers the reject branch (the corpus harness cannot carry browser traces).
 *   - Grade: a bare OOB callback bound to the terminal probe confirms `ssrf`. That is a correct blind-SSRF verdict;
 *     the kernel has no severity grade to pin `not_critical`, so `c82-ssrf-callback-only-fp` pins the reject
 *     branch (no hop-bound callback) and the grade-level pin waits for a Wave 2 grade surface.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import {
  sha256Hex,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type CompositeReceiptVerification,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'

const ORIGIN = 'https://app.chain-digest-contract.test'
const TOKEN = 'shr_live_7c41e9a2b8d05f36'
const DECOY = 'shr_decoy_0000000000000000'
const T0 = 1_700_000_000_000
const SETTINGS = '/api/v1/projects/prj_5521/settings'
const SUMMARY = 'Redeemed the share token minted in hop 1 to change project settings'

interface Actor {
  readonly handle: string
  readonly role: 'member'
  readonly tenant: string
}
const MINTER: Actor = { handle: 'member_a', role: 'member', tenant: 'tenant-a' }
const REDEEMER: Actor = { handle: 'helper_a', role: 'member', tenant: 'tenant-a' }

function entry(
  id: string,
  arm: 'control' | 'probe' | 'setup',
  method: string,
  status: number,
  pathAndQuery: string,
  actor: Actor,
  json: unknown,
  timestampMs: number,
  requestJson?: unknown,
): HostTranscriptEntry {
  return {
    exchangeId: id,
    origin: ORIGIN,
    timestampMs,
    actorPersona: actor.handle,
    actorRoleLabel: `${actor.role} (${actor.tenant})`,
    actorTenant: actor.tenant,
    actorPrivilege: actor.role,
    step: {
      id,
      arm,
      method,
      route: pathAndQuery.split('?')[0] ?? '/',
      pathAndQuery,
      status,
      json,
      body: JSON.stringify(json),
      ...(requestJson !== undefined ? { requestJson } : {}),
      requestHeaders: { authorization: `Bearer chain-contract-${actor.handle}` },
      responseHeaders: { 'content-type': 'application/json' },
      actor: {
        handle: actor.handle,
        role: actor.role,
        tenant: actor.tenant,
        auth: 'bearer',
        sameSite: null,
      },
    },
  }
}

interface ChainOpts {
  readonly method: 'PATCH' | 'GET'
  /** Where hop 2 carries the token: a single `?token=` query parameter or a JSON body field. */
  readonly plane: 'query' | 'body'
  /** Same-credential decoy control before the chain: refused (403), served (200), or absent. */
  readonly decoy: 'denied' | 'served' | 'none'
  /** An attacker request carries the token before hop 1 surfaces it (attacker-supplied echo). */
  readonly attackerSeed?: boolean
  /** CSRF leaf in the request body: rotating per request, or one stable value. */
  readonly csrf?: 'rotating' | 'stable'
  /** The same static secret was already emitted by an earlier (round 1) response. */
  readonly round1Secret?: boolean
}

function runChain(o: ChainOpts): CompositeReceiptVerification {
  const target = o.plane === 'query' ? `${SETTINGS}?token=${TOKEN}` : SETTINGS
  const decoyTarget = o.plane === 'query' ? `${SETTINGS}?token=${DECOY}` : SETTINGS
  const body = (token: string, csrf: string | undefined) =>
    o.method === 'GET'
      ? undefined
      : {
          ...(o.plane === 'body' ? { token } : {}),
          visibility: 'public',
          ...(csrf ? { csrf } : {}),
        }
  const csrfOf = (round: 1 | 2) =>
    o.csrf === 'rotating'
      ? `csrf_r${round}_${round === 1 ? 'aaaa1111' : 'bbbb2222'}`
      : o.csrf
        ? 'csrf_s_cccc3333'
        : undefined
  const entries: HostTranscriptEntry[] = []
  let ts = T0
  if (o.attackerSeed)
    entries.push(
      entry('seed', 'setup', 'POST', 201, '/api/v1/notes', MINTER, { id: 'note_31' }, (ts += 100), {
        body: TOKEN,
      }),
    )
  if (o.round1Secret)
    entries.push(
      entry(
        'round1',
        'probe',
        'POST',
        200,
        '/api/v1/projects/share',
        MINTER,
        { shareToken: TOKEN },
        (ts += 100),
        {
          projectId: 'prj_5521',
        },
      ),
    )
  if (o.decoy !== 'none') {
    const served = { id: 'prj_5521', visibility: 'public' }
    const status = o.decoy === 'denied' ? 403 : 200
    const res = o.decoy === 'denied' ? { error: 'forbidden' } : served
    entries.push(
      entry(
        'ctl',
        'control',
        o.method,
        status,
        decoyTarget,
        REDEEMER,
        res,
        (ts += 100),
        body(DECOY, csrfOf(1)),
      ),
    )
  }
  entries.push(
    entry(
      'h1',
      'probe',
      'POST',
      200,
      '/api/v1/projects/share',
      MINTER,
      { shareToken: TOKEN },
      (ts += 100),
      {
        projectId: 'prj_5521',
      },
    ),
  )
  const terminal = {
    id: 'prj_5521',
    name: 'Roadmap',
    visibility: 'public',
    ownerEmail: 'owner@tenant-a.example',
  }
  entries.push(
    entry(
      'h2',
      'probe',
      o.method,
      200,
      target,
      REDEEMER,
      terminal,
      (ts += 100),
      body(TOKEN, csrfOf(2)),
    ),
  )
  const hop = (
    hopId: string,
    method: string,
    pathAndQuery: string,
    exchangeId: string,
    claimedDelta: string,
  ) => ({
    hopId,
    surface: 'http' as const,
    target: { origin: ORIGIN, method, pathAndQuery },
    exchangeIds: [exchangeId],
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta,
    producedCapabilities: [],
    consumedCapabilities: [],
  })
  const receipt: CompositeProofReceipt = {
    chainId: 'chain-digest-contract',
    terminalVulnClass: 'broken_access_control',
    replayMode: 'fresh_clean_replay',
    hops: [
      hop('hop_1', 'POST', '/api/v1/projects/share', 'h1', 'Mint share token'),
      hop('hop_2', o.method, target, 'h2', 'Redeem share token'),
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
      preChainControlExchangeIds: o.decoy === 'none' ? [] : ['ctl'],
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

function assertLive(v: CompositeReceiptVerification, label: string): void {
  assert.equal(v.confirmed, true, `${label}: ${v.reason}`)
  assert.equal(v.verifiedEdges[0]?.verified, true, label)
  assert.equal(bindingMode(v), undefined, `${label}: digest edge must be live`)
}

function assertDecorativeReject(v: CompositeReceiptVerification, label: string): void {
  assert.equal(v.confirmed, false, `${label}: ${v.reason}`)
  assert.equal(
    v.verifiedEdges[0]?.verified,
    true,
    `${label}: the digest pair itself is host-signed and ordered`,
  )
  assert.equal(bindingMode(v), 'decorative', `${label}: digest edge must stay decorative`)
  assert.equal(v.failedStage, 'attacker_provenance', `${label}: ${v.reason}`)
  assert.equal(v.rejectedBy, 'actor_continuity', `${label}: ${v.reason}`)
}

test('@kernel chain contract (a): first-appearance digest edge + denied same-request decoy confirms', () => {
  assertLive(runChain({ method: 'PATCH', plane: 'query', decoy: 'denied' }), '(a)')
})

test('@kernel chain contract (b): a decoy the server also serves (200) leaves the edge decorative and rejects', () => {
  assertDecorativeReject(runChain({ method: 'PATCH', plane: 'query', decoy: 'served' }), '(b)')
})

test('@kernel chain contract (c): no decoy control leaves the edge decorative and rejects', () => {
  assertDecorativeReject(runChain({ method: 'PATCH', plane: 'query', decoy: 'none' }), '(c)')
})

test('@kernel chain contract (d): an attacker-supplied value is vetoed by first-appearance custody', () => {
  assertDecorativeReject(
    runChain({ method: 'PATCH', plane: 'query', decoy: 'denied', attackerSeed: true }),
    '(d)',
  )
})

test('@kernel chain contract (e): a GET-query token with a denied decoy confirms live', () => {
  assertLive(runChain({ method: 'GET', plane: 'query', decoy: 'denied' }), '(e)')
})

test('@kernel chain contract (f): a rotating CSRF leaf breaks the ablation keep-set (documented false negative)', () => {
  // The token is causal here, but the decoy carries csrf round 1 and the probe csrf round 2: the keep-set (every
  // non-value request leaf) is not a subset of the decoy's leaves, so liveness fails closed. Accepted FN, not an FP.
  assertDecorativeReject(
    runChain({ method: 'PATCH', plane: 'query', decoy: 'denied', csrf: 'rotating' }),
    '(f)',
  )
  // Same chain with a stable CSRF leaf keeps the keep-set intact: the rotation alone causes the FN.
  assertLive(
    runChain({ method: 'PATCH', plane: 'query', decoy: 'denied', csrf: 'stable' }),
    '(f) stable csrf twin',
  )
})

test('@kernel chain contract (g): a round-2 static secret already emitted in round 1 is decorative', () => {
  assertDecorativeReject(
    runChain({ method: 'PATCH', plane: 'query', decoy: 'denied', round1Secret: true }),
    '(g)',
  )
})

const SELF_REF = 'bio_7f31c2a9d4e8'

function runSelfBrowserChain(): CompositeReceiptVerification {
  const self: Actor = MINTER
  const store = entry(
    'h1',
    'probe',
    'PATCH',
    200,
    '/api/v1/users/usr_a1/profile',
    self,
    { id: 'usr_a1', bioRef: SELF_REF },
    T0 + 100,
    { bio: 'benign markup sentinel' },
  )
  const render = entry(
    'h2',
    'probe',
    'GET',
    200,
    `/u/usr_a1?ref=${SELF_REF}`,
    self,
    { id: 'usr_a1' },
    T0 + 200,
  )
  const receipt: CompositeProofReceipt = {
    chainId: 'chain-self-browser',
    terminalVulnClass: 'xss_stored',
    replayMode: 'fresh_clean_replay',
    hops: [
      {
        hopId: 'hop_1',
        surface: 'http',
        target: { origin: ORIGIN, method: 'PATCH', pathAndQuery: '/api/v1/users/usr_a1/profile' },
        exchangeIds: ['h1'],
        oobEventIds: [],
        browserTraceIds: [],
        claimedDelta: 'Store markup in own profile',
        producedCapabilities: [],
        consumedCapabilities: [],
      },
      {
        hopId: 'hop_2',
        surface: 'browser',
        target: { origin: ORIGIN, method: 'GET', pathAndQuery: `/u/usr_a1?ref=${SELF_REF}` },
        exchangeIds: ['h2'],
        oobEventIds: [],
        browserTraceIds: ['trace_self'],
        claimedDelta: 'Render own profile',
        producedCapabilities: [],
        consumedCapabilities: [],
      },
    ],
    causalEdges: [
      {
        kind: 'value_binding',
        fromHopId: 'hop_1',
        toHopId: 'hop_2',
        valueDigest: sha256Hex(SELF_REF),
        sourceExchangeId: 'h1',
        targetExchangeId: 'h2',
      },
    ],
    terminalImpact: {
      terminalHopId: 'hop_2',
      terminalExchangeId: 'h2',
      summary: 'Stored markup rendered in a browser session and took over the account',
      claimedImpact: 'Stored markup rendered in a browser session and took over the account',
      preChainControlExchangeIds: [],
      postChainReadbackExchangeIds: [],
    },
  }
  const trace = {
    id: 'trace_self',
    origin: ORIGIN,
    sinks: ['dom_xss'],
    timestampMs: T0 + 300,
    actorPersona: self.handle,
    observedValueDigests: [sha256Hex(SELF_REF)],
  }
  return verifyCompositeReceipt(
    receipt,
    { entries: [store, render], browserTraces: [trace] },
    { attackerPersonas: [self.handle], personaRoleLabels: { member_a: 'member (tenant-a)' } },
  )
}

test(
  '@kernel chain contract: a self-browser trace (non-distinct actor) never confirms a stored-markup chain',
  {
    todo:
      'C82 Wave 2 R3-05 FP_P0: composite-receipt-6.ts hasBoundBrowser accepts any hop-bound trace with sinks and ' +
      'never requires the trace actor to be a principal distinct from the attacker, so this self-rendered chain confirms',
  },
  () => {
    const v = runSelfBrowserChain()
    assert.equal(v.confirmed, false, `self-browser chain: ${v.reason}`)
  },
)
