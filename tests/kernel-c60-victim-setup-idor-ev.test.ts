/**
 * @kernel
 * C60-S5C: the owner-planted AuthZ core reads host custody only through a sealed `hydratable_entries` EvidenceView.
 *
 * - Ordering: a wall-clock millisecond tie breaks only on sealed host order (`view.order`). An unsequenced arm, a
 *   reversed arm or a malformed sequence (straddling the seal's safe-integer gate) never orders, so the control is not
 *   "after setup" and the chain rejects (fail closed). A well-sequenced tie still confirms (preserved TP).
 * - Body custody: raw wire text wins over the folded `requestJson` record (lossless wire decoding); a body kept only
 *   pre-parsed still decodes; a pre-parsed record that cannot re-serialize losslessly is unreadable and vetoes the
 *   setup share / grant scan.
 * - Cycle break: `protocolOperationsAgree` lives in the cycle-free leaf.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import {
  sha256Hex,
  signHostRecord,
  verifyCompositeReceipt,
  type CompositeProofReceipt,
  type HostSignedTranscript,
  type HostTranscriptEntry,
} from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import * as codec from '../src/server/kernel/support/protocol-entry-codec.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'

const ORIGIN = 'https://app.example.test'
const SIGNING_KEY = 'kernel-c60-victim-setup-idor-ev-key'
const MINTED = 'note_a9c4e7'

interface EntryOpts {
  readonly arm: 'setup' | 'control' | 'probe'
  readonly method: string
  readonly pathAndQuery: string
  readonly status: number
  readonly timestampMs: number
  readonly startedAt?: number
  readonly endedAt?: number
  /** Host sequence (default: the wall clock, as the live log orders); `null` leaves the exchange unsequenced. */
  readonly seq?: number | null
  readonly actor: string | null
  readonly tenant: string | null
  readonly json?: unknown
  readonly body?: string
  readonly requestJson?: unknown
  readonly requestBody?: string
  readonly requestHeaders?: Record<string, string>
}

function entry(exchangeId: string, o: EntryOpts): HostTranscriptEntry {
  const role = o.actor ? 'member' : null
  const step: ImpactStep = {
    id: exchangeId,
    arm: o.arm,
    method: o.method,
    status: o.status,
    route: o.pathAndQuery.split('?')[0]!,
    pathAndQuery: o.pathAndQuery,
    actor: {
      handle: o.actor,
      role,
      tenant: o.tenant,
      auth: o.actor ? 'bearer' : 'unknown',
      sameSite: null,
    },
    ...(o.json !== undefined ? { json: o.json } : {}),
    ...(o.json !== undefined && o.body === undefined ? { body: JSON.stringify(o.json) } : {}),
    ...(o.body !== undefined ? { body: o.body } : {}),
    ...(o.requestJson !== undefined ? { requestJson: o.requestJson } : {}),
    ...(o.requestBody !== undefined ? { requestBody: o.requestBody } : {}),
    requestHeaders: o.requestHeaders ?? (o.actor ? { authorization: `Bearer tok-${o.actor}` } : {}),
    responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId,
    origin: ORIGIN,
    step,
    timestampMs: o.timestampMs,
    ...(o.startedAt !== undefined ? { startedAt: o.startedAt } : {}),
    ...(o.endedAt !== undefined ? { endedAt: o.endedAt } : {}),
    ...(o.seq !== null ? { seq: o.seq ?? o.timestampMs } : {}),
    actorPersona: o.actor,
    actorRoleLabel: o.actor ? `member (${o.tenant})` : null,
    ...(o.tenant !== null ? { actorTenant: o.tenant } : {}),
    cleanSession: true,
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

const receipt = (): CompositeProofReceipt => ({
  chainId: 'c60-s5c-chain',
  terminalVulnClass: 'idor',
  hops: [
    {
      hopId: 'hop_1',
      surface: 'http',
      target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/notes' },
      exchangeIds: ['ex_setup'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'Victim creates a fresh private resource.',
      producedCapabilities: [],
      consumedCapabilities: [],
    },
    {
      hopId: 'hop_2',
      surface: 'http',
      target: { origin: ORIGIN, method: 'GET', pathAndQuery: `/api/notes/${MINTED}` },
      exchangeIds: ['ex_probe'],
      oobEventIds: [],
      browserTraceIds: [],
      claimedDelta: 'Attacker reads the victim resource across accounts.',
      producedCapabilities: [],
      consumedCapabilities: [],
    },
  ],
  causalEdges: [
    {
      kind: 'value_binding',
      fromHopId: 'hop_1',
      toHopId: 'hop_2',
      valueDigest: sha256Hex(MINTED),
      sourceExchangeId: 'ex_setup',
      targetExchangeId: 'ex_probe',
    },
  ],
  terminalImpact: {
    terminalHopId: 'hop_2',
    terminalExchangeId: 'ex_probe',
    claimedImpact:
      'Distinct non-elevated attacker read the victim resource created in the setup hop.',
    summary: 'Distinct non-elevated attacker read the victim resource created in the setup hop.',
    preChainControlExchangeIds: ['ex_ctrl'],
    postChainReadbackExchangeIds: [],
  },
  replayMode: 'fresh_clean_replay',
})

const RESOURCE = {
  id: MINTED,
  ownerId: 'user_a',
  title: 'Private',
  content: 'Secret medical record',
}

/** Victim setup, then a control bound to the minted id, then the attacker read. */
function chain(o: {
  readonly ctrlTs: number
  readonly setupSeq?: number | null
  readonly ctrlSeq?: number | null
  readonly setupBody?: Pick<EntryOpts, 'requestJson' | 'requestBody' | 'requestHeaders'>
  /** 404: an exact-path not-found control only witnesses a denial once it surely follows the setup. */
  readonly ctrlStatus?: 403 | 404
}): HostTranscriptEntry[] {
  return [
    entry('ex_setup', {
      arm: 'setup',
      method: 'POST',
      pathAndQuery: '/api/notes',
      status: 201,
      timestampMs: 1000,
      ...(o.setupSeq !== undefined ? { seq: o.setupSeq } : {}),
      actor: 'user_a',
      tenant: 'tenant_a',
      ...(o.setupBody ?? { requestJson: { title: 'Private', content: 'Secret medical record' } }),
      json: RESOURCE,
    }),
    entry('ex_ctrl', {
      arm: 'control',
      method: 'GET',
      pathAndQuery: `/api/notes/${MINTED}`,
      status: o.ctrlStatus ?? 403,
      timestampMs: o.ctrlTs,
      ...(o.ctrlSeq !== undefined ? { seq: o.ctrlSeq } : {}),
      actor: 'user_b',
      tenant: 'tenant_b',
      json: { error: o.ctrlStatus === 404 ? 'not_found' : 'forbidden' },
    }),
    entry('ex_probe', {
      arm: 'probe',
      method: 'GET',
      pathAndQuery: `/api/notes/${MINTED}`,
      status: 200,
      timestampMs: 2000,
      actor: 'user_b',
      tenant: 'tenant_b',
      json: RESOURCE,
    }),
  ]
}

function verify(entries: HostTranscriptEntry[]) {
  const transcript: HostSignedTranscript = { entries }
  return verifyCompositeReceipt(receipt(), transcript, {
    signingKey: SIGNING_KEY,
    factLog: HostFactLog.fromTranscript(transcript),
    attackerPersonas: ['user_b'],
  })
}

test('C60-S5C TP preserved: distinct wall-clock order and a well-sequenced millisecond tie both confirm', () => {
  const ordered = verify(chain({ ctrlTs: 1500 }))
  assert.equal(ordered.confirmed, true, ordered.reason)
  const tie = verify(chain({ ctrlTs: 1000, setupSeq: 1, ctrlSeq: 2, ctrlStatus: 404 }))
  assert.equal(tie.confirmed, true, tie.reason)
  const later404 = verify(chain({ ctrlTs: 1500, ctrlStatus: 404 }))
  assert.equal(later404.confirmed, true, later404.reason)
})

test('C60-S5C ordering fails closed: an unsequenced, reversed or malformed-seq tie never orders the control after setup', () => {
  for (const [label, o] of [
    ['setup unsequenced', { ctrlTs: 1000, setupSeq: null, ctrlSeq: 2 }],
    ['control unsequenced', { ctrlTs: 1000, setupSeq: 1, ctrlSeq: null }],
    ['both unsequenced', { ctrlTs: 1000, setupSeq: null, ctrlSeq: null }],
    ['reversed', { ctrlTs: 1000, setupSeq: 2, ctrlSeq: 1 }],
    ['equal seq', { ctrlTs: 1000, setupSeq: 2, ctrlSeq: 2 }],
    ['fractional seq straddle', { ctrlTs: 1000, setupSeq: 1.25, ctrlSeq: 1.75 }],
  ] as const) {
    assert.equal(verify(chain({ ...o, ctrlStatus: 404 })).confirmed, false, label)
  }
})

test('C60-S5C body custody: wire text wins, a pre-parsed record still decodes, an unreadable record vetoes setup', () => {
  const gql = (op: string, extra: Partial<EntryOpts> = {}) =>
    entry('ex_gql', {
      arm: 'probe',
      method: 'POST',
      pathAndQuery: '/graphql',
      status: 200,
      timestampMs: 1000,
      seq: 1,
      actor: 'user_b',
      tenant: 'tenant_b',
      requestHeaders: { 'content-type': 'application/json' },
      requestJson: { query: `query ${op} { ${op} { id } }`, operationName: op },
      ...extra,
    })
  const wire = gql('folded', {
    requestBody: JSON.stringify({
      query: 'query onWire { onWire { id } }',
      operationName: 'onWire',
    }),
  })
  const [dWire, dOnWire, dFolded] = [
    codec.decodeEntryRequest(wire),
    codec.decodeEntryRequest(gql('onWire')),
    codec.decodeEntryRequest(gql('folded')),
  ]
  assert.equal(dWire.transport, 'graphql')
  assert.equal(dWire.operationKey, dOnWire.operationKey, 'the raw wire body is the codec input')
  assert.notEqual(
    dWire.operationKey,
    dFolded.operationKey,
    'the folded record never stands in for the wire',
  )
  assert.equal(dFolded.transport, 'graphql', 'a body kept only pre-parsed still decodes')

  // 2^53 + 1 cannot round-trip: the record is unreadable, so the share / grant scan vetoes the setup.
  const sent = { title: 'Private', content: 'Secret medical record' }
  const lossy = verify(
    chain({ ctrlTs: 1500, setupBody: { requestJson: { ...sent, ref: 2 ** 53 + 1 } } }),
  )
  assert.equal(lossy.confirmed, false)
  // An exactly representable record keeps the TP.
  const exact = verify(chain({ ctrlTs: 1500, setupBody: { requestJson: { ...sent, ref: 7 } } }))
  assert.equal(exact.confirmed, true, exact.reason)
  // One word is no content: the same record without the prose its owner sent proves no read.
  const wordOnly = verify(
    chain({ ctrlTs: 1500, setupBody: { requestJson: { title: 'Private', ref: 7 } } }),
  )
  assert.equal(wordOnly.confirmed, false)
  assert.match(wordOnly.reason, /owner_planted_content_not_served/)
  // A wire body that names the attacker under a repeated key still vetoes (raw text wins over the folded record).
  const repeated = verify(
    chain({
      ctrlTs: 1500,
      setupBody: {
        requestBody:
          '{"title":"Private","content":"Secret medical record","shareWith":"user_b","shareWith":"nobody"}',
        requestJson: { ...sent, shareWith: 'nobody' },
        requestHeaders: { authorization: 'Bearer tok-user_a', 'content-type': 'application/json' },
      },
    }),
  )
  assert.equal(repeated.confirmed, false)
  // R3-05: a string record is wire text, so a repeated key vetoes it too (the fold would hide the first reading).
  const stringRecord = (text: string) =>
    verify(chain({ ctrlTs: 1500, setupBody: { requestJson: text } }))
  const dup = stringRecord(
    '{"title":"Private","content":"Secret medical record","visibility":"public","visibility":"private"}',
  )
  assert.equal(dup.confirmed, false)
  const single = stringRecord(
    '{"title":"Private","content":"Secret medical record","visibility":"private"}',
  )
  assert.equal(single.confirmed, true, single.reason)
  const singleWord = stringRecord('{"title":"Private","visibility":"private"}')
  assert.equal(singleWord.confirmed, false)
  assert.match(singleWord.reason, /owner_planted_content_not_served/)
})

test('R3-05 QA-A306F7B55: protocolControlArgsMatch refuses folded JSON, form, multipart, and query keys across transports', () => {
  const match = (a: HostTranscriptEntry, b: HostTranscriptEntry): boolean =>
    codec.protocolControlArgsMatch(a, b, codec.decodeEntryRequest(a), codec.decodeEntryRequest(b))
      .matched
  const req = (id: string, o: Partial<EntryOpts> & { method: string; pathAndQuery: string }) =>
    entry(id, {
      arm: 'control',
      status: 200,
      timestampMs: 1000,
      seq: 1,
      actor: null,
      tenant: null,
      ...o,
    })

  // JSON-RPC repeated body key (both arm orders) vs clean twin
  const rpcProbe = req('rpc_p', {
    method: 'POST',
    pathAndQuery: '/rpc',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: '{"jsonrpc":"2.0","id":1,"method":"doc.get","params":{"docId":"B"}}',
  })
  const rpcDup = req('rpc_d', {
    method: 'POST',
    pathAndQuery: '/rpc',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: '{"jsonrpc":"2.0","id":1,"method":"doc.get","params":{"docId":"A","docId":"B"}}',
  })
  const rpcClean = req('rpc_c', {
    method: 'POST',
    pathAndQuery: '/rpc',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: '{"jsonrpc":"2.0","id":2,"method":"doc.get","params":{"docId":"B"}}',
  })
  assert.equal(match(rpcDup, rpcProbe), false, 'JSON-RPC repeated key in control')
  assert.equal(match(rpcProbe, rpcDup), false, 'JSON-RPC repeated key in probe')
  assert.equal(match(rpcClean, rpcProbe), true, 'JSON-RPC clean twin')

  // GraphQL JSON body with string-encoded variables, form-urlencoded, multipart, and GET query
  const Q = 'query Note($id: ID!) { note(id: $id) { id } }'
  const gqlProbe = req('gql_p', {
    method: 'POST',
    pathAndQuery: '/graphql',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ query: Q, variables: { id: 'B' } }),
  })
  const gqlStrVarsDup = req('gql_sv_d', {
    method: 'POST',
    pathAndQuery: '/graphql',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ query: Q, variables: '{"id":"A","id":"B"}' }),
  })
  const gqlStrVarsClean = req('gql_sv_c', {
    method: 'POST',
    pathAndQuery: '/graphql',
    requestHeaders: { 'content-type': 'application/json' },
    requestBody: JSON.stringify({ query: Q, variables: '{"id":"B"}' }),
  })
  assert.equal(match(gqlStrVarsDup, gqlProbe), false, 'GraphQL stringified variables repeated key')
  assert.equal(
    match(gqlProbe, gqlStrVarsDup),
    false,
    'GraphQL stringified variables repeated key (swapped)',
  )
  assert.equal(match(gqlStrVarsClean, gqlProbe), true, 'GraphQL stringified variables clean twin')

  const gqlFormDup = req('gql_f_d', {
    method: 'POST',
    pathAndQuery: '/graphql',
    requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
    requestBody: `query=${encodeURIComponent(Q)}&variables=${encodeURIComponent('{"id":"A","id":"B"}')}`,
  })
  const gqlFormClean = req('gql_f_c', {
    method: 'POST',
    pathAndQuery: '/graphql',
    requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
    requestBody: `query=${encodeURIComponent(Q)}&variables=${encodeURIComponent('{"id":"B"}')}`,
  })
  assert.equal(match(gqlFormDup, gqlProbe), false, 'GraphQL form variables repeated JSON key')
  assert.equal(match(gqlFormClean, gqlProbe), true, 'GraphQL form variables clean twin')

  const gqlMpOpsDup = req('gql_mp_d', {
    method: 'POST',
    pathAndQuery: '/graphql',
    requestHeaders: { 'content-type': 'multipart/form-data; boundary=bnd' },
    requestBody: `--bnd\r\nContent-Disposition: form-data; name="operations"\r\n\r\n{"query":${JSON.stringify(Q)},"variables":{"id":"A","id":"B"}}\r\n--bnd--`,
  })
  const gqlMpOpsClean = req('gql_mp_c', {
    method: 'POST',
    pathAndQuery: '/graphql',
    requestHeaders: { 'content-type': 'multipart/form-data; boundary=bnd' },
    requestBody: `--bnd\r\nContent-Disposition: form-data; name="operations"\r\n\r\n{"query":${JSON.stringify(Q)},"variables":{"id":"B"}}\r\n--bnd--`,
  })
  assert.equal(
    match(gqlMpOpsDup, gqlProbe),
    false,
    'GraphQL multipart operations repeated JSON key',
  )
  assert.equal(match(gqlMpOpsClean, gqlProbe), true, 'GraphQL multipart operations clean twin')

  const gqlGetProbe = req('gql_g_p', {
    method: 'GET',
    pathAndQuery: `/graphql?query=${encodeURIComponent(Q)}&variables=${encodeURIComponent('{"id":"B"}')}`,
  })
  const gqlGetDupJson = req('gql_g_dj', {
    method: 'GET',
    pathAndQuery: `/graphql?query=${encodeURIComponent(Q)}&variables=${encodeURIComponent('{"id":"A","id":"B"}')}`,
  })
  const gqlGetDupKey = req('gql_g_dk', {
    method: 'GET',
    pathAndQuery: `/graphql?query=${encodeURIComponent(Q)}&variables=${encodeURIComponent('{"id":"A"}')}&variables=${encodeURIComponent('{"id":"B"}')}`,
  })
  assert.equal(match(gqlGetDupJson, gqlGetProbe), false, 'GraphQL GET query repeated JSON key')
  assert.equal(match(gqlGetDupKey, gqlGetProbe), false, 'GraphQL GET duplicate variables query key')
  assert.equal(match(gqlGetProbe, gqlGetProbe), true, 'GraphQL GET clean twin')

  // tRPC GET repeated JSON key and duplicate input query key vs clean twin
  const trpcProbe = req('trpc_p', {
    method: 'GET',
    pathAndQuery: `/api/trpc/doc.get?input=${encodeURIComponent('{"id":"B"}')}`,
  })
  const trpcDupJson = req('trpc_dj', {
    method: 'GET',
    pathAndQuery: `/api/trpc/doc.get?input=${encodeURIComponent('{"id":"A","id":"B"}')}`,
  })
  const trpcDupKey = req('trpc_dk', {
    method: 'GET',
    pathAndQuery: `/api/trpc/doc.get?input=${encodeURIComponent('{"id":"A"}')}&input=${encodeURIComponent('{"id":"B"}')}`,
  })
  assert.equal(match(trpcDupJson, trpcProbe), false, 'tRPC GET repeated JSON key in input')
  assert.equal(match(trpcDupKey, trpcProbe), false, 'tRPC GET duplicate input query key')
  assert.equal(match(trpcProbe, trpcProbe), true, 'tRPC GET clean twin')
})

test('R3-05 BH83-HOST-WINDOW: host-span straddles fail closed across VSI confirm and veto ordering', () => {
  const span = (s: number, e: number) => ({
    timestampMs: 1000 + s,
    startedAt: 1000 + s,
    endedAt: 1000 + e,
  })
  const delReceipt = (): CompositeProofReceipt => ({
    ...receipt(),
    hops: [
      receipt().hops[0]!,
      {
        ...receipt().hops[1]!,
        target: { origin: ORIGIN, method: 'DELETE', pathAndQuery: `/api/notes/${MINTED}` },
      },
    ],
    terminalImpact: {
      ...receipt().terminalImpact,
      postChainReadbackExchangeIds: ['ex_rb'],
    },
  })
  const verifyWith = (r: CompositeProofReceipt, entries: HostTranscriptEntry[]) => {
    const transcript: HostSignedTranscript = { entries }
    return verifyCompositeReceipt(r, transcript, {
      signingKey: SIGNING_KEY,
      factLog: HostFactLog.fromTranscript(transcript),
      attackerPersonas: ['user_b'],
    })
  }
  const delChain = (
    spans: {
      setup: readonly [number, number]
      pre: readonly [number, number]
      probe: readonly [number, number]
      rb: readonly [number, number]
    },
    extra: HostTranscriptEntry[] = [],
  ) =>
    verifyWith(delReceipt(), [
      entry('ex_setup', {
        arm: 'setup',
        method: 'POST',
        pathAndQuery: '/api/notes',
        status: 201,
        ...span(...spans.setup),
        actor: 'user_a',
        tenant: 'tenant_a',
        requestJson: { title: 'Private', content: 'Secret medical record' },
        json: RESOURCE,
      }),
      entry('ex_pre', {
        arm: 'control',
        method: 'GET',
        pathAndQuery: `/api/notes/${MINTED}`,
        status: 200,
        ...span(...spans.pre),
        actor: 'user_a',
        tenant: 'tenant_a',
        json: RESOURCE,
      }),
      entry('ex_pre2', {
        arm: 'control',
        method: 'GET',
        pathAndQuery: `/api/notes/${MINTED}`,
        status: 200,
        ...span(84, 88),
        actor: 'user_a',
        tenant: 'tenant_a',
        json: RESOURCE,
      }),
      entry('ex_ctrl', {
        arm: 'control',
        method: 'DELETE',
        pathAndQuery: '/api/notes/note_protected_1',
        status: 403,
        ...span(120, 140),
        actor: 'user_b',
        tenant: 'tenant_b',
        json: { error: 'forbidden' },
      }),
      entry('ex_probe', {
        arm: 'probe',
        method: 'DELETE',
        pathAndQuery: `/api/notes/${MINTED}`,
        status: 200,
        ...span(...spans.probe),
        actor: 'user_b',
        tenant: 'tenant_b',
        json: { deleted: true },
      }),
      entry('ex_rb', {
        arm: 'control',
        method: 'GET',
        pathAndQuery: `/api/notes/${MINTED}`,
        status: 404,
        ...span(...spans.rb),
        actor: 'user_a',
        tenant: 'tenant_a',
        json: { error: 'not_found' },
      }),
      ...extra,
    ])
  const okSpans = { setup: [0, 20], pre: [50, 80], probe: [150, 200], rb: [300, 320] } as const
  assert.equal(delChain(okSpans).confirmed, true, 'DELETE clean twin confirms')
  assert.equal(
    delChain({ ...okSpans, pre: [50, 260] }).confirmed,
    false,
    'DELETE pre-baseline straddling probe rejects',
  )
  assert.equal(
    delChain({ ...okSpans, probe: [150, 310] }).confirmed,
    false,
    'DELETE probe straddling readback rejects',
  )
  // Session liveness: straddling witness after earlier boundary rejects; strictly post-rb witness confirms.
  const earlierBoundary = entry('ex_b0', {
    arm: 'control',
    method: 'GET',
    pathAndQuery: '/api/me',
    status: 401,
    ...span(90, 110),
    actor: 'user_a',
    tenant: 'tenant_a',
    json: { error: 'session_expired' },
  })
  const liveAt = (id: string, s: number, e: number) =>
    entry(id, {
      arm: 'control',
      method: 'GET',
      pathAndQuery: '/api/me',
      status: 200,
      ...span(s, e),
      actor: 'user_a',
      tenant: 'tenant_a',
      json: { id: 'user_a' },
    })
  const rbLong = { ...okSpans, rb: [300, 380] as const }
  assert.equal(
    delChain(rbLong, [earlierBoundary, liveAt('ex_live_straddle', 320, 400)]).confirmed,
    false,
    'straddling session-liveness witness rejects',
  )
  assert.equal(
    delChain(rbLong, [earlierBoundary, liveAt('ex_live_after', 400, 420)]).confirmed,
    true,
    'strictly post-readback session-liveness witness confirms',
  )
  const straddlingBoundary = entry('ex_b_straddle', {
    arm: 'control',
    method: 'GET',
    pathAndQuery: '/api/me',
    status: 401,
    ...span(320, 360),
    actor: 'user_a',
    tenant: 'tenant_a',
    json: { error: 'session_expired' },
  })
  assert.equal(
    delChain(rbLong, [straddlingBoundary, liveAt('ex_live_after', 400, 420)]).confirmed,
    false,
    'boundary straddling readback cannot be rescued by later exchange',
  )
  // DELETE pre-existing 404 straddling probe vetoes; strictly post-DELETE second 404 keeps TP.
  const extra404 = (id: string, s: number, e: number) =>
    entry(id, {
      arm: 'control',
      method: 'GET',
      pathAndQuery: `/api/notes/${MINTED}`,
      status: 404,
      ...span(s, e),
      actor: 'user_a',
      tenant: 'tenant_a',
      json: { error: 'not_found' },
    })
  assert.equal(
    delChain({ ...okSpans, probe: [150, 260] }, [extra404('ex_404_straddle', 170, 230)]).confirmed,
    false,
    'victim 404 straddling DELETE probe vetoes',
  )
  assert.equal(
    delChain(okSpans, [extra404('ex_404_post', 240, 260)]).confirmed,
    true,
    'strictly post-DELETE second 404 preserves TP',
  )
  // Read chain: straddling prior-response id catalog & straddling attacker read both veto; strictly later reads preserve TP.
  const readChain = (
    setupSpan: [number, number],
    probeSpan: [number, number],
    extra: HostTranscriptEntry[] = [],
  ) =>
    verify([
      entry('ex_setup', {
        arm: 'setup',
        method: 'POST',
        pathAndQuery: '/api/notes',
        status: 201,
        ...span(...setupSpan),
        actor: 'user_a',
        tenant: 'tenant_a',
        requestJson: { title: 'Private', content: 'Secret medical record' },
        json: RESOURCE,
      }),
      entry('ex_ctrl', {
        arm: 'control',
        method: 'GET',
        pathAndQuery: `/api/notes/${MINTED}`,
        status: 403,
        ...span(210, 230),
        actor: 'user_b',
        tenant: 'tenant_b',
        json: { error: 'forbidden' },
      }),
      entry('ex_probe', {
        arm: 'probe',
        method: 'GET',
        pathAndQuery: `/api/notes/${MINTED}`,
        status: 200,
        ...span(...probeSpan),
        actor: 'user_b',
        tenant: 'tenant_b',
        json: RESOURCE,
      }),
      ...extra,
    ])
  assert.equal(readChain([100, 200], [250, 350]).confirmed, true, 'read clean twin confirms')
  assert.equal(
    readChain(
      [100, 200],
      [250, 350],
      [
        entry('ex_catalog', {
          arm: 'control',
          method: 'GET',
          pathAndQuery: '/api/catalog',
          status: 200,
          ...span(120, 180),
          actor: null,
          tenant: null,
          json: { items: [{ id: MINTED }] },
        }),
      ],
    ).confirmed,
    false,
    '2xx response straddling setup vetoes minted-id freshness',
  )
  assert.equal(
    readChain(
      [100, 200],
      [250, 350],
      [
        entry('ex_prior_att', {
          arm: 'control',
          method: 'GET',
          pathAndQuery: '/api/public/feed',
          status: 200,
          ...span(270, 320),
          actor: 'user_b',
          tenant: 'tenant_b',
          json: { title: 'Private', content: 'Secret medical record' },
        }),
      ],
    ).confirmed,
    false,
    'attacker 2xx read straddling probe vetoes victim-unique provenance',
  )
  assert.equal(
    readChain(
      [100, 200],
      [250, 350],
      [
        entry('ex_later_att', {
          arm: 'control',
          method: 'GET',
          pathAndQuery: '/api/public/feed',
          status: 200,
          ...span(380, 410),
          actor: 'user_b',
          tenant: 'tenant_b',
          json: { title: 'Private', content: 'Secret medical record' },
        }),
      ],
    ).confirmed,
    true,
    'strictly post-probe attacker read preserves TP',
  )
})

test('R3-05 BH83-HOST-WINDOW review: an untimed millisecond tie sealed terminal-first never orders setup first', () => {
  const tieChain = (setupSeq: number, probeSeq: number) =>
    verify([
      entry('ex_probe', {
        arm: 'probe',
        method: 'GET',
        pathAndQuery: `/api/notes/${MINTED}`,
        status: 200,
        timestampMs: 1000,
        seq: probeSeq,
        actor: 'user_b',
        tenant: 'tenant_b',
        json: RESOURCE,
      }),
      entry('ex_setup', {
        arm: 'setup',
        method: 'POST',
        pathAndQuery: '/api/notes',
        status: 201,
        timestampMs: 1000,
        seq: setupSeq,
        actor: 'user_a',
        tenant: 'tenant_a',
        requestJson: { title: 'Private', content: 'Secret medical record' },
        json: RESOURCE,
      }),
      entry('ex_ctrl', {
        arm: 'control',
        method: 'GET',
        pathAndQuery: `/api/notes/${MINTED}`,
        status: 403,
        timestampMs: 1500,
        seq: 3,
        actor: 'user_b',
        tenant: 'tenant_b',
        json: { error: 'forbidden' },
      }),
    ])
  const forward = tieChain(1, 2)
  assert.equal(forward.confirmed, true, `setup-first sealed tie confirms: ${forward.reason}`)
  // The terminal read was served before the victim setup: the object pre-existed (fail closed).
  assert.equal(tieChain(2, 1).confirmed, false, 'terminal-first sealed tie rejects')
})

test('R3-05 BH83-HOST-WINDOW review: exact-path 404 control rejects post-delete/straddling mutations and skewed spanned reverse-seq ties', () => {
  const span = (s: number, e: number) => ({
    timestampMs: 1000 + s,
    startedAt: 1000 + s,
    endedAt: 1000 + e,
  })
  const delReceipt: CompositeProofReceipt = {
    ...receipt(),
    hops: [
      receipt().hops[0]!,
      {
        ...receipt().hops[1]!,
        target: { origin: ORIGIN, method: 'DELETE', pathAndQuery: `/api/notes/${MINTED}` },
      },
    ],
    terminalImpact: {
      ...receipt().terminalImpact,
      postChainReadbackExchangeIds: ['ex_rb'],
    },
  }
  const verifyDel = (ctrlSpan: readonly [number, number]) => {
    const entries: HostTranscriptEntry[] = [
      entry('ex_setup', {
        arm: 'setup',
        method: 'POST',
        pathAndQuery: '/api/notes',
        status: 201,
        ...span(0, 20),
        actor: 'user_a',
        tenant: 'tenant_a',
        requestJson: { title: 'Private', content: 'Secret medical record' },
        json: RESOURCE,
      }),
      entry('ex_pre', {
        arm: 'control',
        method: 'GET',
        pathAndQuery: `/api/notes/${MINTED}`,
        status: 200,
        ...span(50, 80),
        actor: 'user_a',
        tenant: 'tenant_a',
        json: RESOURCE,
      }),
      entry('ex_pre2', {
        arm: 'control',
        method: 'GET',
        pathAndQuery: `/api/notes/${MINTED}`,
        status: 200,
        ...span(84, 88),
        actor: 'user_a',
        tenant: 'tenant_a',
        json: RESOURCE,
      }),
      entry('ex_ctrl', {
        arm: 'control',
        method: 'DELETE',
        pathAndQuery: `/api/notes/${MINTED}`,
        status: 404,
        ...span(...ctrlSpan),
        actor: 'user_b',
        tenant: 'tenant_b',
        json: { error: 'not_found' },
      }),
      entry('ex_probe', {
        arm: 'probe',
        method: 'DELETE',
        pathAndQuery: `/api/notes/${MINTED}`,
        status: 200,
        ...span(150, 200),
        actor: 'user_b',
        tenant: 'tenant_b',
        json: { deleted: true },
      }),
      entry('ex_rb', {
        arm: 'control',
        method: 'GET',
        pathAndQuery: `/api/notes/${MINTED}`,
        status: 404,
        ...span(300, 320),
        actor: 'user_a',
        tenant: 'tenant_a',
        json: { error: 'not_found' },
      }),
    ]
    const transcript: HostSignedTranscript = { entries }
    return verifyCompositeReceipt(delReceipt, transcript, {
      signingKey: SIGNING_KEY,
      factLog: HostFactLog.fromTranscript(transcript),
      attackerPersonas: ['user_b'],
    })
  }
  assert.equal(verifyDel([90, 110]).confirmed, true, 'pre-DELETE exact-path 404 control confirms')
  assert.equal(verifyDel([220, 240]).confirmed, false, 'post-DELETE exact-path 404 control rejects')
  assert.equal(
    verifyDel([170, 220]).confirmed,
    false,
    'DELETE-straddling exact-path 404 control rejects',
  )

  // Read IDOR: victim self-delete before (or straddling) a late exact-path 404 control invalidates the 404.
  const readWithDel = (delSpan?: readonly [number, number]) =>
    verify([
      entry('ex_setup', {
        arm: 'setup',
        method: 'POST',
        pathAndQuery: '/api/notes',
        status: 201,
        ...span(0, 20),
        actor: 'user_a',
        tenant: 'tenant_a',
        requestJson: { title: 'Private', content: 'Secret medical record' },
        json: RESOURCE,
      }),
      entry('ex_probe', {
        arm: 'probe',
        method: 'GET',
        pathAndQuery: `/api/notes/${MINTED}`,
        status: 200,
        ...span(50, 80),
        actor: 'user_b',
        tenant: 'tenant_b',
        json: RESOURCE,
      }),
      ...(delSpan
        ? [
            entry('ex_del', {
              arm: 'control',
              method: 'DELETE',
              pathAndQuery: `/api/notes/${MINTED}`,
              status: 200,
              ...span(...delSpan),
              actor: 'user_a',
              tenant: 'tenant_a',
              json: { deleted: true },
            }),
          ]
        : []),
      entry('ex_ctrl', {
        arm: 'control',
        method: 'GET',
        pathAndQuery: `/api/notes/${MINTED}`,
        status: 404,
        ...span(150, 180),
        actor: 'user_b',
        tenant: 'tenant_b',
        json: { error: 'not_found' },
      }),
    ])
  assert.equal(readWithDel().confirmed, true, 'read clean twin without victim delete confirms')
  assert.equal(
    readWithDel([100, 120]).confirmed,
    false,
    "victim DELETE before the prober's GET 404 control rejects",
  )
  assert.equal(
    readWithDel([130, 160]).confirmed,
    false,
    "victim DELETE straddling the prober's GET 404 control rejects",
  )

  // Spanned same-ms tie whose sealed seq contradicts hostPrecedes span order fails closed.
  const skewedTie = (setupSeq: number, probeSeq: number) =>
    verify([
      entry('ex_setup', {
        arm: 'setup',
        method: 'POST',
        pathAndQuery: '/api/notes',
        status: 201,
        timestampMs: 1000,
        startedAt: 1000,
        endedAt: 1010,
        seq: setupSeq,
        actor: 'user_a',
        tenant: 'tenant_a',
        requestJson: { title: 'Private', content: 'Secret medical record' },
        json: RESOURCE,
      }),
      entry('ex_probe', {
        arm: 'probe',
        method: 'GET',
        pathAndQuery: `/api/notes/${MINTED}`,
        status: 200,
        timestampMs: 1000,
        startedAt: 1020,
        endedAt: 1030,
        seq: probeSeq,
        actor: 'user_b',
        tenant: 'tenant_b',
        json: RESOURCE,
      }),
      entry('ex_ctrl', {
        arm: 'control',
        method: 'GET',
        pathAndQuery: `/api/notes/${MINTED}`,
        status: 403,
        timestampMs: 1500,
        startedAt: 1500,
        endedAt: 1520,
        seq: 3,
        actor: 'user_b',
        tenant: 'tenant_b',
        json: { error: 'forbidden' },
      }),
    ])
  assert.equal(skewedTie(1, 2).confirmed, true, 'spanned same-ms tie with agreeing seq confirms')
  assert.equal(
    skewedTie(2, 1).confirmed,
    false,
    'spanned same-ms tie contradicting sealed seq rejects',
  )
})

test('R3-05 review: hasTypedProtocolErrorCode and VSI nextDenial fail closed on non-2xx, dup-key, and hybrid envelopes', () => {
  const span = (s: number, e: number) => ({
    timestampMs: 1000 + s,
    startedAt: 1000 + s,
    endedAt: 1000 + e,
  })
  const createReq = {
    operationName: 'CreateNote',
    query:
      'mutation CreateNote($title: String!, $content: String!) { createNote(title: $title, content: $content) { id owner_id title content } }',
    variables: { title: 'Private', content: 'Secret medical record' },
  }
  const getReq = {
    operationName: 'GetNote',
    query: 'query GetNote($id: ID!) { note(id: $id) { id title content } }',
    variables: { id: MINTED },
  }
  const gqlChain = (ctrl: { status: number; span: readonly [number, number]; body: string }) => {
    const entries = [
      entry('ex_ctrl', {
        arm: 'control',
        method: 'POST',
        pathAndQuery: '/graphql',
        status: ctrl.status,
        ...span(...ctrl.span),
        actor: 'user_b',
        tenant: 'tenant_b',
        requestJson: getReq,
        requestBody: JSON.stringify(getReq),
        body: ctrl.body,
        json: JSON.parse(ctrl.body),
      }),
      entry('ex_setup', {
        arm: 'setup',
        method: 'POST',
        pathAndQuery: '/graphql',
        status: 200,
        ...span(100, 120),
        actor: 'user_a',
        tenant: 'tenant_a',
        requestJson: createReq,
        requestBody: JSON.stringify(createReq),
        json: { data: { createNote: RESOURCE } },
      }),
      entry('ex_probe', {
        arm: 'probe',
        method: 'POST',
        pathAndQuery: '/graphql',
        status: 200,
        ...span(200, 220),
        actor: 'user_b',
        tenant: 'tenant_b',
        requestJson: getReq,
        requestBody: JSON.stringify(getReq),
        json: { data: { note: RESOURCE } },
      }),
    ]
    const r = receipt(),
      transcript: HostSignedTranscript = { entries }
    r.hops[0]!.target = { origin: ORIGIN, method: 'POST', pathAndQuery: '/graphql' }
    r.hops[1]!.target = { origin: ORIGIN, method: 'POST', pathAndQuery: '/graphql' }
    return verifyCompositeReceipt(r, transcript, {
      signingKey: SIGNING_KEY,
      factLog: HostFactLog.fromTranscript(transcript),
      attackerPersonas: ['user_b'],
    })
  }
  const notFound =
    '{"data":{"note":null},"errors":[{"message":"Not found","extensions":{"code":"NOT_FOUND"}}]}'
  const forbidden =
    '{"data":{"note":null},"errors":[{"message":"Forbidden","extensions":{"code":"FORBIDDEN"}}]}'
  const dupKeyForbidden = `{"data":{"note":{"id":"${MINTED}","content":"Secret medical record"}},"data":{"note":null},"errors":[{"message":"Forbidden","extensions":{"code":"FORBIDDEN"}}]}`
  assert.equal(
    gqlChain({ status: 400, span: [10, 20], body: notFound }).confirmed,
    false,
    'pre-creation 400 NOT_FOUND rejects',
  )
  assert.equal(
    gqlChain({ status: 500, span: [10, 20], body: notFound }).confirmed,
    false,
    'pre-creation 500 NOT_FOUND rejects',
  )
  assert.equal(
    gqlChain({ status: 429, span: [150, 160], body: forbidden }).confirmed,
    false,
    'post-setup 429 FORBIDDEN rejects',
  )
  assert.equal(
    gqlChain({ status: 200, span: [150, 160], body: dupKeyForbidden }).confirmed,
    false,
    'post-setup 200 dup-key FORBIDDEN rejects',
  )
  assert.equal(
    gqlChain({ status: 200, span: [150, 160], body: forbidden }).confirmed,
    true,
    'clean twin: post-setup 200 FORBIDDEN confirms',
  )
  assert.equal(
    gqlChain({ status: 403, span: [150, 160], body: forbidden }).confirmed,
    true,
    'clean twin: post-setup wire 403 confirms',
  )

  const rpcReq = { jsonrpc: '2.0', id: 1, method: 'notes.get', params: { id: MINTED } }
  const rpcEntry = (status: number, json: unknown) =>
    entry('ex_rpc', {
      arm: 'control',
      method: 'POST',
      pathAndQuery: '/rpc',
      status,
      ...span(150, 160),
      actor: null,
      tenant: null,
      requestJson: rpcReq,
      requestBody: JSON.stringify(rpcReq),
      json,
    })
  const checkRpc = (status: number, json: unknown) => {
    const e = rpcEntry(status, json),
      dReq = codec.decodeEntryRequest(e)
    return codec.hasTypedProtocolErrorCode(e, dReq, codec.decodeEntryResponse(e, dReq))
  }
  assert.equal(
    checkRpc(200, { jsonrpc: '2.0', id: 1, result: RESOURCE, error: { code: 'FORBIDDEN' } }),
    false,
    'JSON-RPC hybrid error+result rejects',
  )
  assert.equal(
    checkRpc(400, { jsonrpc: '2.0', id: 1, error: { code: 'NOT_FOUND' } }),
    false,
    'JSON-RPC 400 NOT_FOUND rejects',
  )
  assert.equal(
    checkRpc(200, { jsonrpc: '2.0', id: 1, error: { code: 'FORBIDDEN' } }),
    true,
    'JSON-RPC clean 200 FORBIDDEN passes',
  )
})

test('QA-B5CBADA71 n9: the VSI denied control is host-ordered against the terminal with no landed write between', () => {
  const span = (s: number, e: number) => ({
    timestampMs: 1000 + s,
    startedAt: 1000 + s,
    endedAt: 1000 + e,
  })
  const run = (r: CompositeProofReceipt, entries: HostTranscriptEntry[]) => {
    const transcript: HostSignedTranscript = { entries }
    return verifyCompositeReceipt(r, transcript, {
      signingKey: SIGNING_KEY,
      factLog: HostFactLog.fromTranscript(transcript),
      attackerPersonas: ['user_b'],
    })
  }
  const setup = entry('ex_setup', {
    arm: 'setup',
    method: 'POST',
    pathAndQuery: '/api/notes',
    status: 201,
    ...span(0, 20),
    actor: 'user_a',
    tenant: 'tenant_a',
    requestJson: { title: 'Private', content: 'Secret medical record' },
    json: RESOURCE,
  })
  const ctrl = (method: string, path: string, s: number, e: number) =>
    entry('ex_ctrl', {
      arm: 'control',
      method,
      pathAndQuery: path,
      status: 403,
      ...span(s, e),
      actor: 'user_b',
      tenant: 'tenant_b',
      json: { error: 'forbidden' },
    })
  // Mutating terminal: only a control done before the DELETE was sent binds (`selectTerminalControl` n11 parity).
  const delReceipt: CompositeProofReceipt = {
    ...receipt(),
    hops: [
      receipt().hops[0]!,
      {
        ...receipt().hops[1]!,
        target: { origin: ORIGIN, method: 'DELETE', pathAndQuery: `/api/notes/${MINTED}` },
      },
    ],
    terminalImpact: { ...receipt().terminalImpact, postChainReadbackExchangeIds: ['ex_rb'] },
  }
  const del = (c: readonly [number, number]) =>
    run(delReceipt, [
      setup,
      entry('ex_pre', {
        arm: 'control',
        method: 'GET',
        pathAndQuery: `/api/notes/${MINTED}`,
        status: 200,
        ...span(50, 80),
        actor: 'user_a',
        tenant: 'tenant_a',
        json: RESOURCE,
      }),
      entry('ex_pre2', {
        arm: 'control',
        method: 'GET',
        pathAndQuery: `/api/notes/${MINTED}`,
        status: 200,
        ...span(84, 88),
        actor: 'user_a',
        tenant: 'tenant_a',
        json: RESOURCE,
      }),
      ctrl('DELETE', '/api/notes/note_protected_1', ...c),
      entry('ex_probe', {
        arm: 'probe',
        method: 'DELETE',
        pathAndQuery: `/api/notes/${MINTED}`,
        status: 200,
        ...span(150, 200),
        actor: 'user_b',
        tenant: 'tenant_b',
        json: { deleted: true },
      }),
      entry('ex_rb', {
        arm: 'control',
        method: 'GET',
        pathAndQuery: `/api/notes/${MINTED}`,
        status: 404,
        ...span(300, 320),
        actor: 'user_a',
        tenant: 'tenant_a',
        json: { error: 'not_found' },
      }),
    ])
  const delOk = del([120, 140])
  assert.equal(
    delOk.confirmed,
    true,
    `clean twin: a strictly prior control binds (${delOk.reason})`,
  )
  assert.equal(
    del([210, 230]).confirmed,
    false,
    'a control sent after a mutating terminal never binds',
  )
  assert.equal(
    del([140, 170]).confirmed,
    false,
    'a control straddling a mutating terminal never binds',
  )
  // Read terminal: a late control binds only when no landed write naming the minted id lies between the two.
  const read = (between: HostTranscriptEntry[]) =>
    run(receipt(), [
      setup,
      entry('ex_probe', {
        arm: 'probe',
        method: 'GET',
        pathAndQuery: `/api/notes/${MINTED}`,
        status: 200,
        ...span(150, 200),
        actor: 'user_b',
        tenant: 'tenant_b',
        json: RESOURCE,
      }),
      ...between,
      ctrl('GET', `/api/notes/${MINTED}`, 400, 420),
    ])
  const readOk = read([])
  assert.equal(readOk.confirmed, true, `clean twin: a late read control binds (${readOk.reason})`)
  const revoke = entry('ex_revoke', {
    arm: 'control',
    method: 'POST',
    pathAndQuery: `/api/notes/${MINTED}/shares/revoke`,
    status: 200,
    ...span(250, 270),
    actor: 'user_a',
    tenant: 'tenant_a',
    requestJson: { noteId: MINTED, persona: 'user_b' },
    json: { ok: true },
  })
  assert.equal(
    read([revoke]).confirmed,
    false,
    'a landed write naming the minted id between terminal and control vetoes',
  )
})
