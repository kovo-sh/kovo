/**
 * @kernel
 * DESIGN-JAM-DJ-BL4 S2: dead wordlist / duplicated regex diet.
 *
 *   - The 2-persona victim-setup invariant reads credential request headers through the shared kernel credential
 *     predicate (`exchangeAuthHeaderPredicate`, empty attestation) plus the anti-forgery pair, not a private copy of the
 *     header vocabulary: a paired TP (the prober's own 403 confirms, beside content negotiation too) and clean twins (the
 *     same control presenting another floor credential header rejects, and so does every credential-free 401: FP-18).
 *   - family-1 stub classification keeps epoch timestamps and `estado` HTTP codes as metadata.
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
import type { ImpactStep } from '../src/server/proof-receipt.ts'
import { isJobOrHandleStub } from '../src/server/kernel/oracles/family-2.ts'

const ORIGIN = 'https://app.example.test'
const SIGNING_KEY = 'dj-bl4-s2-wordlist-regex-diet-test-key'
const NOTE = 'note_a9c4e7'
const NOTE_JSON = {
  id: NOTE,
  ownerId: 'user_a',
  title: 'Private',
  content: 'Secret medical record',
}

function entry(
  exchangeId: string,
  o: {
    arm: 'setup' | 'control' | 'probe'
    method: string
    pathAndQuery: string
    status: number
    timestampMs: number
    actor: 'user_a' | 'user_b' | null
    json: unknown
    requestJson?: unknown
    requestHeaders?: Record<string, string>
  },
): HostTranscriptEntry {
  const tenant = o.actor === 'user_a' ? 'tenant_a' : o.actor === 'user_b' ? 'tenant_b' : null
  const step: ImpactStep = {
    id: exchangeId,
    arm: o.arm,
    method: o.method,
    status: o.status,
    route: o.pathAndQuery.split('?')[0]!,
    pathAndQuery: o.pathAndQuery,
    actor: {
      handle: o.actor,
      role: o.actor ? 'member' : null,
      tenant,
      auth: o.actor ? 'bearer' : 'unknown',
      sameSite: null,
    },
    json: o.json,
    body: JSON.stringify(o.json),
    ...(o.requestJson !== undefined ? { requestJson: o.requestJson } : {}),
    requestHeaders: o.requestHeaders ?? (o.actor ? { authorization: `Bearer tok-${o.actor}` } : {}),
    responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId,
    origin: ORIGIN,
    step,
    timestampMs: o.timestampMs,
    seq: o.timestampMs,
    actorPersona: o.actor,
    actorRoleLabel: o.actor ? `member (${tenant})` : null,
    ...(tenant !== null ? { actorTenant: tenant } : {}),
    cleanSession: true,
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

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

const RECEIPT: CompositeProofReceipt = {
  chainId: 'dj-bl4-s2-chain',
  terminalVulnClass: 'idor',
  hops: [
    hop('hop_1', 'POST', '/api/notes', 'ex_setup', 'Victim creates fresh private resource.'),
    hop(
      'hop_2',
      'GET',
      `/api/notes/${NOTE}`,
      'ex_probe',
      'Attacker reads victim private resource across accounts.',
    ),
  ],
  causalEdges: [
    {
      kind: 'value_binding',
      fromHopId: 'hop_1',
      toHopId: 'hop_2',
      valueDigest: sha256Hex(NOTE),
      sourceExchangeId: 'ex_setup',
      targetExchangeId: 'ex_probe',
    },
  ],
  terminalImpact: {
    terminalHopId: 'hop_2',
    terminalExchangeId: 'ex_probe',
    claimedImpact:
      'Distinct non-elevated attacker read victim private resource created in setup hop.',
    summary: 'Distinct non-elevated attacker read victim private resource created in setup hop.',
    preChainControlExchangeIds: ['ex_ctrl'],
    postChainReadbackExchangeIds: [],
  },
  replayMode: 'fresh_clean_replay',
}

/** The control is the prober's own refusal (`user_b`, `403`), or a credential-free one (`null`, `401`). */
function verifyWithControlHeaders(actor: 'user_b' | null, requestHeaders: Record<string, string>) {
  const entries = [
    entry('ex_setup', {
      arm: 'setup',
      method: 'POST',
      pathAndQuery: '/api/notes',
      status: 201,
      timestampMs: 1000,
      actor: 'user_a',
      requestJson: { title: 'Private', content: 'Secret medical record' },
      json: NOTE_JSON,
    }),
    entry('ex_ctrl', {
      arm: 'control',
      method: 'GET',
      pathAndQuery: `/api/notes/${NOTE}`,
      status: actor === null ? 401 : 403,
      timestampMs: 1500,
      actor,
      requestHeaders,
      json: { error: actor === null ? 'unauthorized' : 'forbidden' },
    }),
    entry('ex_probe', {
      arm: 'probe',
      method: 'GET',
      pathAndQuery: `/api/notes/${NOTE}`,
      status: 200,
      timestampMs: 2000,
      actor: 'user_b',
      json: NOTE_JSON,
    }),
  ]
  const transcript: HostSignedTranscript = { entries }
  return verifyCompositeReceipt(RECEIPT, transcript, {
    signingKey: SIGNING_KEY,
    factLog: HostFactLog.fromTranscript(transcript),
    attackerPersonas: ['user_b'],
  })
}

const PROBER = { authorization: 'Bearer tok-user_b' }
const MISSING = 'owner_planted_missing_denied_control'

test("@kernel TP: the prober's own 403 control (bare or beside a non-credential header) confirms the 2-persona victim-setup read", () => {
  const controls: Array<Record<string, string>> = [{}, { accept: 'application/json' }]
  for (const headers of controls) {
    const own = verifyWithControlHeaders('user_b', { ...PROBER, ...headers })
    assert.equal(own.confirmed, true, `${JSON.stringify(headers)}: ${own.reason}`)
    // FP-18: the same request refused to an anonymous caller says nothing of the prober.
    const anon = verifyWithControlHeaders(null, headers)
    assert.equal(anon.confirmed, false, JSON.stringify(headers))
    assert.ok(anon.reason.startsWith(MISSING), anon.reason)
  }
})

test('@kernel clean-twin: a control presenting any other floor or anti-forgery credential header rejects', () => {
  // The 7 forwarding names + 3 kernel floor names (`exchangeAuthHeaderPredicate`, empty attestation) + the CSRF pair.
  const credentialHeaders = [
    'authorization',
    'proxy-authorization',
    'cookie',
    'x-api-key',
    'x-auth-token',
    'x-access-token',
    'x-session-token',
    'api-key',
    'private-token',
    'x-token',
    'x-csrf-token',
    'x-xsrf-token',
    'X-Api-Key',
    ' Private-Token ',
  ]
  for (const name of credentialHeaders)
    for (const actor of [null, 'user_b'] as const) {
      const own = actor === null ? {} : PROBER
      const res = verifyWithControlHeaders(actor, {
        ...own,
        [name]: 'junk-invalid-credential-999',
      })
      assert.equal(res.confirmed, false, `${name} on the control of ${actor} must reject`)
      assert.ok(res.reason.startsWith(MISSING), `${name} (${actor}): ${res.reason}`)
    }
})

test('@kernel family-1 stub classification stays structural: epoch timestamps and `estado` codes remain metadata', () => {
  const stubs: Array<[unknown, number, string]> = [
    [
      {
        trabajo_id: 'tr_9',
        estado: 'encolado',
        url_descarga: '/archivos/1',
        creado_en: 1_700_000_000,
      },
      202,
      'POST',
    ],
    [
      {
        tache: {
          id: 't_1',
          etat: 'en_cours',
          lien: 'https://cdn.example/f1',
          horodatage: 1_700_000_000,
        },
      },
      200,
      'GET',
    ],
    [
      {
        entregas: [
          { id: 'ent_1', estado: 401, registro: 'entrega rechazada: 401', ts: 1_700_000_000 },
        ],
      },
      200,
      'GET',
    ],
  ]
  for (const [json, status, method] of stubs)
    assert.equal(isJobOrHandleStub(json, undefined, status, method), true, JSON.stringify(json))
})
