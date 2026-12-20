/**
 * @kernel
 * DESIGN-JAM-DJ-BL4 S2: dead wordlist / duplicated regex diet.
 *
 *   - The 2-persona victim-setup invariant reads credential request headers through the shared kernel credential
 *     predicate (`exchangeAuthHeaderPredicate`, empty attestation) plus the anti-forgery pair, not a private copy of the
 *     header vocabulary: a paired TP (a header-less anonymous 401 control confirms) and clean twins (the same control
 *     presenting any floor credential header is not anonymous and rejects).
 *   - `formatHintEndpoint` is `METHOD /segs` only: a remediation hint never echoes a query (or a query secret).
 *   - family-1 stub classification stays structural: epoch timestamps and `estado` HTTP codes stay metadata after the
 *     dead FR/ES tokens are gone.
 *   - `tenancy-peer-midtier.ts` no longer re-exports `peerTierOf`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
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
import * as midtier from '../src/server/kernel/oracles/tenancy-peer-midtier.ts'
import {
  collectDeniedResourceControlTargets,
  formatHintEndpoint,
  type ConversionEntryLike,
} from '../src/server/kernel/support/conversion-guards.ts'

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
    ...(o.requestJson !== undefined ? { requestJson: o.requestJson } : {}),
    requestHeaders: o.requestHeaders ?? (o.actor ? { authorization: `Bearer tok-${o.actor}` } : {}),
    responseHeaders: { 'content-type': 'application/json' },
  }
  const base: HostTranscriptEntry = {
    exchangeId,
    origin: ORIGIN,
    step,
    timestampMs: o.timestampMs,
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

function verifyWithControlHeaders(requestHeaders: Record<string, string>) {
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
      status: 401,
      timestampMs: 1500,
      actor: null,
      requestHeaders,
      json: { error: 'unauthorized' },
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

test('@kernel TP: a header-less (or non-credential-header) anonymous 401 control confirms the 2-persona victim-setup read', () => {
  const controls: Array<Record<string, string>> = [{}, { accept: 'application/json' }]
  for (const headers of controls) {
    const res = verifyWithControlHeaders(headers)
    assert.equal(res.confirmed, true, `${JSON.stringify(headers)}: ${res.reason}`)
  }
})

test('@kernel clean-twin: an anonymous control presenting any floor or anti-forgery credential header rejects', () => {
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
  for (const name of credentialHeaders) {
    const res = verifyWithControlHeaders({ [name]: 'junk-invalid-credential-999' })
    assert.equal(res.confirmed, false, `${name} on the anonymous control must reject`)
    assert.ok(
      res.reason.startsWith('victim_setup_idor_missing_denied_control'),
      `${name}: ${res.reason}`,
    )
  }
})

test('@kernel formatHintEndpoint is METHOD /segs only and a denied control hint never echoes its query', () => {
  assert.equal(formatHintEndpoint(' get ', ['v1', 'audit', 'vault']), 'GET /v1/audit/vault')
  assert.equal(formatHintEndpoint('POST', ['a\nb']), 'POST /a b')
  assert.ok(
    formatHintEndpoint(
      'GET',
      Array.from({ length: 80 }, (_, i) => `seg${i}`),
    ).length <= 120,
  )
  const ctl = (exchangeId: string, pathAndQuery: string): ConversionEntryLike => ({
    exchangeId,
    step: { method: 'GET', status: 403, arm: 'control', pathAndQuery },
  })
  const segsOf = (e: ConversionEntryLike) =>
    (e.step.pathAndQuery ?? '').split('?')[0]!.split('/').filter(Boolean)
  const targets = collectDeniedResourceControlTargets({
    citedReadbacks: [
      { exchangeId: 'rb', step: { method: 'GET', status: 200, pathAndQuery: '/v1/tokens' } },
    ],
    controlPool: [
      ctl('c1', '/v1/audit/vault?tenant=t1&api_key=k_live_123&sig=abc'),
      ctl('c2', '/v1/reports?page=2'),
    ],
    segsOf,
    isEligibleControl: () => true,
  })
  assert.deepEqual(targets, ['GET /v1/audit/vault', 'GET /v1/reports'])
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
  const src = readFileSync(
    new URL('../src/server/kernel/oracles/family-1.ts', import.meta.url),
    'utf8',
  )
  assert.doesNotMatch(src, /horodatage|statut|_\(\?:en\|am\)/)
  assert.match(src, /estado/)
})

test('@kernel tenancy-peer-midtier no longer re-exports peerTierOf', () => {
  assert.equal('peerTierOf' in midtier, false)
})
