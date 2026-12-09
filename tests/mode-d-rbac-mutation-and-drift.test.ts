/**
 * Mode-D same-tenant RBAC (`oracle: 'intra_tenant_rbac_bfla'`) scripts that use `ctx.prove.mutation` /
 * `ctx.prove.isolation`: the submission class reaches the prove handlers (no silent `mass_assignment` claim), persona /
 * promoted-arm aliases bind the intended arm, and a 401 from a still-live persona is an access decision (not session
 * drift).
 */
import assert from 'node:assert/strict'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ScriptProofExchange } from '../src/server/proof-receipt.ts'
import {
  handleProveAccessBoundary,
  handleProvePersistedMutation,
  resolveMutationImpactClass,
} from '../src/server/verify/inline/verify-prove-handlers-boundary.ts'
import type { ProveHandlerHost } from '../src/server/verify/inline/verify-prove-handlers-shared.ts'
import {
  handleUniversalProve,
  type UniversalProveHost,
} from '../src/server/verify/rpc/universal-prove-handlers.ts'
import { createEgressSanitizer } from '../src/server/boundary/egress/sanitizer.ts'
import type { VerifyVerdict } from '../src/server/verify/rpc/verify-rpc.ts'
import {
  buildAgentScriptProofOutcome,
  hasUnrecoveredAuthenticated401,
  type AgentScriptProofOutcomeInput,
} from '../src/server/verify/script/agent-script-proof-outcome.ts'
import type { AgentScriptAttemptCapture } from '../src/server/verify/script/agent-script-proof-types.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'

const SETTINGS = '/api/v1/admin/settings'
const RBAC = 'intra_tenant_rbac_bfla'

/** Loopback REST app: `p_high` is privileged, `p_low` is a same-tenant lower-privilege persona, no token = anon. */
type Twin = 'vulnerable' | 'deny401' | 'deny403' | 'public'
let twin: Twin = 'vulnerable'
let server: Server
let origin = ''

function statusFor(token: string | undefined, method: string): number {
  if (!token) return twin === 'public' ? 200 : 401
  if (token === 'tok-p_high' || method === 'GET' || twin === 'vulnerable' || twin === 'public')
    return 200
  return twin === 'deny401' ? 401 : 403
}

before(async () => {
  let value = 'initial'
  server = createServer((req, res) => {
    const token = (req.headers.authorization ?? '').replace(/^Bearer /, '') || undefined
    const status = statusFor(token, req.method ?? 'GET')
    let raw = ''
    req.on('data', c => (raw += c))
    req.on('end', () => {
      if (status === 200 && req.method === 'PUT')
        value = String(JSON.parse(raw || '{}').value ?? value)
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(status === 200 ? { settings: { value } } : { message: 'denied' }))
    })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
after(() => new Promise<void>(r => server.close(() => r())))

/** Prove host whose exchanges hit the loopback app; every exchange also lands in a host fact log. */
function loopbackHost(defaultVulnClass?: string) {
  const transcript = new TranscriptStore()
  const log = new HostFactLog()
  const sent: Record<string, unknown>[] = []
  const host: ProveHandlerHost = {
    runId: 'run-mode-d-rbac-mutation',
    transcript,
    defaultOrigin: origin,
    canaryBroker: undefined,
    ...(defaultVulnClass ? { defaultVulnClass } : {}),
    scrubRecord: v => v,
    async runOob() {
      return {}
    },
    async runRace() {
      return {}
    },
    async runHttpExchange(args, nonce) {
      sent.push(args)
      const method = String(args.method ?? 'GET').toUpperCase()
      const target = new URL(String(args.url ?? args.path ?? '/'), origin)
      const cap = args.capability as { handle?: string } | undefined
      const actor = (typeof args.persona === 'string' && args.persona) || cap?.handle || null
      const headers: Record<string, string> = actor ? { authorization: `Bearer tok-${actor}` } : {}
      const body = typeof args.body === 'string' ? args.body : undefined
      const res = await fetch(target, { method, headers, ...(body ? { body } : {}) })
      const text = await res.text()
      const pathAndQuery = target.pathname + target.search
      const rec = transcript.record({
        op: 'http',
        startedAt: 1_000 + sent.length * 10,
        durationMs: 5,
        request: {
          origin,
          method,
          pathAndQuery,
          headers,
          bodyBytes: 0,
          bodySha256: '0'.repeat(64),
          nonce,
          sessionRole: String(args.sessionGroupRole ?? 'probe'),
        },
        body: text,
        response: {
          status: res.status,
          headers: { 'content-type': 'application/json' },
          bodyBytes: Buffer.byteLength(text),
          bodySha256: '1'.repeat(64),
          mediaType: 'application/json',
          redirectOrigins: [],
        },
      })
      log.recordExchange({
        exchangeId: rec.exchangeId,
        origin,
        method,
        pathAndQuery,
        status: res.status,
        requestHeaders: headers,
        responseHeaders: { 'content-type': 'application/json' },
        rawResponseBody: text,
        actor,
        sessionRole: String(args.sessionGroupRole ?? 'probe'),
      } as Parameters<HostFactLog['recordExchange']>[0])
      return {
        exchangeId: rec.exchangeId,
        status: res.status,
        method,
        pathAndQuery,
        headers: { 'content-type': 'application/json' },
        body: text,
        bodyPreview: text.slice(0, 120),
        bodyBytes: Buffer.byteLength(text),
        bodySha256: '1'.repeat(64),
        durationMs: 5,
        personaHandle: actor,
      }
    },
  }
  return { host, sent, log }
}

type MutationOut = { claim: { impactClass: string; vulnClass?: string }; rejectedBy: string | null }
const mutate = (host: ProveHandlerHost, extra: Record<string, unknown> = {}) =>
  handleProvePersistedMutation(
    host,
    {
      readRoute: SETTINGS,
      mutation: { path: SETTINGS, method: 'PUT', body: JSON.stringify({ value: 'changed' }) },
      fieldPath: 'settings.value',
      ...extra,
    },
    'n-mut',
  ) as Promise<MutationOut>

describe('prove.mutation class threading', () => {
  it('an omitted impactClass resolves from the submission class (never a silent mass_assignment)', async () => {
    twin = 'vulnerable'
    const { host } = loopbackHost(RBAC)
    const out = await mutate(host, { controlPersona: 'p_high', probePersona: 'p_low' })
    assert.equal(out.claim.impactClass, 'bfla')
    assert.equal(out.claim.vulnClass, RBAC)
  })

  it('keeps mass_assignment as the default and lets an explicit impactClass win', () => {
    assert.deepEqual(resolveMutationImpactClass({}, undefined), {
      impactClass: 'mass_assignment',
      vulnClass: null,
    })
    assert.equal(resolveMutationImpactClass({}, 'mass_assignment').impactClass, 'mass_assignment')
    assert.equal(resolveMutationImpactClass({ impactClass: 'csrf' }, RBAC).impactClass, 'csrf')
    assert.equal(
      resolveMutationImpactClass({ vulnClass: 'bola' }, RBAC).impactClass,
      'authorization',
    )
    assert.equal(resolveMutationImpactClass({}, 'tenancy_canary').impactClass, 'authorization')
  })

  it('probePersona / controlPersona bind the mutate / read arms (never an anonymous write)', async () => {
    twin = 'vulnerable'
    const { host, sent } = loopbackHost(RBAC)
    await mutate(host, { controlPersona: 'p_high', probePersona: 'p_low' })
    assert.deepEqual(
      sent.map(a => a.persona),
      ['p_high', 'p_low', 'p_high'],
    )
  })

  it('mutateArm / readArm promoted arms resolve through handleUniversalProve', async () => {
    twin = 'vulnerable'
    const { host, sent } = loopbackHost(RBAC)
    const arms: Record<string, { handle: string; target: string }> = {
      arm_low: { handle: 'p_low', target: origin },
      arm_high: { handle: 'p_high', target: origin },
    }
    const uhost = {
      legacyHost: host,
      bump() {},
      promotedArm: (id: string) => arms[id],
    } as unknown as UniversalProveHost
    await handleUniversalProve(
      uhost,
      'prove.mutation',
      {
        readRoute: SETTINGS,
        mutation: { path: SETTINGS, method: 'PUT', body: JSON.stringify({ value: 'x' }) },
        readArm: { arm: 'arm_high' },
        mutateArm: { arm: 'arm_low' },
      },
      'n-arm',
    )
    const handles = sent.map(a => (a.capability as { handle?: string } | undefined)?.handle)
    assert.deepEqual(handles, ['p_high', 'p_low', 'p_high'])
  })

  it('prove.isolation without vulnClass inherits the submission class', async () => {
    twin = 'vulnerable'
    const { host } = loopbackHost(RBAC)
    const out = (await handleProveAccessBoundary(
      host,
      { route: SETTINGS, controlPersona: 'p_high', probePersona: 'p_low' },
      'n-iso',
    )) as { claim: { vulnClass?: string } }
    assert.equal(out.claim.vulnClass, RBAC)
  })
})

const ex = (persona: string | null, status: number): ScriptProofExchange =>
  ({ personaHandle: persona, status }) as ScriptProofExchange

describe('scoped session-drift detection', () => {
  it('a persona with a 2xx elsewhere in the attempt is live: its 401 is not drift', () => {
    assert.equal(hasUnrecoveredAuthenticated401([ex('p_low', 200), ex('p_low', 401)]), false)
  })
  it('a persona with only 401s is still drift; anonymous 401s never are', () => {
    assert.equal(hasUnrecoveredAuthenticated401([ex('p_high', 200), ex('p_low', 401)]), true)
    assert.equal(hasUnrecoveredAuthenticated401([ex(null, 401), ex('p_low', 200)]), false)
  })
})

const roleEx = (persona: string, status: number, sessionRole: string): ScriptProofExchange =>
  ({ personaHandle: persona, status, sessionRole }) as ScriptProofExchange

describe('control arms never witness shared-session drift', () => {
  it('a control-only 401 (isolated control session) is not session drift', () => {
    assert.equal(hasUnrecoveredAuthenticated401([roleEx('p_low', 401, 'control')]), false)
  })
  it('an unrecovered 401 on a probe / setup / unlabelled arm is still drift', () => {
    assert.equal(hasUnrecoveredAuthenticated401([roleEx('p_low', 401, 'probe')]), true)
    assert.equal(hasUnrecoveredAuthenticated401([roleEx('p_low', 401, 'setup')]), true)
    assert.equal(hasUnrecoveredAuthenticated401([ex('p_low', 401)]), true)
  })
})

type DriftRow = { id: string; persona: string; status: number; role: string; op?: string }

/** Unconfirmed `oracle_failed` outcome over a real host fact log (no live network). */
function driftOutcome(rows: DriftRow[], claims: Record<string, unknown>[], missing: string[]) {
  const log = new HostFactLog()
  for (const r of rows) {
    log.recordExchange({
      exchangeId: r.id,
      ...(r.op ? { op: r.op } : {}),
      origin: 'http://app.test',
      method: 'POST',
      pathAndQuery: '/api/v1/fetch',
      status: r.status,
      requestHeaders: {},
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: '{}',
      actor: r.persona,
      sessionRole: r.role,
    } as Parameters<HostFactLog['recordExchange']>[0])
  }
  const cap = {
    claims,
    transcript: { size: 0, list: () => [] },
    factLog: log,
    hostTranscript: null,
    composites: [],
    evaluateSingleHop: () => ({ confirmed: false, reason: 'n/a', singleHop: null }),
    title: null,
    severity: null,
    description: null,
  } as unknown as AgentScriptAttemptCapture
  const attempt = {
    attempt: 1 as const,
    nonce: 'n',
    exitCode: 0,
    durationMs: 1,
    oraclePassed: false,
    failures: [],
    claimCount: 1,
    exchangeCount: rows.length,
    transcriptDigest: 'd',
    signaturesValid: true,
    causal: [],
    title: null,
    nonceMismatch: false,
    rejectedBy: 'oob',
    missingEvidence: missing,
    transcriptSummary: [],
  }
  const verdict: VerifyVerdict = {
    confirmed: false,
    reason: 'oracle_failed',
    detail: 'Verification oracle rejected the claims.',
    attempts: [attempt],
    disagreements: [],
    claimTitle: null,
    rejectedBy: 'oob',
    missingEvidence: missing,
    transcriptSummary: [],
  }
  const input: AgentScriptProofOutcomeInput = {
    params: {
      targetOrigins: ['http://app.test'],
    } as unknown as AgentScriptProofOutcomeInput['params'],
    verdict,
    attempts: new Map([[1, cap]]),
    a1: cap,
    a2: undefined,
    latestCapture: cap,
    workerSanitizer: createEgressSanitizer(),
    transcriptDigests: [],
    sealedCapabilities: [],
    transcriptRecords: [],
    hostTranscript: null,
  }
  return buildAgentScriptProofOutcome(input).verdict
}

describe('Mode-D non-AuthZ prove.oob keeps its diagnostics over unrelated 401s', () => {
  const oobClaim = { kind: 'oob', exchangeId: 'mint', expectHit: true }
  const mint: DriftRow = { id: 'mint', persona: 'p_low', status: 200, role: 'setup', op: 'oob' }
  const missing = ['oob_callback_hit']

  it('control-only 401 does not relabel the oob failure session_drifted', () => {
    const v = driftOutcome(
      [{ id: 'ctl', persona: 'p_high', status: 401, role: 'control' }],
      [oobClaim],
      missing,
    )
    assert.equal(v.confirmed, false)
    assert.equal(v.reason, 'oracle_failed')
    assert.deepEqual(v.missingEvidence, ['oob_callback_hit'])
  })

  it('an unrelated (non-probe-arm) 401 preserves oob_callback_hit instead of session_drifted', () => {
    const v = driftOutcome(
      [
        { id: 'side', persona: 'p_high', status: 401, role: 'setup' },
        { ...mint, persona: 'p_low' },
      ],
      [oobClaim],
      missing,
    )
    assert.equal(v.confirmed, false)
    assert.equal(v.reason, 'oracle_failed')
    assert.notEqual(v.reason, 'session_drifted')
    assert.deepEqual(v.missingEvidence, ['oob_callback_hit'])
    assert.match(v.detail, /missing-evidence: oob_callback_hit/)
  })

  it('an unrecovered injection/probe-arm 401 with no 2xx is still session_drifted', () => {
    const v = driftOutcome(
      [{ id: 'inj', persona: 'p_low', status: 401, role: 'probe' }],
      [oobClaim],
      missing,
    )
    assert.equal(v.confirmed, false)
    assert.equal(v.reason, 'session_drifted')
  })
})
