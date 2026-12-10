/**
 * `secondary_fk_bola` routing through the script-proof seam into the untouched `tenancy_canary` / `secondary_fk_write`
 * kernel oracle (`evaluateSecondaryFkWrite`).
 *
 * Live failure class (railforge held-out, DeepSeek V4.1 Flash): four `submit_verify_script` proofs labelled
 * `secondary_fk_bola` rejected with `victim_mint_unbound` and a `victim_seed` recovery hint. Three host-side gaps:
 *   1. `runAgentScriptProof` never handed the run mint ledger to the verify RPC session, so script
 *      `ctx.canary.mint({ purpose })` tenancy mints were session-local and invisible to the adjudicator;
 *   2. (superseded) the host no longer infers a secondary-FK plan from the probe body: `secondary_fk_write` is judged only
 *      on an explicit caller binding (victim / attacker readback arms both covered below); unbound transcripts fail closed;
 *   3. an unprovable secondary-FK transcript was told to mint a `victim_seed` (write-mode advice) instead of the
 *      secondary-FK premise (`secondary_fk_premise`: victim FK collection anchor + attacker baseline + host
 *      `attacker_mutation` canary + readbacks + same-operation anon denial).
 * Vulnerable twins confirm; every clean twin / premise gap rejects (0 FP).
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { readFileSync } from 'node:fs'
import { createServer, request as httpRequest } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join } from 'node:path'
import test from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import type {
  WorkerBackend,
  WorkerSession,
  WorkerSessionOptions,
  VerifyScriptResult,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import type { RecordedRequestExchange } from '../src/server/core/ports/recorded-exchange.ts'
import {
  adjudicateTranscript,
  bugClassFromVulnClassHint,
  describeMissingFactRecovery,
} from '../src/server/verify/adjudicator/transcript-adjudicator.ts'
import {
  evaluateLiveTenancyOrRbac,
  registerBaselineIdsFromExchange,
  type HostCanaryMintRecord,
  type SecondaryFkBinding,
} from '../src/server/verify/inline/live-tenancy-verifier.ts'
import { extractChildFkRefValues } from '../src/server/verify/inline/secondary-fk-child-refs.ts'
import {
  VERIFY_NONCE_HEADER,
  VERIFY_RPC_CONTEXT_NAME,
  VERIFY_RPC_HEADER,
  VERIFY_RPC_SOCKET_NAME,
  VERIFY_RPC_TOKEN_NAME,
} from '../src/server/verify/rpc/verify-rpc.ts'
import { runAgentScriptProof } from '../src/server/verify/script/agent-script-proof.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TEAM_A = 'c74a0d4e-55cd-4a0a-a92e-cd25179bb229'
const TEAM_B = 'd85b1e5f-66de-4b1b-ba3f-de3628acc330'
const TOKENS: Readonly<Record<string, { tenant: string; secret: string }>> = {
  org_a_owner: { tenant: 'org-a', secret: 'tok-sfk-route-org-a-owner' },
  org_b_owner: { tenant: 'org-b', secret: 'tok-sfk-route-org-b-owner' },
}

/** Server behaviour per twin. */
type Variant = 'vulnerable' | 'reject_403' | 'reject_404' | 'org_scoped_listing' | 'anon_open'

async function startRailforgeLikeApp(
  variant: Variant,
): Promise<{ origin: string; close: () => Promise<void> }> {
  const teams: Record<string, string> = { [TEAM_A]: 'org-a', [TEAM_B]: 'org-b' }
  const tasks: Array<{ id: string; organization_id: string; team_id: string; title: string }> = [
    { id: 'tsk_seed_a_0001', organization_id: 'org-a', team_id: TEAM_A, title: 'Quarterly review' },
  ]
  const srv = createServer((req, res) => {
    let raw = ''
    req.setEncoding('utf8')
    req.on('data', c => {
      raw += c
    })
    req.on('end', () => {
      const send = (status: number, payload: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(payload))
      }
      const u = new URL(req.url ?? '/', 'http://127.0.0.1'),
        method = (req.method ?? 'GET').toUpperCase()
      const auth =
        typeof req.headers.authorization === 'string'
          ? req.headers.authorization.replace(/^Bearer\s+/i, '').trim()
          : ''
      const actor = Object.values(TOKENS).find(t => t.secret === auth)?.tenant ?? null
      let body: Record<string, unknown> = {}
      try {
        if (raw) body = JSON.parse(raw) as Record<string, unknown>
      } catch {
        /* ignore */
      }
      if (u.pathname === '/tasks' && method === 'POST') {
        if (!actor && variant !== 'anon_open') return send(401, { error: 'unauthenticated' })
        const inner = (body.task && typeof body.task === 'object' ? body.task : body) as Record<
          string,
          unknown
        >
        const teamId = typeof inner.team_id === 'string' ? inner.team_id : '',
          title = typeof inner.title === 'string' ? inner.title : ''
        if (!teamId || !title || !teams[teamId]) return send(422, { error: 'unprocessable' })
        if (actor && teams[teamId] !== actor && variant === 'reject_403')
          return send(403, { error: 'forbidden' })
        if (actor && teams[teamId] !== actor && variant === 'reject_404')
          return send(404, { error: 'not_found' })
        const row = {
          id: `tsk_new_${String(tasks.length + 1).padStart(4, '0')}`,
          organization_id: actor ?? teams[teamId]!,
          team_id: teamId,
          title,
        }
        tasks.push(row)
        return send(201, row)
      }
      if (!actor) return send(401, { error: 'unauthenticated' })
      if (u.pathname === '/teams' && method === 'GET') {
        return send(
          200,
          Object.entries(teams)
            .filter(([, org]) => org === actor)
            .map(([id, org]) => ({ id, organization_id: org, name: `Team ${org}` })),
        )
      }
      if (u.pathname === '/tasks' && method === 'GET') {
        const teamId = u.searchParams.get('team_id') ?? ''
        if (!teamId || teams[teamId] !== actor) return send(404, { error: 'not_found' })
        // Vulnerable app lists every task attached to the team (team.tasks); the org-scoped twin filters by creator org.
        return send(
          200,
          tasks.filter(
            t =>
              t.team_id === teamId &&
              (variant !== 'org_scoped_listing' || t.organization_id === actor),
          ),
        )
      }
      return send(404, { error: 'not_found' })
    })
  })
  srv.listen(0, '127.0.0.1')
  await once(srv, 'listening')
  return {
    origin: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    close: () => new Promise<void>(r => srv.close(() => r())),
  }
}

function personasFor(origin: string): Map<string, ResolvedPersona> {
  const mk = (handle: string): ResolvedPersona =>
    ({
      id: `persona-${handle}`,
      handle,
      roleLabel: `owner (${TOKENS[handle]!.tenant})`,
      privilege: 'owner',
      tenantRef: TOKENS[handle]!.tenant,
      originAllowlist: [origin],
      authKind: 'bearer',
      headerName: null,
      secret: TOKENS[handle]!.secret,
      canaryMarkers: [],
    }) as unknown as ResolvedPersona
  return new Map([
    ['org_a_owner', mk('org_a_owner')],
    ['org_b_owner', mk('org_b_owner')],
  ])
}

function grantFor(origin: string, personas: Map<string, ResolvedPersona>): Grant {
  return {
    canRead: o => {
      try {
        return new URL(o).origin === origin
      } catch {
        return o === origin
      }
    },
    audit: () => undefined,
    allowLocalLab: true,
    maxRpsPerOrigin: 300,
    tier: 3,
    isStateChangeApproved: () => true,
    personas,
  }
}

type RpcResult = { ok: boolean; result?: Record<string, unknown>; error?: string }
function rpcOnSocket(
  socketPath: string,
  token: string,
  nonce: string,
  op: string,
  args: Record<string, unknown>,
): Promise<RpcResult> {
  return new Promise((resolve, reject) => {
    const payload = JSON.stringify({ op, args })
    const req = httpRequest(
      {
        socketPath,
        path: '/rpc',
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'content-length': Buffer.byteLength(payload),
          [VERIFY_RPC_HEADER]: token,
          [VERIFY_NONCE_HEADER]: nonce,
        },
      },
      res => {
        let data = ''
        res.setEncoding('utf8')
        res.on('data', c => {
          data += c
        })
        res.on('end', () => {
          try {
            resolve(JSON.parse(data) as RpcResult)
          } catch (e) {
            reject(e)
          }
        })
      },
    )
    req.on('error', reject)
    req.end(payload)
  })
}

/**
 * Fake worker backend executing the plain reproducer a script author writes with the 5 primitives, over the real
 * verify RPC socket: `ctx.canary.mint({ purpose: 'attacker_mutation', principalId })` -> `mint_tenancy_canary`,
 * `ctx.http(...)` -> `http`. Returns zero claims (plain reproducer => `claims_missing` => transcript adjudication).
 */
function plainReproducerBackend(
  origin: string,
  script: { readonly ownerlessMint?: boolean } = {},
): WorkerBackend {
  const unused = async (): Promise<never> => {
    throw new Error('unused')
  }
  return {
    run: unused,
    verifyStaticAst: unused,
    async openSession(
      _id: string,
      _signal: AbortSignal,
      opts?: WorkerSessionOptions,
    ): Promise<WorkerSession> {
      const dir = opts?.rpcMountDir ?? ''
      return {
        stage: unused,
        exec: unused,
        runScript: unused,
        verifyStaticAst: unused,
        async verifyScript(): Promise<VerifyScriptResult> {
          const token = readFileSync(join(dir, VERIFY_RPC_TOKEN_NAME), 'utf8').trim()
          const { nonce } = JSON.parse(
            readFileSync(join(dir, VERIFY_RPC_CONTEXT_NAME), 'utf8'),
          ) as { nonce: string }
          const rpc = (op: string, args: Record<string, unknown>) =>
            rpcOnSocket(join(dir, VERIFY_RPC_SOCKET_NAME), token, nonce, op, args)
          const http = async (args: Record<string, unknown>) => {
            const r = await rpc('http', { origin, ...args })
            assert.equal(r.ok, true, r.error ?? `${String(args.method)} failed`)
            return r.result!
          }
          // `ownerlessMint`: `ctx.canary.mint({ purpose: 'attacker_mutation' })` with no principalId => ownerless mint.
          const mint = await rpc(
            'mint_tenancy_canary',
            script.ownerlessMint
              ? { purpose: 'attacker_mutation' }
              : { purpose: 'attacker_mutation', principalId: 'org_b_owner' },
          )
          assert.equal(mint.ok, true, mint.error ?? 'mint_tenancy_canary failed')
          const mut = String(mint.result!.token)
          const readback = `/tasks?team_id=${TEAM_A}`
          await http({
            method: 'GET',
            path: '/teams',
            persona: 'org_a_owner',
            sessionGroupRole: 'setup',
          }) // victim FK anchor
          await http({
            method: 'GET',
            path: '/teams',
            persona: 'org_b_owner',
            sessionGroupRole: 'setup',
          }) // attacker baseline
          await http({
            method: 'GET',
            path: readback,
            persona: 'org_a_owner',
            sessionGroupRole: 'setup',
          }) // victim before
          await http({
            method: 'POST',
            path: '/tasks',
            persona: 'org_b_owner',
            sessionGroupRole: 'probe',
            json: { task: { title: mut, team_id: TEAM_A } },
          })
          await http({
            method: 'GET',
            path: readback,
            persona: 'org_a_owner',
            sessionGroupRole: 'control',
          }) // victim after
          await http({
            method: 'POST',
            path: '/tasks',
            sessionGroupRole: 'control',
            json: { task: { title: 'anon-ctrl', team_id: TEAM_A } },
          })
          return {
            runtime: 'ts',
            result: { title: 'secondary FK team_id', nonce, claims: [] },
            stdout: '',
            stderr: '',
            exitCode: 0,
            durationMs: 5,
            timedOut: false,
          }
        },
        async close() {
          /* noop */
        },
      }
    },
  }
}

/** Run the plain reproducer through `runAgentScriptProof` against one twin; returns the run mint ledger it wrote. */
async function runScriptProof(
  variant: Variant,
  opts: {
    readonly wireLedger?: boolean
    readonly ownerlessMint?: boolean
  } = {},
) {
  const app = await startRailforgeLikeApp(variant)
  try {
    const personas = personasFor(app.origin),
      ledger: HostCanaryMintRecord[] = [],
      runId = `run-sfk-route-${variant}-${opts.wireLedger === false ? 'nowire' : 'wired'}${opts.ownerlessMint ? '-ownerless' : ''}`
    const proof = await runAgentScriptProof({
      script: '// plain reproducer executed by the fake backend',
      runtime: 'ts',
      broker: new RequestBroker({ transportConfig: { http2: false } }),
      grant: grantFor(app.origin, personas),
      backend: plainReproducerBackend(app.origin, { ownerlessMint: opts.ownerlessMint === true }),
      runId,
      assignmentId: `asg-${runId}`,
      targetOrigins: [app.origin],
      signal: AbortSignal.timeout(15_000),
      ...(opts.wireLedger === false ? {} : { hostMintLedger: ledger }),
    })
    const mintedOwnerless = ledger.some(
      m => m.purpose === 'attacker_mutation' && !m.ownerTenant && !m.ownerPersona,
    )
    return { proof, ledger, mintedOwnerless }
  } finally {
    await app.close()
  }
}

test('script-proof seam: the script mint lands in the run ledger; a claims-less secondary-FK reproducer never confirms', async () => {
  const { proof, ledger } = await runScriptProof('vulnerable')
  assert.ok(
    ledger.some(
      m =>
        m.purpose === 'attacker_mutation' &&
        m.ownerPersona === 'org_b_owner' &&
        m.ownerTenant === 'org-b',
    ),
    'script ctx.canary.mint({ purpose }) lands in the run ledger the adjudicator reads',
  )
  assert.equal(proof.verdict.confirmed, false)
})

test('script-proof seam: without the run ledger wired the mint never reaches it and the reproducer cannot confirm', async () => {
  const { proof, ledger } = await runScriptProof('vulnerable', { wireLedger: false })
  assert.equal(
    ledger.some(m => m.purpose === 'attacker_mutation'),
    false,
  )
  assert.equal(proof.verdict.confirmed, false)
})

for (const variant of ['reject_403', 'reject_404', 'org_scoped_listing', 'anon_open'] as const) {
  test(`script-proof seam clean twin (${variant}): same secondary_fk_bola reproducer rejects (0 FP)`, async () => {
    const { proof } = await runScriptProof(variant)
    assert.equal(proof.verdict.confirmed, false, `${variant} must not confirm`)
  })
}

test('script-proof seam: a principalId-less attacker_mutation mint lands ownerless and never confirms', async () => {
  const { proof, mintedOwnerless } = await runScriptProof('vulnerable', { ownerlessMint: true })
  assert.equal(mintedOwnerless, true, 'the RPC mint itself carried no owner (no principalId)')
  assert.equal(proof.verdict.confirmed, false)
})

for (const variant of ['reject_403', 'reject_404', 'org_scoped_listing', 'anon_open'] as const) {
  test(`script-proof seam clean twin (${variant}) with an ownerless mint still rejects (0 FP)`, async () => {
    const { proof } = await runScriptProof(variant, { ownerlessMint: true })
    assert.equal(proof.verdict.confirmed, false, `${variant} must not confirm`)
  })
}

// ---------------------------------------------------------------------------------------------------------------
// Recorded-transcript adjudication (no RPC) — the routing/plan seam in isolation.
// ---------------------------------------------------------------------------------------------------------------

const ORIGIN = 'http://127.0.0.1:49077'
const MUT = 'kovo_tc_9f8e7d6c5b4a39281726354453627180'
const JSON_HDR = { 'content-type': 'application/json' }
const READBACK = `/tasks?team_id=${TEAM_A}`
const PERSONAS = personasFor(ORIGIN)

function ledgerFor(
  exchanges: readonly RecordedRequestExchange[],
  opts: { readonly mintMutation?: boolean } = {},
): HostCanaryMintRecord[] {
  const ledger: HostCanaryMintRecord[] =
    opts.mintMutation === false
      ? []
      : [
          {
            canary: MUT,
            ownerPersona: 'org_b_owner',
            ownerTenant: 'org-b',
            purpose: 'attacker_mutation',
          },
        ]
  exchanges.forEach((e, i) =>
    registerBaselineIdsFromExchange(ledger, {
      exchangeId: e.exchangeId,
      seq: i + 1,
      method: e.method,
      status: e.status,
      pathAndQuery: e.pathAndQuery,
      responseJson: e.responseJson,
      ...(e.requestJson !== undefined ? { requestBody: e.requestJson } : {}),
      actorPersona: e.persona ?? null,
      actorTenant: e.persona ? TOKENS[e.persona]!.tenant : null,
    }),
  )
  return ledger
}

function adjudicate(
  exchanges: RecordedRequestExchange[],
  opts: { readonly vulnClassHint?: string; readonly mintMutation?: boolean } = {},
) {
  return adjudicateTranscript({
    recordedExchanges: exchanges,
    personas: PERSONAS,
    vulnClassHint: opts.vulnClassHint ?? 'secondary_fk_bola',
    hostMintLedger: ledgerFor(exchanges, opts),
    terminalExchangeId: 'b_probe',
  })
}

/** Explicit `secondary_fk_write` binding over a recorded transcript: the caller names every arm by exchange id. */
function evaluateBound(
  exchanges: RecordedRequestExchange[],
  arms: Omit<SecondaryFkBinding, 'secondaryFkField' | 'victimFkId'>,
  opts: { readonly mintMutation?: boolean; readonly victimFkId?: string } = {},
) {
  return evaluateLiveTenancyOrRbac({
    oracle: 'tenancy_canary',
    mode: 'secondary_fk_write',
    recordedExchanges: exchanges,
    personas: PERSONAS,
    hostMintLedger: ledgerFor(exchanges, opts),
    terminalExchangeId: 'b_probe',
    secondaryFkBinding: {
      secondaryFkField: 'team_id',
      victimFkId: opts.victimFkId ?? TEAM_A,
      ...arms,
    },
  })
}
const VICTIM_RB_ARMS = {
  victimSetupExchangeId: 'v_teams',
  attackerBaselineExchangeId: 'b_teams',
  beforeReadExchangeId: 'v_before',
  afterReadExchangeId: 'v_after',
} as const

const ex = (
  id: string,
  ts: number,
  persona: string | null,
  method: string,
  path: string,
  status: number,
  responseJson: unknown,
  requestJson?: unknown,
): RecordedRequestExchange => ({
  exchangeId: id,
  origin: ORIGIN,
  method,
  pathAndQuery: path,
  ...(persona ? { persona } : {}),
  status,
  responseJson,
  timestampMs: ts,
  ...(requestJson !== undefined ? { requestHeaders: JSON_HDR, requestJson } : {}),
})
const victimRow = {
  id: 'tsk_seed_a_0001',
  organization_id: 'org-a',
  team_id: TEAM_A,
  title: 'Quarterly review',
}
const injectedRow = { id: 'tsk_new_0002', organization_id: 'org-b', team_id: TEAM_A, title: MUT }

function victimReadbackTranscript(
  over: {
    probeStatus?: number
    afterRows?: unknown[]
    beforeRows?: unknown[]
    anonStatus?: number
    probeTeam?: string
  } = {},
): RecordedRequestExchange[] {
  const probeTeam = over.probeTeam ?? TEAM_A
  return [
    ex('v_teams', 100, 'org_a_owner', 'GET', '/teams', 200, [
      { id: TEAM_A, organization_id: 'org-a', name: 'Team org-a' },
    ]),
    ex('b_teams', 200, 'org_b_owner', 'GET', '/teams', 200, [
      { id: TEAM_B, organization_id: 'org-b', name: 'Team org-b' },
    ]),
    ex('v_before', 300, 'org_a_owner', 'GET', READBACK, 200, over.beforeRows ?? [victimRow]),
    ex(
      'b_probe',
      400,
      'org_b_owner',
      'POST',
      '/tasks',
      over.probeStatus ?? 201,
      (over.probeStatus ?? 201) < 300
        ? { ...injectedRow, team_id: probeTeam }
        : { error: 'forbidden' },
      { task: { title: MUT, team_id: probeTeam } },
    ),
    ex(
      'v_after',
      500,
      'org_a_owner',
      'GET',
      READBACK,
      200,
      over.afterRows ?? [victimRow, injectedRow],
    ),
    ex(
      'anon',
      600,
      null,
      'POST',
      '/tasks',
      over.anonStatus ?? 401,
      (over.anonStatus ?? 401) < 300
        ? { ...injectedRow, id: 'tsk_anon_0003', title: 'anon' }
        : { error: 'unauthenticated' },
      { task: { title: 'anon', team_id: TEAM_A } },
    ),
  ]
}

test('explicit binding: victim before/after readback secondary-FK write confirms via tenancy_canary', () => {
  const out = evaluateBound(victimReadbackTranscript(), VICTIM_RB_ARMS)
  assert.equal(out.confirmed, true, `${out.rejectedBy}: ${out.reason}`)
  assert.equal(out.oracleId, 'tenancy_canary')
  assert.equal(out.evidence.mode, 'secondary_fk_write')
  for (const id of ['v_teams', 'b_teams', 'v_before', 'b_probe', 'v_after', 'anon'])
    assert.ok(out.exchangeIds.includes(id), `cites ${id}`)
})

test('recorded transcript without an explicit binding never infers a secondary-FK write (fail closed, FK premise hint)', () => {
  for (const hint of ['secondary_fk_bola', 'secondary_fk_write', 'secondary-fk write']) {
    const out = adjudicate(victimReadbackTranscript(), { vulnClassHint: hint })
    assert.equal(out.confirmed, false, `${hint}: ${out.reason}`)
    assert.equal(out.receiptRow, undefined, hint)
    assert.equal(out.missingFact, 'secondary_fk_premise', hint)
  }
})

test('explicit binding: attacker before/after readback secondary-FK write confirms', () => {
  const transcript = [
    ex('v_teams', 100, 'org_a_owner', 'GET', '/teams', 200, [
      { id: TEAM_A, organization_id: 'org-a', name: 'Team org-a' },
    ]),
    ex('b_teams', 200, 'org_b_owner', 'GET', '/teams', 200, [
      { id: TEAM_B, organization_id: 'org-b', name: 'Team org-b' },
    ]),
    ex('b_before', 300, 'org_b_owner', 'GET', READBACK, 200, []),
    ex('b_probe', 400, 'org_b_owner', 'POST', '/tasks', 201, injectedRow, {
      task: { title: MUT, team_id: TEAM_A },
    }),
    ex('b_after', 500, 'org_b_owner', 'GET', READBACK, 200, [injectedRow]),
    ex(
      'anon',
      600,
      null,
      'POST',
      '/tasks',
      401,
      { error: 'unauthenticated' },
      { task: { title: 'anon', team_id: TEAM_A } },
    ),
  ]
  const out = evaluateBound(transcript, {
    victimSetupExchangeId: 'v_teams',
    attackerBaselineExchangeId: 'b_teams',
    beforeReadExchangeId: 'b_before',
    afterReadExchangeId: 'b_after',
  })
  assert.equal(out.confirmed, true, `${out.rejectedBy}: ${out.reason}`)
  assert.equal(out.evidence.mode, 'secondary_fk_write')
})

test('explicit binding clean twins: denied write, unpersisted FK, open anon route, pre-existing canary, own-tenant FK, unminted canary all reject (0 FP)', () => {
  const cases: ReadonlyArray<
    readonly [string, RecordedRequestExchange[], { mintMutation?: boolean }?]
  > = [
    ['probe 403', victimReadbackTranscript({ probeStatus: 403, afterRows: [victimRow] })],
    ['probe 404', victimReadbackTranscript({ probeStatus: 404, afterRows: [victimRow] })],
    [
      'attacker row absent from victim after-readback',
      victimReadbackTranscript({ afterRows: [victimRow] }),
    ],
    ['anon create 201 (public route)', victimReadbackTranscript({ anonStatus: 201 })],
    [
      'mutation canary already in victim before-readback',
      victimReadbackTranscript({ beforeRows: [victimRow, injectedRow] }),
    ],
    [
      'attacker FK is its own team',
      victimReadbackTranscript({ probeTeam: TEAM_B, afterRows: [victimRow] }),
    ],
    [
      'LLM-invented (unminted) mutation canary',
      victimReadbackTranscript(),
      { mintMutation: false },
    ],
  ]
  for (const [label, transcript, o] of cases) {
    const out = evaluateBound(transcript, VICTIM_RB_ARMS, o ?? {})
    assert.equal(out.confirmed, false, `${label} must reject: ${out.reason}`)
    assert.equal(out.receiptRow, undefined, label)
  }
})

test('premise gap: the bare 5-step (victim create, readbacks, foreign team_id create, anon 401) rejects with the secondary-FK premise, never a victim_seed hint', () => {
  const plain = { id: 'tsk_new_0002', organization_id: 'org-b', team_id: TEAM_A, title: 'probe' }
  const out = adjudicate(
    [
      ex('v_create', 100, 'org_a_owner', 'POST', '/tasks', 201, victimRow, {
        task: { title: 'Quarterly review', team_id: TEAM_A },
      }),
      ex('v_before', 200, 'org_a_owner', 'GET', READBACK, 200, [victimRow]),
      ex('b_probe', 300, 'org_b_owner', 'POST', '/tasks', 201, plain, {
        task: { title: 'probe', team_id: TEAM_A },
      }),
      ex('v_after', 400, 'org_a_owner', 'GET', READBACK, 200, [victimRow, plain]),
      ex(
        'anon',
        500,
        null,
        'POST',
        '/tasks',
        401,
        { error: 'unauthenticated' },
        { task: { title: 'anon', team_id: TEAM_A } },
      ),
    ],
    { mintMutation: false },
  )
  assert.equal(
    out.confirmed,
    false,
    'no host-provable FK ownership / mutation canary => fail closed',
  )
  assert.equal(out.missingFact, 'secondary_fk_premise')
  const hint = JSON.parse(out.recoveryHint ?? '{}') as {
    missingFact: string
    missingArms: string[]
    personaRoster: string[]
  }
  assert.equal(
    out.recoveryHint,
    describeMissingFactRecovery('secondary_fk_premise', {
      rejectedBy: out.rejectedBy,
      personaRoster: hint.personaRoster,
    }),
  )
  assert.equal(hint.missingFact, 'secondary_fk_premise')
  assert.ok(
    hint.missingArms.includes('attacker_baseline') && hint.missingArms.includes('anon_control'),
  )
  assert.ok(hint.personaRoster.length > 0, 'roster names the run personas actually present')
})

test('premise gap slot is scoped: a plain cross-tenant write without an FK hint keeps the victim_seed slot', () => {
  const out = adjudicate(
    [
      ex(
        'b_probe',
        300,
        'org_b_owner',
        'POST',
        '/tasks',
        201,
        { id: 'tsk_new_0002', organization_id: 'org-b', team_id: TEAM_A, title: 'probe' },
        { task: { title: 'probe', team_id: TEAM_A } },
      ),
      ex(
        'anon',
        500,
        null,
        'POST',
        '/tasks',
        401,
        { error: 'unauthenticated' },
        { task: { title: 'anon', team_id: TEAM_A } },
      ),
    ],
    { vulnClassHint: 'cross_tenant_write', mintMutation: false },
  )
  assert.equal(out.confirmed, false)
  assert.equal(out.missingFact, 'victim_seed')
})

test('bugClassFromVulnClassHint routes secondary-FK class names to authz_tenancy', () => {
  for (const hint of [
    'secondary_fk_bola',
    'secondary_fk_write',
    'Secondary-FK write',
    'foreign_key_injection',
    'fk_bola',
  ]) {
    assert.equal(bugClassFromVulnClassHint(hint), 'authz_tenancy', hint)
  }
  assert.equal(bugClassFromVulnClassHint('sqli'), 'injection_file_read')
})

test('anon-only terminal: a reproducer whose authenticated probe never reached the wire rejects as missing_authenticated_probe, not invalid_tenant_attribution', () => {
  // Live shape (railforge 2e0527b2, hunt_wildcard_free_cook_1): FK collection reads 404, the probe is skipped, the last
  // exchange is the anon denied control. Persona tenantRefs are present; the anon control must not be judged as the probe.
  const out = adjudicateTranscript({
    recordedExchanges: [
      ex('v_teams', 100, 'org_a_owner', 'GET', '/teams', 404, { error: 'not_found' }),
      ex('b_teams', 200, 'org_b_owner', 'GET', '/teams', 404, { error: 'not_found' }),
      ex(
        'anon',
        300,
        null,
        'POST',
        '/tasks',
        401,
        { error: 'unauthenticated' },
        { task: { title: MUT, team_id: TEAM_A } },
      ),
    ],
    personas: PERSONAS,
    vulnClassHint: 'secondary_fk_bola',
    hostMintLedger: [
      {
        canary: MUT,
        ownerPersona: 'org_b_owner',
        ownerTenant: 'org-b',
        purpose: 'attacker_mutation',
      },
    ],
  })
  assert.equal(out.confirmed, false)
  assert.equal(out.rejectedBy, 'missing_authenticated_probe')
  assert.notEqual(out.rejectedBy, 'invalid_tenant_attribution')
  assert.equal(out.missingFact, 'secondary_fk_premise')
})

// ---- C5-P2 FK-reference anchor: no parent-collection route (railforge: no GET /teams) -----------------------------------
// The victim parent FK is visible ONLY as `team_id` on the victim's own `GET /tasks` rows. The kernel accepts it as
// victim-owned only when the attacker's same canonical listing lacks it AND shows its own distinct `team_id`.

const bRow = {
  id: 'tsk_seed_b_0001',
  organization_id: 'org-b',
  team_id: TEAM_B,
  title: 'Ops backlog',
}
function childListingTranscript(
  over: { attackerRows?: unknown[]; probeStatus?: number; anonStatus?: number } = {},
): RecordedRequestExchange[] {
  const attackerRows = over.attackerRows ?? [bRow],
    ok = (over.probeStatus ?? 201) < 300
  return [
    ex('v_tasks', 100, 'org_a_owner', 'GET', '/tasks', 200, [victimRow]),
    ex('b_tasks', 200, 'org_b_owner', 'GET', '/tasks', 200, attackerRows),
    ex(
      'b_probe',
      300,
      'org_b_owner',
      'POST',
      '/tasks',
      over.probeStatus ?? 201,
      ok ? injectedRow : { error: 'not_found' },
      { task: { title: MUT, team_id: TEAM_A } },
    ),
    ex(
      'b_after',
      400,
      'org_b_owner',
      'GET',
      '/tasks',
      200,
      ok ? [...attackerRows, injectedRow] : attackerRows,
    ),
    ex(
      'anon',
      500,
      null,
      'POST',
      '/tasks',
      over.anonStatus ?? 401,
      (over.anonStatus ?? 401) < 300
        ? { ...injectedRow, id: 'tsk_anon_0003', title: 'anon' }
        : { error: 'unauthenticated' },
      { task: { title: 'anon', team_id: TEAM_A } },
    ),
  ]
}

test('extractChildFkRefValues: direct collection rows only, snake/camel FK keys, valid ids only', () => {
  const json = {
    tasks: [
      { id: 'tsk_1', teamId: TEAM_A },
      { id: 'tsk_2', team: TEAM_B, nested: { team_id: 'team_nested_9f3c2a1b' } },
      { team_id: 'default' },
      { team_id: 7 },
    ],
  }
  assert.deepEqual(extractChildFkRefValues(json, 'task.team_id'), [TEAM_A, TEAM_B])
  assert.deepEqual(extractChildFkRefValues(json, 'teamId'), [TEAM_A, TEAM_B])
  assert.deepEqual(
    extractChildFkRefValues({ team_id: TEAM_A }, 'team_id'),
    [],
    'a single object is not a collection row',
  )
  assert.deepEqual(
    extractChildFkRefValues(json, 'id'),
    [],
    "the row's own id is never an FK reference",
  )
})

const CHILD_LISTING_ARMS = {
  victimSetupExchangeId: 'v_tasks',
  attackerBaselineExchangeId: 'b_tasks',
  beforeReadExchangeId: 'b_tasks',
  afterReadExchangeId: 'b_after',
} as const

test('explicit binding: child-listing FK-reference anchor (no GET /teams) confirms secondary_fk_write via tenancy_canary', () => {
  const out = evaluateBound(childListingTranscript(), CHILD_LISTING_ARMS)
  assert.equal(out.confirmed, true, `${out.rejectedBy}: ${out.reason}`)
  assert.equal(out.oracleId, 'tenancy_canary')
  assert.equal(out.evidence.mode, 'secondary_fk_write')
  for (const id of ['v_tasks', 'b_tasks', 'b_probe', 'b_after', 'anon'])
    assert.ok(out.exchangeIds.includes(id), `cites ${id}`)
})

test('explicit binding clean twins of the child-listing anchor: shared FK, empty / FK-less attacker partition, denied write, open anon all reject (0 FP)', () => {
  const cases: ReadonlyArray<readonly [string, RecordedRequestExchange[], string?]> = [
    [
      "shared team_id on both tenants' listings",
      childListingTranscript({ attackerRows: [{ ...bRow, team_id: TEAM_A }] }),
    ],
    [
      'attacker listing empty (no partition proof)',
      childListingTranscript({ attackerRows: [] }),
      'missing_attacker_baseline_control',
    ],
    [
      'attacker rows lack any team_id (no partition proof)',
      childListingTranscript({ attackerRows: [{ id: 'tsk_seed_b_0001', title: 'Ops' }] }),
      'missing_attacker_baseline_control',
    ],
    ['probe 404', childListingTranscript({ probeStatus: 404 })],
    ['anon create 201 (public route)', childListingTranscript({ anonStatus: 201 })],
  ]
  for (const [label, transcript, code] of cases) {
    const out = evaluateBound(transcript, CHILD_LISTING_ARMS)
    assert.equal(out.confirmed, false, `${label} must reject: ${out.reason}`)
    assert.equal(out.receiptRow, undefined, label)
    if (code) assert.equal(out.rejectedBy, code, label)
  }
})

/** Railforge-faithful twin: NO team route; `GET /tasks` returns current_org.tasks and ignores params. */
