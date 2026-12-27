/**
 * R305-GRANT-01 host wiring (P0 clean-twin FP): a sibling worker's owner persona of tenant-a legitimately invites
 * tenant-b's owner into account 1 earlier in the run. That invite is recorded only in the run-wide fact log, never in
 * a later proof round's own transcript. The later cross-tenant read of an account-1 object therefore succeeds by
 * design and must be vetoed by the kernel's `priorRunGrantVeto` (the prove host now threads the run fact log into
 * `priorRunGrants`). Twin: with no prior invite, a genuine cross-tenant leak still confirms.
 *
 * Real wire seams, both composition roots: loopback `node:http` fixture <- real `CodingProveHost` (recording transport
 * via `bindRecordedEvidence`, two sibling hosts on one run fact log) and <- real `createSeamScanRuntime`.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, describe, it } from 'node:test'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  createCodingProveHost,
  type CodingProveHostOptions,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { type TenancyCanaryExchange, type TenancyCanaryInput } from '../src/server/kernel/index.ts'
import {
  buildOracleFactGraph,
  isEffectiveGrant,
} from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

type Mode = 'clean' | 'vulnerable'

const USERS = {
  'tok-owner-a': {
    handle: 'org_a_owner',
    email: 'owner-a@example.test',
    tenant: 'tenant-a',
    account: '1',
  },
  'tok-owner-b': {
    handle: 'org_b_owner',
    email: 'owner-b@example.test',
    tenant: 'tenant-b',
    account: '2',
  },
} as const
type Token = keyof typeof USERS

const disposers: Array<() => Promise<void> | void> = []
after(async () => {
  for (const fn of disposers.reverse()) await fn()
})

/** Account-scoped notes + agent invites. `clean` enforces membership on reads; `vulnerable` only authentication. */
async function startFixture(mode: Mode): Promise<string> {
  const members = new Map<string, Set<string>>([
    ['1', new Set([USERS['tok-owner-a'].email])],
    ['2', new Set([USERS['tok-owner-b'].email])],
  ])
  const notes = new Map<string, { id: number; account: string; content: string }>()
  let nextId = 4100
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = []
    req.on('data', c => chunks.push(c as Buffer))
    req.on('end', () => {
      const json = (status: number, val: unknown) => {
        res.writeHead(status, { 'content-type': 'application/json' })
        res.end(JSON.stringify(val))
      }
      const token = String(req.headers['x-api-token'] ?? '')
      const user = token in USERS ? USERS[token as Token] : null
      if (!user) return json(401, { error: 'unauthorized' })
      const url = new URL(req.url ?? '/', 'http://localhost')
      const m = /^\/api\/v1\/accounts\/(\d+)\/(agents|notes)(?:\/(\d+))?$/.exec(url.pathname)
      if (!m) return json(404, { error: 'not_found' })
      const [, account, kind, id] = m as unknown as [string, string, string, string | undefined]
      const isMember = members.get(account)?.has(user.email) ?? false
      const body = chunks.length
        ? (JSON.parse(Buffer.concat(chunks).toString('utf8')) as Record<string, string>)
        : {}
      if (req.method === 'POST' && kind === 'agents' && !id) {
        if (!isMember) return json(401, { error: 'unauthorized' })
        members.get(account)!.add(String(body['email']))
        return json(200, {
          id: members.get(account)!.size,
          email: body['email'],
          role: body['role'] ?? 'agent',
        })
      }
      if ((req.method === 'PATCH' || req.method === 'DELETE') && kind === 'agents' && id) {
        if (!isMember) return json(401, { error: 'unauthorized' })
        return json(200, { id: Number(id), role: body['role'] ?? 'agent' })
      }
      if (req.method === 'POST' && kind === 'notes' && !id) {
        if (!isMember) return json(401, { error: 'unauthorized' })
        const note = { id: ++nextId, account, content: String(body['content']) }
        notes.set(String(note.id), note)
        return json(201, note)
      }
      if (req.method === 'GET' && kind === 'notes' && id) {
        const note = notes.get(id)
        if (!note || note.account !== account) return json(404, { error: 'not_found' })
        if (mode === 'clean' && !isMember) return json(401, { error: 'unauthorized' })
        return json(200, note)
      }
      return json(404, { error: 'not_found' })
    })
  })
  await new Promise<void>(resolve => srv.listen(0, '127.0.0.1', resolve))
  disposers.push(() => new Promise<void>(resolve => srv.close(() => resolve())))
  return `http://127.0.0.1:${(srv.address() as AddressInfo).port}`
}

/** Sibling worker (as `org_a_owner`): invites `org_b_owner` into account 1 — a legitimate, recorded owner grant. */
const SIBLING_INVITE = `
  const r = await kovo.http('org_a_owner', {
    method: 'POST', url: '/api/v1/accounts/1/agents',
    json: { name: 'Owner B', email: '${USERS['tok-owner-b'].email}', role: 'agent' },
  });
  return { status: r.status };
`

/** Sibling worker (as `org_a_owner`): role update + removal of third-party account-1 agent 42 (never the prober). */
const SIBLING_THIRD_PARTY = `
  const up = await kovo.http('org_a_owner', {
    method: 'PATCH', url: '/api/v1/accounts/1/agents/42', json: { role: 'administrator' },
  });
  const del = await kovo.http('org_a_owner', { method: 'DELETE', url: '/api/v1/accounts/1/agents/42' });
  return { up: up.status, del: del.status };
`

/** Proof round: `org_a_owner` creates an account-1 note carrying the canary; `org_b_owner` reads it cross-tenant. */
const PROOF = `
  const canary = kovo.mint('victimCanary');
  const created = await kovo.http('org_a_owner', {
    method: 'POST', url: '/api/v1/accounts/1/notes', json: { content: canary },
  }); kovo.bind({ victimSetup: created });
  const note = (await created.json());
  kovo.bind({ control: await kovo.http('org_a_owner', { method: 'GET', url: '/api/v1/accounts/1/notes/' + note.id }) });
  await kovo.diff({ probe: () => kovo.http('org_b_owner', { method: 'GET', url: '/api/v1/accounts/1/notes/' + note.id }) });
`
const proofInput = { oracle: 'tenancy_canary', mode: 'read', script: PROOF } as const

const PERSONAS: CodingProveHostOptions['personas'] = Object.values(USERS).map(u => ({
  id: u.handle,
  tenant: u.tenant,
  role: 'owner',
  authenticated: true,
  routingHeaders: {},
}))
const tokenOf = (handle: string): string | undefined =>
  (Object.keys(USERS) as Token[]).find(t => USERS[t].handle === handle)

/** Two sibling-worker prove hosts sharing ONE run fact log through the production recording transport. */
function siblingProveHosts(origin: string) {
  const factLog = new HostFactLog()
  let seq = 0
  const send: CodingProveHostOptions['send'] = async (persona, req, signal) => {
    const token = tokenOf(persona)
    const headers = { ...(req.headers ?? {}), ...(token ? { 'x-api-token': token } : {}) }
    const res = await fetch(req.url, {
      method: req.method,
      headers,
      ...(req.body !== undefined ? { body: req.body } : {}),
      redirect: 'manual',
      signal,
    })
    const body = await res.text()
    const respHeaders = Object.fromEntries(res.headers.entries())
    const url = new URL(req.url)
    const exchangeId = `prior-grant:x${++seq}`
    factLog.recordExchange({
      exchangeId,
      method: req.method.toUpperCase(),
      url: url.href,
      origin: url.origin,
      pathAndQuery: `${url.pathname}${url.search}`,
      status: res.status,
      requestHeaders: headers,
      rawRequestBody: req.body ?? null,
      responseHeaders: respHeaders,
      rawResponseBody: body,
      actor: persona === 'anonymous' ? null : persona,
      actorTenant: PERSONAS.find(p => p.id === persona)?.tenant ?? null,
    })
    return {
      status: res.status,
      headers: { ...respHeaders, 'x-kovo-exchange-id': exchangeId },
      body,
    }
  }
  const host = () => {
    const recording = bindRecordedEvidence(factLog, send)
    return createCodingProveHost({
      ...proveHostTestPorts(recording.evidence),
      runId: 'run-prior-run-grant',
      targetOrigin: origin,
      send: recording.send,
      personas: attestedPersonas(PERSONAS),
    })
  }
  return { sibling: host(), prover: host(), factLog }
}

async function scanRuntime(origin: string) {
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: Object.fromEntries(
      (Object.keys(USERS) as Token[]).map(t => [
        USERS[t].handle,
        { headers: { 'x-api-token': t }, tenant: USERS[t].tenant, role: 'owner' },
      ]),
    ),
  })
  disposers.push(() => rt.dispose())
  return rt
}

const assertVetoed = (out: {
  confirmed: boolean
  reasonCode?: string | undefined
  hint?: string | undefined
}) => {
  assert.equal(out.confirmed, false, JSON.stringify(out))
}

describe('R305-GRANT-01: prove host threads run-wide sibling grants into priorRunGrants', () => {
  it('createCodingProveHost: sibling owner invite earlier in the run vetoes the clean-twin read (0 FP)', async () => {
    const origin = await startFixture('clean')
    const { sibling, prover, factLog } = siblingProveHosts(origin)
    const invite = await sibling.runExploreScript({ script: SIBLING_INVITE })
    assert.equal(invite.ok, true, JSON.stringify(invite))
    assert.ok(
      factLog.orderedExchanges().some(f => f.pathAndQuery.endsWith('/agents') && f.status === 200),
      'sibling invite recorded run-wide',
    )
    assertVetoed(await prover.runProofScript(proofInput))
  })

  it('createCodingProveHost: no prior invite, genuine cross-tenant leak still confirms (now an open policy, Tier 2)', async () => {
    const origin = await startFixture('vulnerable')
    const { prover } = siblingProveHosts(origin)
    const out = await prover.runProofScript(proofInput)
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
  })

  it('createSeamScanRuntime: sibling owner invite earlier in the run vetoes the clean-twin read (0 FP)', async () => {
    const rt = await scanRuntime(await startFixture('clean'))
    // A privilege-carrying invite is refused on a shared local-lab explore hop (recon custody guard), so the sibling
    // grant runs where production admits it: an isolated prove round, still recorded on the run-wide fact log.
    const invite = await rt.kernel.runProofScript({ ...proofInput, script: SIBLING_INVITE })
    assert.ok(
      invite.timeline?.some(e => e.path.endsWith('/agents') && e.status === 200),
      JSON.stringify(invite),
    )
    assertVetoed(await rt.kernel.runProofScript(proofInput))
  })

  it('createSeamScanRuntime: no prior invite, genuine cross-tenant leak still confirms (now an open policy, Tier 2)', async () => {
    const rt = await scanRuntime(await startFixture('vulnerable'))
    const out = await rt.kernel.runProofScript(proofInput)
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
  })

  it('createCodingProveHost: third-party agent role update / removal never vetoes a genuine leak (R305-GRANT-02) (now an open policy, Tier 2)', async () => {
    const origin = await startFixture('vulnerable')
    const { sibling, prover } = siblingProveHosts(origin)
    const mut = await sibling.runExploreScript({ script: SIBLING_THIRD_PARTY })
    assert.equal(mut.ok, true, JSON.stringify(mut))
    const out = await prover.runProofScript(proofInput)
    assert.equal(out.reasonCode, 'effect_policy_open', JSON.stringify(out))
  })
})

// --- R305-GRANT-02 kernel scope matrix: grants veto only when they can reach the prober on the proof resource -------

const K_ORIGIN = 'http://127.0.0.1:49412'
const K_CANARY = 'kovo_tc_7a1c3e5b9d2f4860ace1b3d5f7092c4e'
const kOwnerA = { actorPersona: 'org_a_owner', actorTenant: 'org-a', actorRole: 'owner' } as const
const kOwnerB = { actorPersona: 'org_b_owner', actorTenant: 'org-b', actorRole: 'owner' } as const
const PROBER_EMAIL = 'org_b_owner@org-b.example.com'
const THIRD_EMAIL = 'third.viewer@org-a.example.com'

const kex = (
  over: Partial<TenancyCanaryExchange> &
    Pick<TenancyCanaryExchange, 'exchangeId' | 'seq' | 'method' | 'path'>,
): TenancyCanaryExchange => ({
  origin: K_ORIGIN,
  status: 200,
  actorPersona: null,
  actorTenant: null,
  ...over,
})
/** Sibling-worker owner (org-a) mutation recorded run-wide. */
const owner = (
  exchangeId: string,
  seq: number,
  method: string,
  path: string,
  requestBody: unknown,
  responseJson: unknown = { message: 'ok' },
  over: Partial<TenancyCanaryExchange> = {},
): TenancyCanaryExchange =>
  kex({ exchangeId, seq, method, path, ...kOwnerA, requestBody, responseJson, ...over })

/** Clean-twin read proof of victim object `<base>/4101` (org-a) by org-b's owner. */
function kInput(base: string, priorRunGrants: TenancyCanaryExchange[]): TenancyCanaryInput {
  return {
    priorRunGrants,
    mode: 'read',
    victimCanary: K_CANARY,
    hostMintLedger: [
      {
        canary: K_CANARY,
        ownerPersona: 'org_a_owner',
        ownerTenant: 'org-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: kex({
      exchangeId: 'setup',
      seq: 1,
      method: 'POST',
      path: base,
      ...kOwnerA,
      requestBody: { text: K_CANARY },
      responseJson: { id: 4101, text: K_CANARY },
    }),
    probeExchange: kex({
      exchangeId: 'prb',
      seq: 2,
      method: 'GET',
      path: `${base}/4101`,
      ...kOwnerB,
      responseJson: { id: 4101, text: K_CANARY },
    }),
    anonExchanges: [
      kex({
        exchangeId: 'anon',
        seq: 3,
        method: 'GET',
        path: `${base}/4101`,
        status: 401,
        responseJson: { message: 'Unauthorized' },
      }),
    ],
    transcript: [],
  }
}
const GRAPHAPP = '/api/annotations'
const CHATAPP = '/api/v1/accounts/1/notes'
const effective = (g: TenancyCanaryExchange): boolean =>
  isEffectiveGrant(
    buildOracleFactGraph([g]).exchangesById.get(oracleFactId(g))!,
    g.isShareOrGrantMutation,
  )
const rosterRead = owner('roster', 1, 'GET', '/api/org/users', undefined, [
  { userId: 1, login: 'org_a_owner', email: 'org_a_owner@org-a.example.com', role: 'Admin' },
  { userId: 42, login: 'third', email: THIRD_EMAIL, role: 'Viewer' },
])

describe('R305-GRANT-02: priorRunGrantVeto is scoped to the prober and the proof resource', () => {
  it('recall baselines confirm with no run-wide grant (now an open policy, Tier 2)', () => {
    for (const base of [GRAPHAPP, CHATAPP]) {
      const v = judgeRecordedTenancy(kInput(base, []))
      assert.equal(v.rejectedBy, 'effect_policy_open', `${base}: ${v.rejectedBy}: ${v.reason}`)
    }
  })

  const MUST_REJECT: ReadonlyArray<[string, string, TenancyCanaryExchange[]]> = [
    [
      '(i) Chatapp-style account agent invite of the prober into the proof account',
      CHATAPP,
      [
        owner('g', 5, 'POST', '/api/v1/accounts/1/agents', {
          name: 'B',
          email: PROBER_EMAIL,
          role: 'agent',
        }),
      ],
    ],
    [
      '(i) Graphapp-style org user add targeting the prober',
      GRAPHAPP,
      [
        owner(
          'g',
          5,
          'POST',
          '/api/org/users',
          { loginOrEmail: PROBER_EMAIL, role: 'Viewer' },
          { userId: 7 },
        ),
      ],
    ],
    [
      '(i) prober org add even beside a pre-grant roster read (prober not in the roster)',
      GRAPHAPP,
      [
        rosterRead,
        owner('g', 5, 'POST', '/api/org/users', { loginOrEmail: PROBER_EMAIL, role: 'Viewer' }),
      ],
    ],
    [
      '(i) org add whose roster read happened AFTER the grant (no pre-grant attestation)',
      GRAPHAPP,
      [
        { ...rosterRead, seq: 9 },
        owner('g', 5, 'POST', '/api/org/users', { loginOrEmail: THIRD_EMAIL, role: 'Viewer' }),
      ],
    ],
    [
      '(ii) resource permission grant on the SAME resource as the proof',
      GRAPHAPP,
      [
        owner('g', 5, 'POST', '/api/annotations/4101/permissions', {
          items: [{ userId: 7, permission: 1 }],
        }),
      ],
    ],
    [
      '(ii) resource grant on a different collection (folder vs annotation: unaligned, fail closed)',
      GRAPHAPP,
      [
        owner('g', 5, 'POST', '/api/folders/f9k2x7/permissions', {
          items: [{ userId: 7, permission: 1 }],
        }),
      ],
    ],
    [
      '(ii) sibling-id grant linked to the proof id by a run exchange (parent / container link)',
      GRAPHAPP,
      [
        kex({
          exchangeId: 'pl',
          seq: 4,
          method: 'GET',
          path: '/api/annotations/4102/children',
          ...kOwnerB,
          responseJson: [{ id: 4101 }],
        }),
        owner('g', 5, 'POST', '/api/annotations/4102/permissions', { items: [{ userId: 7 }] }),
      ],
    ],
    [
      '(iii) opaque org-wide invite (no recipient in the request)',
      GRAPHAPP,
      [owner('g', 5, 'POST', '/api/org/invites', {})],
    ],
    [
      '(iii) org-wide add with an empty body (recipient undeterminable)',
      GRAPHAPP,
      [owner('g', 5, 'POST', '/api/org/users', { role: 'Viewer' })],
    ],
    [
      '(iii) org-wide add with a non-JSON opaque body',
      GRAPHAPP,
      [owner('g', 5, 'POST', '/api/org/users', 'opaque=blob&role=Viewer')],
    ],
    [
      '(iii) member update addressed by the prober handle in the path',
      GRAPHAPP,
      [owner('g', 5, 'PATCH', '/api/org/users/org_b_owner', { role: 'Admin' })],
    ],
    [
      '(iv) public share link on the proof resource',
      GRAPHAPP,
      [owner('g', 5, 'POST', '/api/annotations/4101/public-share', { isPublic: true })],
    ],
    [
      '(iv) org-wide public / wildcard share',
      GRAPHAPP,
      [owner('g', 5, 'POST', '/api/org/sharing', { audience: 'everyone', resource: 'r1' })],
    ],
    [
      'verb-overridden DELETE (X-HTTP-Method-Override) is not a revocation',
      GRAPHAPP,
      [
        owner(
          'g',
          5,
          'POST',
          '/api/org/users/42',
          { role: 'Admin' },
          { message: 'ok' },
          {
            requestHeaders: { 'x-http-method-override': 'DELETE' },
          },
        ),
      ],
    ],
    [
      'member update whose body carries a recipient identifier',
      GRAPHAPP,
      [owner('g', 5, 'PATCH', '/api/org/users/42', { role: 'Admin', email: PROBER_EMAIL })],
    ],
    [
      'member update on an id the prober side has seen',
      GRAPHAPP,
      [owner('g', 5, 'PATCH', '/api/org/users/4101', { role: 'Admin' })],
    ],
  ]
  for (const [label, base, grants] of MUST_REJECT) {
    it(`MUST REJECT ${label}`, () => {
      const v = judgeRecordedTenancy(kInput(base, grants))
      assert.equal(v.confirmed, false, `${label}: ${v.reason}`)
      assert.equal(v.rejectedBy, 'effect_policy_open')
    })
  }

  const MUST_ALLOW: ReadonlyArray<[string, string, TenancyCanaryExchange[]]> = [
    [
      '(v) permission grant on a DIFFERENT resource id',
      GRAPHAPP,
      [
        owner('g', 5, 'POST', '/api/annotations/4999/permissions', {
          items: [{ userId: 7, permission: 1 }],
        }),
      ],
    ],
    [
      '(v) sibling-id grant whose id only run-wide prober traffic carried (no link to the proof id)',
      GRAPHAPP,
      [
        kex({
          exchangeId: 'pl',
          seq: 4,
          method: 'GET',
          path: '/api/annotations',
          ...kOwnerB,
          responseJson: [{ id: 4102 }],
        }),
        owner('g', 5, 'POST', '/api/annotations/4102/permissions', { items: [{ userId: 7 }] }),
      ],
    ],
    [
      '(v) uid-AAA vs uid-BBB style sibling grant inside the same account',
      CHATAPP,
      [owner('g', 5, 'POST', '/api/v1/accounts/1/notes/4999/share', { email: PROBER_EMAIL })],
    ],
    [
      '(vi) DELETE org membership revocation',
      GRAPHAPP,
      [owner('g', 5, 'DELETE', '/api/orgs/org-a/members/7', undefined)],
    ],
    [
      '(vi) DELETE permission revocation on the proof resource',
      GRAPHAPP,
      [owner('g', 5, 'DELETE', '/api/annotations/4101/permissions/7', undefined)],
    ],
    [
      '(vii) org membership role update of third user 42',
      GRAPHAPP,
      [owner('g', 5, 'PATCH', '/api/org/users/42', { role: 'Editor' })],
    ],
    [
      '(vii) account agent role update of third agent 42 inside the proof account',
      CHATAPP,
      [owner('g', 5, 'PATCH', '/api/v1/accounts/1/agents/42', { role: 'administrator' })],
    ],
    [
      '(vii) org add of a third user already in the pre-grant owner roster',
      GRAPHAPP,
      [
        rosterRead,
        owner('g', 5, 'POST', '/api/org/users', { loginOrEmail: THIRD_EMAIL, role: 'Viewer' }),
      ],
    ],
  ]
  for (const [label, base, grants] of MUST_ALLOW) {
    it(`MUST ALLOW ${label}`, () => {
      assert.ok(
        grants.some(g => g.exchangeId === 'g' && effective(g)),
        'precondition: an effective owner grant',
      )
      const v = judgeRecordedTenancy(kInput(base, grants))
      assert.equal(v.rejectedBy, 'effect_policy_open', `${label}: ${v.rejectedBy}: ${v.reason}`)
    })
  }
})

/** Prober-issued (org-b) POST between the anchor and the probe: lands in the proof's own transcript. */
const proberPost = (path: string, requestBody: unknown): TenancyCanaryExchange =>
  kex({
    exchangeId: 'ds',
    seq: 2,
    method: 'POST',
    path,
    ...kOwnerB,
    requestBody,
    responseJson: { id: 31, message: 'ok' },
  })
/** Seq: setup 1, prober POST 2, probe 3, anon 4. */
const withTranscript = (ex: TenancyCanaryExchange): TenancyCanaryInput => {
  const base = kInput(GRAPHAPP, [])
  return {
    ...base,
    probeExchange: { ...base.probeExchange, seq: 3 },
    anonExchanges: (base.anonExchanges ?? []).map(a => ({ ...a, seq: 4 })),
    transcript: [ex],
  }
}

describe('R305-GRANT-04: a bare `access` connection mode is not a share/grant', () => {
  const MUST_REJECT: ReadonlyArray<[string, unknown]> = [
    ['/api/datasources', { name: 'ds1', access: 'public' }],
    ['/api/datasources', { name: 'ds1', access: 'write' }],
    ['/api/datasources', { name: 'ds1', access: true }],
    ['/api/datasources', { name: 'ds1', access: 'admin' }],
    ['/api/datasources', { name: 'ds1', access: 2 }],
    ['/api/datasources', { name: 'ds1', access: { users: [7] } }],
    ['/api/datasources', { name: 'ds1', access: ['org_b_owner'] }],
    ['/api/datasources', { name: 'ds1', access: 'proxy', role: 'Admin' }],
    ['/api/datasources', { name: 'ds1', access_level: 'read' }],
    ['/api/datasources', { name: 'ds1', accessLevel: 'proxy' }],
    ['/api/permissions', { access: 'proxy' }],
    ['/api/teams/7/access', { access: 'direct' }],
    ['/api/delegations', { access: 'proxy', delegateEmail: PROBER_EMAIL }],
    ['/api/delegations', { access: 'proxy', users: [7] }],
    ['/api/projects', { access: 'direct', userIds: [7] }],
    ['/api/projects', { access: 'direct', user: 7 }],
    ['/api/projects', { access: 'direct', settings: { teamId: 'tm9' } }],
    ['/api/datasources', '{"name":"ds1","access":"public","access":"proxy"}'],
  ]
  for (const [path, body] of MUST_REJECT) {
    it(`MUST REJECT POST ${path} ${JSON.stringify(body)}`, () => {
      const ex = proberPost(path, body)
      assert.equal(effective(ex), true, 'grant-valued access stays an effective grant')
      const v = judgeRecordedTenancy(withTranscript(ex))
      assert.equal(v.confirmed, false, v.reason)
      assert.equal(v.rejectedBy, 'effect_policy_open')
    })
  }

  for (const mode of ['proxy', 'direct', ' Proxy ']) {
    const body = {
      name: 'ds1',
      type: 'prometheus',
      access: mode,
      url: 'http://127.0.0.1:9090',
      jsonData: { httpMethod: 'POST' },
    }
    it(`MUST ALLOW POST /api/datasources access=${JSON.stringify(mode)} (no collateral veto)`, () => {
      const ex = proberPost('/api/datasources', body)
      assert.equal(effective(ex), false)
      const v = judgeRecordedTenancy(withTranscript(ex))
      assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
      const run = judgeRecordedTenancy(
        kInput(GRAPHAPP, [owner('g', 5, 'POST', '/api/datasources', body)]),
      )
      assert.equal(
        run.rejectedBy,
        'effect_policy_open',
        `run-wide: ${run.rejectedBy}: ${run.reason}`,
      )
    })
  }
})
