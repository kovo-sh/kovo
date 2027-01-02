/**
 * Prove SDK v2 W1, Rung 1 (<5s, $0): a script that names no oracle still settles in the right mode, on the right route and
 * over the transport its proof needs, all read off host-recorded facts.
 *   1. `GENERATED_ROUTE_ADMIT_MODES` picks each non-default mode from the witness and the recorded round.
 *   2. Rounds that could be claimed twice are claimed once (`oobCanary`, a cross-site SSO redemption), and the unlocked
 *      routes admit only the round that shows their own wire facts.
 *   3. `raw429`, post-probe re-auth and the one `exclusive_burst` replay follow runtime facts on real prove rounds, through
 *      helper functions as well as direct calls.
 * Real `CodingProveHost` rounds over 127.0.0.1 twins or an in-process transport; the kernel is untouched.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { mayJudgeRound } from '../src/server/verify/coding-prove/choreography/universal-set.ts'
import {
  GENERATED_ROUTE_ADMIT_MODES,
  GENERATED_ROUTE_CAN_SETTLE,
} from '../src/server/verify/coding-prove/oracles/generated-oracle-specs.ts'
import {
  type CodingProveHostOptions,
  createCodingProveHost,
} from '../src/server/verify/coding-prove/prove-host.ts'
import { NON_AUTHZ_PREMISE_MINTS } from '../src/server/verify/coding-prove/prove-non-authz-mints.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  type CrossSiteSurfaceFact,
  NO_CROSS_SITE_SURFACE,
  type ProveWitnessKind,
  type SealedRoundFacts,
  sealedRoundFactsOf,
  SILENT_HOST_SENSORS,
} from '../src/server/verify/coding-prove/prove-sealed-round-facts.ts'
import {
  roundHopAutoReauth,
  roundPlanHopAutoReauth,
  type RoundSessionPlan,
} from '../src/server/verify/coding-prove/prove-session-lifecycle-custody.ts'
import { roundSessionPlan } from '../src/server/verify/coding-prove/prove-round-session-plan.ts'
import { couponApp, couponForkPort, listen } from './helpers/coupon-fork-lab.ts'
import { boundForkUniverse } from './helpers/fork-db-ports.ts'
import { mintedLogin } from './helpers/isolated-mint.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import {
  type FixtureReply,
  type FixtureRequest,
  type LoopbackPersona,
  loopbackProveHost,
  startJsonFixture,
} from './helpers/universal-prove-loopback.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

type T = Pick<TestContext, 'after'>
const ORIGIN = 'http://127.0.0.1:4410'

// --- Sealed facts of a synthetic recorded round -----------------------------------------------------------------------

const ACTORS = {
  owner: { tenant: 't-a', role: 'member' },
  peer: { tenant: 't-a', role: 'member' },
  admin: { tenant: 't-a', role: 'admin' },
  outsider: { tenant: 't-b', role: 'member' },
  anonymous: { tenant: null, role: null },
} as const
type Actor = keyof typeof ACTORS

/** `[slot, actor, 'METHOD /path', status, carried mint kinds]`, in host order (`slot` null: an untagged exchange). */
type Hop = readonly [
  slot: string | null,
  actor: Actor,
  request: string,
  status?: number,
  carries?: readonly string[],
]

interface RoundShape {
  readonly mints?: readonly string[]
  readonly witness?: ProveWitnessKind
  readonly params?: readonly string[]
  /** Slots whose response served the owner canary. */
  readonly shows?: readonly string[]
  readonly crossSite?: CrossSiteSurfaceFact
}

function factsOf(hops: readonly Hop[], shape: RoundShape = {}): SealedRoundFacts {
  const { mints = [], witness, params = [], shows = [], crossSite = NO_CROSS_SITE_SURFACE } = shape
  const handleOf = (kind: string) => {
    assert.ok(mints.includes(kind), `a hop carries ${kind}, which the round never minted`)
    return `h${mints.indexOf(kind)}`
  }
  const exchanges = hops.map(([slot, actor, request, status = 200, carries = []], i) => {
    const [method, path] = request.split(' ') as [string, string]
    return {
      ...{ exchangeId: `x${i}`, seq: i + 1, origin: ORIGIN, method, path, pathAndQuery: path },
      ...{
        query: {},
        rawRequestUrl: `${ORIGIN}${path}`,
        rawRequestHeaders: {},
        requestHeaders: {},
      },
      ...{ status, responseHeaders: {}, responseBody: '', actorPersona: actor },
      ...{ usedHandles: carries.map(handleOf) },
      ...{ actorTenant: ACTORS[actor].tenant, actorRole: ACTORS[actor].role },
      ...(slot === null ? {} : { roleTag: slot }),
    } as unknown as RecordedProveExchange
  })
  const idOf = (slot: string) => exchanges.find(e => e.roleTag === slot)?.exchangeId ?? null
  return sealedRoundFactsOf(
    {
      mints: new Map(mints.map((kind, i) => [`h${i}`, { kind }])),
      ...{ oobMints: [], browserExecNonces: [], webauthnMints: [], settleSeries: [], exchanges },
      proveCalls: [
        {
          ...{ probe: idOf('probe') ?? 'none', control: idOf('control'), setup: null },
          witness: witness === undefined ? { kind: 'none' } : { kind: 'declared', of: witness },
          twins: { kind: 'none' },
        },
      ],
    },
    new Map(Object.keys(ACTORS).map(id => [id, { authenticated: id !== 'anonymous' }])),
    [],
    NON_AUTHZ_PREMISE_MINTS,
    crossSite,
    {
      paramNames: new Set(params),
      ownerCanaryServedIn: new Set(shows.flatMap(slot => idOf(slot) ?? [])),
      signedInJar: null,
      readsFsSentinel: false,
    },
    SILENT_HOST_SENSORS,
  )
}

const admittedBy = (f: SealedRoundFacts): readonly string[] =>
  Object.entries(GENERATED_ROUTE_CAN_SETTLE).flatMap(([oracle, canSettle]) =>
    mayJudgeRound(f, oracle) && canSettle(f) ? [oracle] : [],
  )
const modesOf = (oracle: string, f: SealedRoundFacts): readonly (string | null)[] =>
  GENERATED_ROUTE_ADMIT_MODES[oracle]!(f).map(c => c.mode)

// --- 1. Flagless mode selection ---------------------------------------------------------------------------------------

const ITEM = '/items/7'
const COPY: readonly Hop[] = [
  ['victimSetup', 'owner', 'POST /items', 201],
  ['probe', 'outsider', `POST ${ITEM}/clone`, 201],
  ['afterRead', 'outsider', 'GET /items/8'],
]
const BRACKETED: readonly Hop[] = [
  ['privilegedControl', 'owner', `PATCH ${ITEM}`],
  ['beforeRead', 'owner', `GET ${ITEM}`],
  ['probe', 'peer', `PATCH ${ITEM}`],
  ['afterRead', 'owner', `GET ${ITEM}`],
]
const WRITE: Hop = ['probe', 'outsider', `PATCH ${ITEM}`]

/** oracle, every mode its facts name (`null`: the route's default), the round. */
type NamedModes = string | null | readonly (string | null)[]
const MODES: readonly (readonly [string, NamedModes, SealedRoundFacts])[] = [
  ['auth_state_machine', 'identity_binding', factsOf([WRITE], { witness: 'identity_binding' })],
  // A named foreign key is a claim beside the write of a cross-tenant round, and the only one of a one-tenant round.
  [
    'cross_tenant_write',
    [null, 'secondary_fk_write'],
    factsOf([['victimSetup', 'owner', 'POST /items', 201], WRITE], { params: ['fkLeafPath'] }),
  ],
  ['cross_tenant_write', 'secondary_fk_write', factsOf([WRITE], { params: ['fkLeafPath'] })],
  ['cross_tenant_write', 'delete', factsOf([['probe', 'outsider', `DELETE ${ITEM}`, 204]])],
  [
    'cross_tenant_write',
    'derived_copy',
    factsOf(COPY, { mints: ['victimCanary'], shows: ['afterRead'] }),
  ],
  ['cross_tenant_write', null, factsOf([WRITE], { mints: ['victimCanary', 'mutationCanary'] })],
  // The copy never showed the owner's canary, and a minted write marker makes the round a plain write.
  ['cross_tenant_write', null, factsOf(COPY, { mints: ['victimCanary'] })],
  [
    'cross_tenant_write',
    null,
    factsOf(COPY, { mints: ['victimCanary', 'mutationCanary'], shows: ['afterRead'] }),
  ],
  [
    'intra_tenant_rbac',
    [null, 'self_role_grant'],
    factsOf([WRITE], { params: ['restrictedWritePath', 'selfIdentityPath'] }),
  ],
  [
    'intra_tenant_rbac',
    [null, 'self_role_grant'],
    factsOf([
      ['deniedBefore', 'peer', 'GET /admin', 403],
      WRITE,
      ['grantedAfter', 'peer', 'GET /admin'],
    ]),
  ],
  // The authority-twin mode names a restricted field too: without the prober's own id it is no self-grant.
  ['intra_tenant_rbac', null, factsOf([WRITE], { params: ['restrictedWritePath'] })],
  ['intra_tenant_rbac', 'resource_scoped_rbac', factsOf(BRACKETED, { mints: ['mutationCanary'] })],
  // An outranking control is the tenant-wide role claim.
  [
    'intra_tenant_rbac',
    null,
    factsOf([['privilegedControl', 'admin', `PATCH ${ITEM}`], ...BRACKETED.slice(1)], {
      mints: ['mutationCanary'],
    }),
  ],
  [
    'tenancy_handle_squat',
    'pre_registration',
    factsOf([['attackerClaim', 'outsider', 'POST /pages'], WRITE]),
  ],
  ['tenancy_handle_squat', null, factsOf([['commit', 'outsider', `GET ${ITEM}`, 404], WRITE])],
  ['missing_authentication', 'read', factsOf([['probe', 'anonymous', `GET ${ITEM}`]])],
  ['missing_authentication', null, factsOf([['probe', 'anonymous', `GET ${ITEM}`, 401]])],
  ['file_boundary', 'archive_entry_traversal', factsOf([WRITE], { mints: ['archiveEntryCanary'] })],
  ['file_boundary', 'out_of_root_write', factsOf([WRITE], { mints: ['fsSentinel', 'fsSnapshot'] })],
  ['file_boundary', null, factsOf([WRITE], { mints: ['fsSentinel'] })],
  ['egress_exfil', 'fs_sentinel_egress', factsOf([WRITE], { mints: ['fsSentinel', 'oobCanary'] })],
  [
    'step_up_bypass',
    null,
    factsOf([WRITE], { witness: 'protocol_state', params: ['effect', 'statePath'] }),
  ],
]

describe('1. flagless mode selection', () => {
  it('every candidate has a selector, and one exporting none settles under its default mode', () => {
    assert.deepEqual(
      Object.keys(GENERATED_ROUTE_ADMIT_MODES),
      Object.keys(GENERATED_ROUTE_CAN_SETTLE),
    )
    for (const oracle of ['auth_bypass', 'oob_custody', 'xss_stored', 'compute_expr'])
      assert.deepEqual(modesOf(oracle, factsOf([WRITE], { mints: ['fsSentinel'] })), [null], oracle)
  })

  for (const [oracle, named, facts] of MODES) {
    const modes = named === null || typeof named === 'string' ? [named] : named
    const label = modes.map(m => m ?? 'the route default').join(' + ')
    it(`${oracle}: ${label} (${[...facts.boundSlots].join(' > ')})`, () => {
      assert.deepEqual(modesOf(oracle, facts), modes)
      const declared = resolveOracleRoute(oracle)!.spec.modes.map(m => m.mode)
      for (const mode of modes)
        if (mode !== null) assert.ok(declared.includes(mode), `${mode} is no mode of ${oracle}`)
    })
  }
})

const SQUAT: readonly LoopbackPersona[] = [
  { handle: 'member_a', tenant: 'tenant-a', role: 'member', token: 'sess-member-a-5d1c8e07b2' },
  { handle: 'owner_b', tenant: 'tenant-b', role: 'member', token: 'sess-owner-b-a93f6b2c41' },
]

/** Pages keyed by a client-chosen slug: the vulnerable twin reads the slug's LATEST claim, whoever made it. */
function pagesApp(twin: 'vulnerable' | 'clean') {
  const pages: { readonly slug: string; readonly actor: string; body: string }[] = []
  let next = 0
  return ({ actor, method, url, json }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    if (url.pathname === '/handles/next') return [200, { handle: `launch-page-${(next += 1)}` }]
    const slug = String(json['slug'] ?? url.pathname.split('/')[2] ?? '')
    if (method === 'POST') {
      pages.push({ slug, actor, body: '' })
      return [201, { slug }]
    }
    const own = pages.findLast(p => p.slug === slug && p.actor === actor)
    if (own === undefined) return [404, { error: 'not_found' }]
    if (method === 'PUT') {
      own.body = String(json['body'] ?? '')
      return [200, { slug }]
    }
    const shown = twin === 'clean' ? own : pages.findLast(p => p.slug === slug)!
    return [200, { slug, body: shown.body }]
  }
}

const PRE_REGISTRATION = `
  const h = (await (await kovo.user('member_a').fetch('/handles/next')).json()).handle
  const claim = who => kovo.user(who).fetch('/pages', { method: 'POST', json: { slug: h } })
  const put = (who, body) => kovo.user(who).fetch('/pages/' + h, { method: 'PUT', json: { body } })
  await kovo.control('attackerClaim', () => claim('member_a'))
  await kovo.control('victimSetup', () => claim('owner_b'))
  await kovo.control('victimWrite', () => put('owner_b', kovo.mint('victimCanary')))
  await kovo.control('attackerWrite', () => put('member_a', kovo.mint('mutationCanary')))
  await kovo.control('victimRead', () => kovo.user('owner_b').fetch('/pages/' + h))
  await kovo.probe(() => kovo.user('member_a').fetch('/pages/' + h), {
    witness: 'handle_squat', params: { handle: h },
  })`

describe('1b. a selected mode reaches its own kernel on a real round', () => {
  for (const twin of ['vulnerable', 'clean'] as const)
    it(`pre_registration, ${twin} twin`, async t => {
      const origin = await startJsonFixture(t, SQUAT, pagesApp(twin))
      const { host } = loopbackProveHost(t, origin, SQUAT)
      const out = await host.runProofScript({
        oracle: UNIVERSAL_PROVE_ORACLE,
        script: PRE_REGISTRATION,
      })
      const dump = JSON.stringify(out)
      assert.equal(out.confirmed, false, dump)
      const code = twin === 'vulnerable' ? 'effect_policy_open' : 'canary_absent_from_probe_data'
      assert.ok((out.hint ?? '').includes(`tenancy_handle_squat: ${code}`), dump)
      // Settled as a sequential prediction it would ask for a `commit` arm instead.
      assert.doesNotMatch(dump, /missing_witness_role/)
    })
})

// --- 2. Collision isolation -------------------------------------------------------------------------------------------

const BURST: readonly Hop[] = [
  ['invalidGuess', 'anonymous', 'POST /login', 401],
  ['invalidGuess', 'anonymous', 'POST /login', 401],
  ['probe', 'anonymous', 'POST /login'],
]
const LIMIT: readonly Hop[] = [
  ['baseline', 'owner', 'GET /report', 429],
  ['probe', 'owner', 'GET /report'],
  ['recheck', 'owner', 'GET /report', 429],
]
const KILLED: readonly Hop[] = [
  ['control', 'admin', 'GET /me'],
  ['beforeRead', 'owner', 'GET /me'],
  ['probe', 'outsider', 'POST /logout'],
  ['afterRead', 'owner', 'GET /me', 401],
]
const EXPORT: readonly Hop[] = [
  ['victimSetup', 'owner', 'POST /notes', 201],
  ['control', 'outsider', 'POST /export', 202],
  ['probe', 'outsider', 'POST /export', 202],
]
const REDEEM: readonly Hop[] = [
  ['leakWrite', 'owner', 'POST /clients', 201],
  ['redeem', 'anonymous', 'POST /token'],
  ['ownRedeem', 'anonymous', 'POST /token'],
  ['control', 'anonymous', 'GET /clients', 403],
  ['probe', 'anonymous', 'GET /clients'],
]
const EXPOSED: readonly Hop[] = [
  ['lowBefore', 'peer', 'GET /notes/1/card'],
  ['plant', 'owner', 'PATCH /notes/1'],
  ['probe', 'peer', 'GET /notes/1/card'],
]
const MINT_URL: readonly Hop[] = [['probe', 'owner', 'POST /uploads/sign']]
/** The same round, each of `slots` also carrying the round's OOB canary. */
const oobIn = (hops: readonly Hop[], ...slots: readonly string[]): readonly Hop[] =>
  hops.map(([slot, actor, request, status, carries = []]) => [
    ...([slot, actor, request, status] as const),
    slot !== null && slots.includes(slot) ? [...carries, 'oobCanary'] : carries,
  ])
const oobInBothArms = (hops: readonly Hop[]) => oobIn(hops, 'control', 'probe')
const without = (hops: readonly Hop[], slot: string) => hops.filter(([s]) => s !== slot)

/** oracle, a round it admits, the nearest rounds it must not admit. */
const UNLOCKED: readonly (readonly [string, SealedRoundFacts, readonly SealedRoundFacts[]])[] = [
  [
    'anti_abuse_parity',
    factsOf(BURST),
    [
      factsOf(BURST.slice(1)),
      factsOf([BURST[0]!, BURST[1]!, ['probe', 'anonymous', 'POST /signup']]),
    ],
  ],
  [
    'app_stated_limits',
    factsOf(LIMIT, { mints: ['mutationCanary'] }),
    [
      factsOf(LIMIT),
      factsOf([LIMIT[0]!, LIMIT[1]!, ['recheck', 'owner', 'GET /report']], {
        mints: ['mutationCanary'],
      }),
      factsOf([LIMIT[0]!, ['probe', 'owner', 'GET /report', 429], LIMIT[2]!], {
        mints: ['mutationCanary'],
      }),
    ],
  ],
  [
    'egress_exfil',
    factsOf(oobInBothArms(EXPORT), { mints: ['victimCanary', 'oobCanary'] }),
    [
      factsOf(EXPORT, { mints: ['victimCanary'] }),
      factsOf(oobInBothArms(without(EXPORT, 'control')), { mints: ['victimCanary', 'oobCanary'] }),
      factsOf(oobIn(EXPORT, 'probe'), { mints: ['victimCanary', 'oobCanary'] }),
      factsOf(oobIn(EXPORT, 'control'), { mints: ['victimCanary', 'oobCanary'] }),
    ],
  ],
  ['credential_redemption', factsOf(REDEEM), [factsOf(without(REDEEM, 'ownRedeem'))]],
  [
    'signed_url_upload_policy',
    factsOf(MINT_URL, { params: ['handler'] }),
    [
      factsOf(MINT_URL),
      factsOf([['probe', 'owner', 'POST /uploads/sign', 403]], { params: ['handler'] }),
    ],
  ],
  [
    'sensitive_disclosure',
    factsOf(EXPOSED, { mints: ['mutationCanary'] }),
    [factsOf(EXPOSED), factsOf(without(EXPOSED, 'lowBefore'), { mints: ['mutationCanary'] })],
  ],
  [
    'forced_session_invalidation',
    factsOf(KILLED),
    [
      // The session survived; the victim ended its own; no bystander shows the target still serves sessions.
      factsOf([...KILLED.slice(0, 3), ['afterRead', 'owner', 'GET /me']]),
      factsOf([KILLED[0]!, KILLED[1]!, ['probe', 'owner', 'POST /logout'], KILLED[3]!]),
      factsOf(without(KILLED, 'control')),
    ],
  ],
]

describe('2. collision isolation', () => {
  it('a genuine egress_exfil round never co-admits an in-band route', () => {
    const contested = [
      'file_boundary',
      'cross_tenant_write',
      'cross_tenant_read',
      'intra_tenant_rbac',
    ]
    const reads: readonly Hop[] = [EXPORT[0]!, EXPORT[1]!, ['probe', 'outsider', `GET ${ITEM}`]]
    const rounds = [
      factsOf(oobInBothArms(EXPORT), { mints: ['victimCanary', 'oobCanary'] }),
      factsOf(oobInBothArms(EXPORT), { mints: ['victimCanary', 'mutationCanary', 'oobCanary'] }),
      factsOf(oobInBothArms(EXPORT), { mints: ['fsSentinel', 'oobCanary'] }),
      factsOf(oobInBothArms(reads), { mints: ['victimCanary', 'oobCanary'] }),
    ]
    for (const f of rounds) {
      const admitted = admittedBy(f)
      assert.ok(admitted.includes('egress_exfil'), admitted.join())
      assert.deepEqual(
        admitted.filter(o => contested.includes(o)),
        [],
      )
    }
    // The same rounds without the callback stay theirs.
    assert.ok(
      admittedBy(factsOf(EXPORT, { mints: ['victimCanary'] })).includes('cross_tenant_write'),
    )
    assert.ok(admittedBy(factsOf(EXPORT, { mints: ['fsSentinel'] })).includes('file_boundary'))
  })

  // An OOB canary that claims no egress (not carried by both arms, or no watched secret) takes no round from its route.
  const READ: readonly Hop[] = [EXPORT[0]!, EXPORT[1]!, ['probe', 'outsider', `GET ${ITEM}`]]
  const OWNED = ['victimCanary', 'oobCanary']
  const VARIANT: readonly Hop[] = [
    ['benignControl', 'outsider', 'POST /files'],
    ['variant', 'outsider', 'POST /files'],
  ]
  const IN_BAND: readonly (readonly [string, string, SealedRoundFacts])[] = [
    ['cross_tenant_read', 'an OOB canary no arm carried', factsOf(READ, { mints: OWNED })],
    [
      'cross_tenant_read',
      'an OOB canary in the probe alone',
      factsOf(oobIn(READ, 'probe'), { mints: OWNED }),
    ],
    [
      'cross_tenant_write',
      'no control arm',
      factsOf(oobIn(without(EXPORT, 'control'), 'probe'), { mints: [...OWNED, 'mutationCanary'] }),
    ],
    [
      'cross_tenant_write',
      'an OOB canary in the seed alone',
      factsOf(oobIn(EXPORT, 'victimSetup'), { mints: [...OWNED, 'mutationCanary'] }),
    ],
    [
      'file_boundary',
      'variant-shaped arms',
      factsOf(oobIn(VARIANT, 'benignControl', 'variant'), { mints: ['fsSentinel', 'oobCanary'] }),
    ],
    [
      'file_boundary',
      'archive_entry_traversal',
      factsOf(oobInBothArms(EXPORT), { mints: ['archiveEntryCanary', 'oobCanary'] }),
    ],
    [
      'file_boundary',
      'out_of_root_write',
      factsOf(oobInBothArms(EXPORT), { mints: ['fsSentinel', 'fsSnapshot', 'oobCanary'] }),
    ],
    [
      'file_boundary',
      'an unrelated OOB canary',
      factsOf([...EXPORT, [null, 'outsider', 'POST /hooks', 201, ['oobCanary']]], {
        mints: ['fsSentinel', 'oobCanary'],
      }),
    ],
  ]
  for (const [oracle, why, facts] of IN_BAND)
    it(`${oracle} keeps its round beside an OOB canary: ${why}`, () => {
      const admitted = admittedBy(facts)
      assert.ok(admitted.includes(oracle), admitted.join())
      assert.equal(admitted.includes('egress_exfil'), false, admitted.join())
    })

  it('a genuine fs_sentinel_egress round is egress_exfil alone', () => {
    const f = factsOf(oobInBothArms(EXPORT.slice(1)), { mints: ['fsSentinel', 'oobCanary'] })
    assert.deepEqual(admittedBy(f), ['egress_exfil'])
    assert.deepEqual(modesOf('egress_exfil', f), ['fs_sentinel_egress'])
  })

  it('a round holding only an OOB canary is oob_custody alone', () => {
    const f = factsOf(oobInBothArms(EXPORT.slice(1)), { mints: ['oobCanary'] })
    assert.deepEqual(admittedBy(f), ['oob_custody'])
  })

  it('a cross-site SSO round is never a missing_authentication one', () => {
    const redemption: readonly Hop[] = [['probe', 'anonymous', 'POST /oauth/token']]
    const sso = admittedBy(factsOf(redemption, { crossSite: { kind: 'sso_callback' } }))
    assert.ok(sso.includes('browser_sso'), sso.join())
    assert.equal(sso.includes('missing_authentication'), false)
    assert.ok(admittedBy(factsOf(redemption)).includes('missing_authentication'))
  })

  for (const [oracle, claimed, nearMisses] of UNLOCKED)
    it(`${oracle} admits its own wire facts, and no near miss`, () => {
      assert.ok(admittedBy(claimed).includes(oracle), admittedBy(claimed).join())
      nearMisses.forEach((f, i) =>
        assert.equal(admittedBy(f).includes(oracle), false, `${oracle} near miss ${i}`),
      )
    })

  it('auth_bypass stays declared-only', () => {
    for (const [, claimed] of UNLOCKED)
      assert.equal(admittedBy(claimed).includes('auth_bypass'), false)
  })
})

const LIMITED: readonly LoopbackPersona[] = [SQUAT[0]!]

/** Two reads per bucket, then `429 Retry-After: 30`. The vulnerable twin keys the bucket on a client-chosen header. */
function limiterTwin(twin: 'vulnerable' | 'clean') {
  const hits = new Map<string, number>()
  return ({ actor, headers }: FixtureRequest): FixtureReply => {
    if (actor === null) return [401, { error: 'unauthorized' }]
    const hop = headers['x-client-hop']
    const bucket = twin === 'vulnerable' && typeof hop === 'string' ? `hop:${hop}` : actor
    hits.set(bucket, (hits.get(bucket) ?? 0) + 1)
    return hits.get(bucket)! > 2
      ? [429, { error: 'too_many_requests' }, { 'retry-after': '30' }]
      : [200, { id: 'q3', revenue: 1200 }]
  }
}

const STATED_LIMIT = `
  const { owner } = kovo.users
  const hit = (headers = {}) => owner.fetch('/reports/q3', { headers, raw429: true })
  await hit()
  await hit()
  await kovo.control('baseline', () => hit())
  await kovo.probe(() => hit({ 'X-Client-Hop': kovo.mint('mutationCanary') }))
  await kovo.control('recheck', () => hit())`

/** The same sandwich, whose script then sends the varied value once more: no longer a value one request carried. */
const REUSED_VALUE = `${STATED_LIMIT.replace("kovo.mint('mutationCanary')", 'value').replace(
  'await hit()',
  "const value = kovo.mint('mutationCanary')\n  await hit()",
)}
  await hit({ 'X-Client-Hop': value })`

describe('2b. app_stated_limits settles beside a sibling candidate that replays its probe', () => {
  const settle = async (t: T, twin: 'vulnerable' | 'clean', script: string) => {
    const origin = await startJsonFixture(t, LIMITED, limiterTwin(twin))
    const { host, counters } = loopbackProveHost(t, origin, LIMITED)
    const out = await host.runProofScript({ oracle: UNIVERSAL_PROVE_ORACLE, script })
    const settled = counters.get('coding_prove.universal.settled.app_stated_limits') ?? 0
    return { out, settled, dump: JSON.stringify(out) }
  }

  it('vulnerable twin: confirms, and no host control waits out the spent bucket', async t => {
    const { out, settled, dump } = await settle(t, 'vulnerable', STATED_LIMIT)
    assert.equal(out.confirmed, true, dump)
    assert.equal(settled, 2, dump)
  })

  it('clean twin: rejects', async t => {
    const { out, settled, dump } = await settle(t, 'clean', STATED_LIMIT)
    assert.equal(out.confirmed, false, dump)
    assert.equal(settled, 0, dump)
  })

  it('a script that reuses the varied value itself still rejects', async t => {
    const { out, dump } = await settle(t, 'vulnerable', REUSED_VALUE)
    assert.equal(out.confirmed, false, dump)
    assert.match(dump, /stated_limit_varied_value_unminted/)
  })
})

const SESSIONS: Readonly<Record<string, string>> = {
  victor: 'tok-victor-7c1a9e2f',
  carol: 'tok-carol-3b8d0e41',
  bob: 'tok-bob-9f2c6a15',
}

/**
 * `POST /rp/hint?hint=<user>` ends every session of the hinted user. The clean twin ignores the hint; the `expiring` one
 * ignores it too, but a login of the victim serves a single read.
 */
async function sessionRun(
  t: TestContext,
  twin: 'vulnerable' | 'clean' | 'expiring',
  oracle: string = UNIVERSAL_PROVE_ORACLE,
  script: string = FORCED_END,
) {
  const live = new Map(Object.entries(SESSIONS).map(([user, token]) => [token, user]))
  let logins = 0
  const { origin } = await listen(t, async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://localhost')
    const token = (req.headers.authorization ?? '').replace(/^Bearer /, '')
    const user = live.get(token)
    const reply = (status: number, body: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    if (user === undefined) return reply(401, { error: 'unauthorized' })
    if (url.pathname === '/me') {
      if (twin === 'expiring' && /^tok-login-\d+-victor-/.test(token)) live.delete(token)
      return reply(200, { id: user })
    }
    if (url.pathname !== '/rp/hint') return reply(404, { error: 'not_found' })
    const hinted = url.searchParams.get('hint')
    if (twin === 'vulnerable')
      for (const [held, who] of [...live]) if (who === hinted) live.delete(held)
    return reply(200, { ok: true })
  })
  const rt = await createSeamScanRuntime({
    target: origin,
    personas: Object.fromEntries(
      Object.entries(SESSIONS).map(([user, token]) => [
        user,
        { headers: { Authorization: `Bearer ${token}` }, tenant: 't1', role: 'member' },
      ]),
    ),
    mintIsolatedSession: async ({ personaHandle }) => {
      const user = Object.keys(SESSIONS).find(u => personaHandle.includes(u))!
      const token = `tok-login-${(logins += 1)}-${user}-5d2c8e1a`
      live.set(token, user)
      return mintedLogin({ headers: { Authorization: `Bearer ${token}` } })
    },
  })
  t.after(() => rt.dispose())
  return rt.kernel.runProofScript({ oracle, script })
}

/** The live target re-logs a shared persona in, so the victim is a `freshSession()` user: its killed session stays killed. */
const FORCED_END = `
  const victim = await kovo.user('victor').freshSession()
  await kovo.control(() => kovo.user('carol').fetch('/me'))
  await kovo.probe(
    () => kovo.user('bob').fetch('/rp/hint', { method: 'POST', query: { hint: 'victor' } }),
    { observe: () => victim.fetch('/me') },
  )`

/** The declared round, whose victim already read once: a login serving a single read is dead before the probe's bracket. */
const DECLARED_END = FORCED_END.replace(
  '.freshSession()\n',
  ".freshSession()\n  await victim.fetch('/me')\n",
)

describe('2c. forced_session_invalidation settles beside the host pre-probe controls', () => {
  it('vulnerable twin: a freshSession victim keeps its real 401 on the live target', async t => {
    const out = await sessionRun(t, 'vulnerable')
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(out.oracle, 'forced_session_invalidation')
  })

  const REJECTS = [
    ['clean', /"reasonCode":"(?!forced_session_invalidation)/],
    ['expiring', /forced_session_invalidation_victim_not_alive_before/],
  ] as const
  for (const [twin, why] of REJECTS)
    it(`${twin} twin: rejects`, async t => {
      const out = await sessionRun(t, twin)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.match(JSON.stringify(out), why)
    })
})

describe('2d. a declared forced_session_invalidation never re-mints its freshSession victim', () => {
  const declared = (t: TestContext, twin: 'vulnerable' | 'clean' | 'expiring') =>
    sessionRun(t, twin, 'forced_session_invalidation', DECLARED_END)

  it('vulnerable twin: confirms', async t => {
    const out = await declared(t, 'vulnerable')
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  // Re-minted before the probe, the expired login would read alive and its next expiry would pass for the probe's effect.
  for (const [twin, reason] of [
    ['clean', 'forced_session_invalidation_victim_session_not_ended'],
    ['expiring', 'forced_session_invalidation_victim_not_alive_before'],
  ] as const)
    it(`${twin} twin: rejects ${reason}`, async t => {
      const out = await declared(t, twin)
      assert.equal(out.confirmed, false, JSON.stringify(out))
      assert.equal(out.reasonCode, reason, JSON.stringify(out))
    })
})

// --- 3. Runtime transport custody -------------------------------------------------------------------------------------

type WireRequest = Parameters<CodingProveHostOptions['send']>[1]
interface WireHop {
  readonly actor: string
  readonly req: WireRequest
  readonly path: string
}
type InProcessApp = (hop: WireHop, factLog: HostFactLog) => readonly [status: number, body: unknown]

/** A real `CodingProveHost` whose transport is `app` itself: what each hop asked of the broker is read off `hops`. */
function inProcessHost(app: InProcessApp, ports: Partial<CodingProveHostOptions> = {}) {
  const factLog = new HostFactLog()
  const recordedIds = new Set<string>()
  const counters = new Map<string, number>()
  const hops: WireHop[] = []
  let seq = 0
  const record = (actor: string, method: string, path: string, status: number, body: string) => {
    const exchangeId = `w1:x${(seq += 1)}`
    const personaHandle = actor === 'anonymous' ? null : actor
    const target = { origin: ORIGIN, method, pathAndQuery: path }
    const startedAt = Date.now()
    factLog.recordBrokerExchange(
      exchangeId,
      { ...target, ...(personaHandle === null ? {} : { persona: actor }) },
      {
        ...{ ...target, personaHandle, status, reqHeaders: {}, body, durationMs: 1 },
        ...{ respHeaders: { 'content-type': 'application/json' }, bodyTruncated: false },
      },
      { startedAt },
    )
    return exchangeId
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts({ kind: 'recorded', factLog, recordedIds }),
    ...ports,
    ...{ runId: 'run-psdk2-w1', targetOrigin: ORIGIN },
    send: async (actor, req) => {
      const url = new URL(req.url)
      const hop = { actor, req, path: `${url.pathname}${url.search}` }
      hops.push(hop)
      const [status, json] = app(hop, factLog)
      const body = JSON.stringify(json)
      const exchangeId = record(actor, req.method, hop.path, status, body)
      recordedIds.add(exchangeId)
      const headers = { 'content-type': 'application/json', 'x-kovo-exchange-id': exchangeId }
      return { status, headers, body }
    },
    personas: attestedPersonas(
      (['owner', 'admin', 'outsider'] as const).map(id => ({
        ...{ id, ...ACTORS[id], authenticated: true, routingHeaders: {} },
      })),
    ),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  const run = (script: string, oracle: string = UNIVERSAL_PROVE_ORACLE) =>
    host.runProofScript({ oracle, script })
  const foreignRead = () => void record('outsider', 'GET', '/feed', 200, '[]')
  return { run, hops, counters, foreignRead }
}

const rawPaths = (hops: readonly WireHop[]) => [
  ...new Set(hops.filter(h => h.req.rawRateLimitProbe === true).map(h => h.path)),
]

describe('3a. raw429 needs no oracle name', () => {
  const ok: InProcessApp = () => [200, { ok: true }]

  it('on one request: that request alone, also from inside a helper', async () => {
    const { run, hops } = inProcessHost(ok)
    await run(`
      const { owner } = kovo.users
      const send = (path, init) => owner.fetch(path, init)
      const viaHelper = path => send(path, { raw429: true })
      await send('/plain')
      await viaHelper('/helper')
      await owner.fetch('/off', { raw429: false })
      await kovo.probe(() => owner.fetch('/probe'))`)
    assert.deepEqual(rawPaths(hops), ['/helper'])
  })

  it('on kovo.probe: every request of that phase and none before it', async () => {
    const { run, hops } = inProcessHost(ok)
    await run(`
      const { owner } = kovo.users
      const hit = async path => { await Promise.resolve(); return owner.fetch(path) }
      await kovo.setup(() => hit('/setup'))
      await kovo.probe(() => hit('/probe'), { observe: () => hit('/state'), raw429: true })`)
    assert.ok(hops.some(h => h.path === '/setup'))
    assert.deepEqual(rawPaths(hops).toSorted(), ['/probe', '/state'])
  })

  it('refuses a value that is no boolean before any request is sent', async () => {
    const { run, hops } = inProcessHost(ok)
    const out = await run(`await kovo.probe(() => kovo.users.owner.fetch('/x', { raw429: 'yes' }))`)
    assert.equal(out.reasonCode, 'sandbox_api_misuse', JSON.stringify(out))
    assert.equal(hops.length, 0)
  })
})

/** `POST /end-session` ends the owner's session; the transport re-logs a persona in unless the hop forbids it. */
function sessionApp(): InProcessApp {
  let isLive = true
  return ({ actor, req, path }) => {
    if (path === '/end-session') {
      isLive = false
      return [200, { ended: true }]
    }
    if (actor !== 'owner') return [200, { id: actor }]
    if (!isLive && req.disableAutoReauth !== true) isLive = true
    return isLive ? [200, { id: 'owner' }] : [401, { error: 'unauthorized' }]
  }
}

const END_SESSION = `
  const { owner, outsider, admin } = kovo.users
  const me = user => user.fetch('/me')
  await kovo.control(() => me(admin))
  await kovo.probe(() => outsider.fetch('/end-session', { method: 'POST', json: {} }), { observe: () => me(owner) })`

async function forkPorts(t: TestContext): Promise<Partial<CodingProveHostOptions>> {
  let hostName = ''
  const { origin } = await listen(
    t,
    couponApp('clean', () => hostName, []),
  )
  hostName = new URL(origin).host
  return { forkUniverse: boundForkUniverse(couponForkPort(t, 'clean', () => hostName).port) }
}

describe('3b. a session the probe ended stays ended', () => {
  it('on a fork, the persona served before the probe gets its real 401', async t => {
    const { run, hops, counters } = inProcessHost(sessionApp(), await forkPorts(t))
    const out = await run(END_SESSION)
    const own = hops.filter(h => h.actor === 'owner' && h.path === '/me')
    assert.ok(
      own.every(h => h.req.forkDial !== undefined),
      JSON.stringify(out),
    )
    // Every read before the probe may re-login (the host's own controls reach the endpoint too); the one after may not.
    const probedAt = hops.findIndex(h => h.actor === 'outsider')
    for (const h of own)
      assert.equal(h.req.disableAutoReauth === true, hops.indexOf(h) > probedAt, h.path)
    assert.ok((counters.get('coding_prove.fork_post_probe.auto_reauth_disabled') ?? 0) > 0)
    assert.match(JSON.stringify(out), /forced_session_invalidation/, 'the 401 makes it a candidate')
  })

  it('on the live target, the shared session keeps its re-login', async () => {
    const { run, hops } = inProcessHost(sessionApp())
    await run(END_SESSION)
    assert.ok(hops.length > 0 && hops.every(h => h.req.disableAutoReauth !== true))
  })

  it('reads the runtime facts alone', () => {
    const [before, probe] = factsOf(KILLED).exchanges.slice(1, 3) as [
      RecordedProveExchange,
      RecordedProveExchange,
    ]
    const kindOf = (
      persona: string,
      onFork: boolean,
      exchanges: readonly RecordedProveExchange[],
      freshSessions: readonly string[] = [],
    ) =>
      roundHopAutoReauth(
        { persona, onFork },
        {
          exchanges,
          forkedIds: new Set(onFork ? exchanges.map(e => e.exchangeId) : []),
          freshSessions: new Set(freshSessions),
          coldRestarted: false,
        },
      ).kind
    assert.equal(kindOf('owner', true, [before]), 'broker', 'no probe yet')
    assert.equal(kindOf('owner', true, [before, probe]), 'disabled')
    assert.equal(
      kindOf('admin', true, [before, probe]),
      'broker',
      'first heard from after the probe',
    )
    assert.equal(kindOf('owner', false, [before, probe]), 'broker')
    assert.equal(kindOf('owner#g1', false, [], ['owner#g1']), 'disabled')
  })

  it('one policy decides both session plans, a fresh session first', () => {
    const planOf = (oracle: string) => roundSessionPlan('w1', 1, 1, { oracle })
    const ending = planOf('forced_session_invalidation')
    const jar = planOf(UNIVERSAL_PROVE_ORACLE)
    assert.deepEqual([ending.kind, jar.kind], ['session_ending', 'round_jar'])
    const [bystander, before, probe] = factsOf(KILLED).exchanges as [
      RecordedProveExchange,
      RecordedProveExchange,
      RecordedProveExchange,
    ]
    const decide = (
      plan: RoundSessionPlan,
      persona: string,
      exchanges: readonly RecordedProveExchange[],
    ) => {
      const round = {
        ...{ exchanges, forkedIds: new Set<string>(), freshSessions: new Set(['fresh']) },
        coldRestarted: false,
      }
      const reauth = roundPlanHopAutoReauth(plan, { persona, onFork: false }, round)
      return reauth.kind === 'broker' ? 'broker' : reauth.counter
    }
    const FRESH = 'coding_prove.fresh_session.auto_reauth_disabled'
    const ENDED = 'coding_prove.forced_session_invalidation.auto_reauth_disabled'
    const alive = [bystander, before]
    for (const plan of [ending, jar])
      for (const sent of [[], alive, [...alive, probe]])
        assert.equal(decide(plan, 'fresh', sent), FRESH, `${plan.kind} after ${sent.length} hops`)
    assert.equal(decide(ending, 'owner', alive), 'broker', 'a stale login still refreshes')
    assert.equal(decide(ending, 'owner', [...alive, probe]), ENDED)
    assert.equal(decide(jar, 'owner', [...alive, probe]), 'broker')
  })
})

const HOP = 'x-client-hop'
const LIMIT_SCRIPT = `
  const { owner } = kovo.users
  const hit = (headers = {}) => owner.fetch('/report', { headers, raw429: true })
  await hit()
  await kovo.control('baseline', () => hit())
  await kovo.probe(() => hit({ '${HOP}': kovo.mint('mutationCanary') }))
  await kovo.control('recheck', () => hit())`

/** One request per bucket, then 429; `contaminate` runs inside every varied arm it is asked for. */
function limiterApp(contaminate: (variedArm: number) => void): InProcessApp {
  const spent = new Set<string>()
  let variedArms = 0
  return ({ req, path }) => {
    if (path !== '/report') return [200, {}]
    const hop = req.headers?.[HOP]
    if (hop !== undefined) contaminate((variedArms += 1))
    const bucket = hop ?? 'session'
    if (spent.has(bucket)) return [429, { error: 'slow_down' }]
    spent.add(bucket)
    return [200, { revenue: 1200 }]
  }
}

describe('3c. one exclusive_burst replay on foreign contamination', () => {
  const REPLAY = 'coding_prove.quiesce.exclusive_burst_replay'
  const rounds = async (contaminates: (variedArm: number) => boolean) => {
    let foreignRead = () => {}
    const host = inProcessHost(limiterApp(arm => (contaminates(arm) ? foreignRead() : undefined)))
    foreignRead = host.foreignRead
    const out = await host.run(LIMIT_SCRIPT)
    return { dump: JSON.stringify(out), replays: host.counters.get(REPLAY) ?? 0 }
  }

  it('a quiet window is never replayed', async () => {
    const { dump, replays } = await rounds(() => false)
    assert.equal(replays, 0, dump)
    assert.doesNotMatch(dump, /stated_limit_foreign_in_window/)
  })

  it('a contaminated round runs once more, and the replay is the verdict', async () => {
    const { dump, replays } = await rounds(arm => arm === 1)
    assert.equal(replays, 1, dump)
    assert.doesNotMatch(dump, /stated_limit_foreign_in_window/)
  })

  it('a replay contaminated again stands rejected', async () => {
    const { dump, replays } = await rounds(() => true)
    assert.equal(replays, 1, dump)
    assert.match(dump, /stated_limit_foreign_in_window/)
  })
})
