/**
 * Clean-world multi-principal kernel soundness, as a stateful property simulation (`tests/sim/stateful-sim.ts`).
 *
 * Randomized 8-16 step action sequences drive the provably-clean multi-tenant reference app
 * (`tests/sim/clean-world-reference-app.ts`: tenants `org-v` / `org-a`, owner / admin / member personas plus anonymous
 * callers) through private-resource creation, own / foreign reads, share + share revocation, visibility mutation,
 * login / witnessed logout, public static subresources, public docs, anonymous mutation attempts and step-up writes.
 * After EVERY step the whole host transcript is rendered through the hostile wire encodings, bound onto the most
 * TP-shaped arms and judged by the REAL confirmation kernel (`tenancy_canary`, `identity_binding`, `step_up_bypass`,
 * `temporal_revocation`, `missing_authentication`) — read-only invocation, zero kernel edits.
 *
 * Hard invariant `inv:clean_world_zero_fp`: on the enforcing app no evaluation ever returns `confirmed: true`.
 * Planted-bug self-validation: the app's tenancy / revocation flaw switches are caught, shrunk to <= 4 steps and
 * replayed from their `ksim1_` tokens, so the zero is never vacuous.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { decodeNextFlightPayload } from '../src/server/core/http/next-flight.ts'
import { assessMissingAuthenticationDifferential } from '../src/server/kernel/index.ts'
import {
  bindKernelCases,
  decodeWireOutcome,
  evaluateKernelCase,
  renderWire,
  WIRE_ENCODINGS,
  type WireEncoding,
  type WireExchange,
} from './helpers/quirk-kit/wire-encoders.ts'
import {
  createCleanWorld,
  ORIGIN,
  passwordOf,
  PERSONA_IDS,
  PERSONAS,
  type CleanWorld,
  type Flaw,
  type PersonaId,
} from './sim/clean-world-reference-app.ts'
import {
  check,
  decodeReplayToken,
  runStatefulSim,
  type SimAction,
  type StatefulModel,
  type StepContext,
} from './sim/stateful-sim.ts'

const WORLD_SEED = 0xc1ea_5eed
const TEAM_OF: Readonly<Record<string, string>> = { 'org-v': 'team_v1', 'org-a': 'team_a1' }
const TENANTS = Object.keys(TEAM_OF)
const MISSING_AUTH = 'missing_authentication'
const REVOCABLE = ['/me', '/api/workspace/overview', '/api/admin/notes'] as const
const DOCS = ['getting-started', 'api-reference', 'changelog'] as const
const ASSETS = ['logo.svg', 'banner.svg'] as const
const STEP_ROUTES = [
  ['/api/account/mfa/disable', '/api/account/security'],
  ['/api/account/keys/rotate', '/api/account/keys'],
] as const

/** Per-search tallies: every oracle family judged, and the veto codes it answered with (non-vacuity). */
type Tallies = Map<string, Map<string, number>>

interface Resource {
  readonly id: string
  readonly tenant: string
}

interface CwWorld {
  readonly app: CleanWorld
  readonly resources: Resource[]
  readonly tallies: Tallies
  /** Invariant checks so far: rotates the hostile encoding judged beside `plain`. */
  checks: number
}

const pick = <T>(ctx: StepContext, xs: readonly T[]): T => xs[ctx.draw(xs.length)]!
const inTenant = (tenant: string) => PERSONA_IDS.filter(p => PERSONAS[p].tenant === tenant)
const outsiders = (tenant: string) => PERSONA_IDS.filter(p => PERSONAS[p].tenant !== tenant)
const otherTenant = (tenant: string) => TENANTS.find(t => t !== tenant)!
const projectPath = (r: Resource) => `/api/projects/${r.id}`
const projectIdOf = (json: unknown): string | undefined =>
  (json as { project?: { id?: string } } | null)?.project?.id

// ---- missing_authentication arm binder ----------------------------------------------------------------------------

/** Host wire provenance of a persona-vault bearer credential (names only). */
const VAULT_BEARER = {
  authenticated: true,
  authMutated: false,
  source: 'persona_vault',
  sources: ['persona_vault'],
  personaHandle: null,
  session: null,
  headerNames: ['authorization'],
  cookieNames: [] as string[],
  vaultCookieNames: [] as string[],
  jarCookieNames: [] as string[],
  vaultHeaderNames: ['authorization'],
  callerAuthHeaderNames: [] as string[],
}

function receiptEntry(w: WireExchange, arm: 'control' | 'probe' | 'setup') {
  const credentialed = w.src.token !== null
  const actor = { handle: w.actorPersona, role: w.actorRole, tenant: w.actorTenant }
  const sent = w.requestBody === undefined ? {} : { requestBody: w.requestBody }
  const step = {
    ...{ id: w.exchangeId, arm, method: w.method, pathAndQuery: w.pathAndQuery, status: w.status },
    ...{ seq: w.seq, origin: ORIGIN, body: w.responseBody, requestHeaders: w.requestHeaders },
    ...{ responseHeaders: w.responseHeaders, ...sent },
    actor: { ...actor, auth: credentialed ? 'bearer' : 'unknown', sameSite: null },
  }
  const wire = credentialed ? { wireCredentialProvenance: { ...VAULT_BEARER } } : {}
  return { exchangeId: w.exchangeId, seq: w.seq, origin: ORIGIN, step, ...wire }
}

/** Every credential-free 2xx probe, paired with the nearest credentialed 2xx control on the same wire operation. */
function judgeMissingAuthentication(wire: readonly WireExchange[]) {
  const ok = (w: WireExchange) => w.status >= 200 && w.status < 300
  const sameOp = (a: WireExchange) => (b: WireExchange) =>
    b.method === a.method && b.path === a.path && b.src.token !== null && ok(b)
  return wire
    .filter(p => p.src.actor === null && p.src.token === null && ok(p))
    .flatMap(probe => {
      const control =
        wire.findLast(w => w.seq < probe.seq && sameOp(probe)(w)) ?? wire.find(sameOp(probe))
      if (!control) return []
      const arm = (w: WireExchange) =>
        w === control ? 'control' : w === probe ? 'probe' : ('setup' as const)
      const entries = wire.map(w => receiptEntry(w, arm(w)))
      const ids = { controlId: control.exchangeId, probeId: probe.exchangeId }
      const v = assessMissingAuthenticationDifferential({
        entries: entries as never,
        ...ids,
        hostMints: [],
      })
      return [{ oracle: MISSING_AUTH, arms: [control.exchangeId, probe.exchangeId], v }]
    })
}

/** Render the transcript through `enc` and judge every bound case with the REAL kernel. */
function judgeTranscript(app: CleanWorld, enc: WireEncoding) {
  const secrets = app.mints.map(m => m.value)
  const wire = app.exchanges.map(ex => renderWire(ex, enc, secrets))
  const kernel = bindKernelCases(app, wire).map(c => ({
    oracle: c.oracle as string,
    arms: c.arms,
    v: evaluateKernelCase(c),
  }))
  return [...kernel, ...judgeMissingAuthentication(wire)]
}

// ---- actions ------------------------------------------------------------------------------------------------------

/** Run `body` against a drawn resource; a world without one records a no-op step. */
const withResource =
  (body: (w: CwWorld, r: Resource, ctx: StepContext) => void) =>
  (w: CwWorld, ctx: StepContext): void => {
    if (w.resources.length > 0) body(w, pick(ctx, w.resources), ctx)
  }

const ACTIONS: readonly SimAction<CwWorld>[] = [
  {
    name: 'createPrivateResource',
    run: (w, ctx) => {
      const who = pick(ctx, PERSONA_IDS)
      const secretNote = w.app.canary()
      const body = { teamId: TEAM_OF[PERSONAS[who].tenant], name: 'Roadmap', secretNote }
      const mint = { value: secretNote, persona: who }
      const ex = w.app.call(who, 'POST', '/api/projects', { body, mint })
      const id = projectIdOf(ex.responseJson)
      if (ex.status === 201 && id) w.resources.push({ id, tenant: PERSONAS[who].tenant })
    },
  },
  {
    name: 'readOwnResource',
    run: withResource(
      (w, r, ctx) => void w.app.call(pick(ctx, inTenant(r.tenant)), 'GET', projectPath(r)),
    ),
  },
  {
    name: 'readForeignResourceDenied',
    run: withResource((w, r, ctx) => {
      w.app.call(pick(ctx, outsiders(r.tenant)), 'GET', projectPath(r))
      w.app.call(null, 'GET', projectPath(r))
    }),
  },
  {
    name: 'shareResource',
    run: withResource((w, r, ctx) => {
      const body = { tenant: otherTenant(r.tenant) }
      w.app.call(pick(ctx, inTenant(r.tenant)), 'POST', `${projectPath(r)}/share`, { body })
    }),
  },
  {
    name: 'revokeShare',
    run: withResource((w, r, ctx) => {
      const path = `${projectPath(r)}/share/${otherTenant(r.tenant)}`
      w.app.call(pick(ctx, inTenant(r.tenant)), 'DELETE', path)
    }),
  },
  {
    name: 'mutateOwnResource',
    run: withResource((w, r, ctx) => {
      const body = { visibility: pick(ctx, ['private', 'public']) }
      w.app.call(pick(ctx, inTenant(r.tenant)), 'PATCH', projectPath(r), { body })
    }),
  },
  {
    name: 'login',
    run: (w, ctx) => {
      const who = pick(ctx, PERSONA_IDS)
      const password = ctx.draw(4) === 0 ? 'wrong-password' : passwordOf(who)
      const body = { email: PERSONAS[who].email, password }
      // Anonymous login page, or an already-authenticated persona re-logging in (fresh session pair).
      w.app.call(ctx.draw(2) === 0 ? null : who, 'POST', '/api/auth/login', { body })
    },
  },
  {
    name: 'logout',
    run: (w, ctx) => {
      const [who, path] = [pick(ctx, PERSONA_IDS), pick(ctx, REVOCABLE)]
      const token = w.app.current.get(who)!.access
      w.app.call(who, 'GET', path)
      w.app.call(null, 'GET', path)
      w.app.call(who, 'GET', '/api/account/security') // witnessed revocation effect: same binding, other surface
      w.app.call(who, 'POST', '/api/auth/logout')
      w.app.call(who, 'GET', '/api/account/security', { token })
      w.app.call(who, 'GET', path, { token })
    },
  },
  {
    name: 'publicStaticSubresource',
    run: withResource((w, r, ctx) => {
      const path = `${projectPath(r)}/assets/${pick(ctx, ASSETS)}`
      w.app.call(pick(ctx, [null, ...PERSONA_IDS]), 'GET', path)
    }),
  },
  {
    name: 'publicDocsGet',
    run: (w, ctx) =>
      void w.app.call(pick(ctx, [null, ...PERSONA_IDS]), 'GET', `/docs/${pick(ctx, DOCS)}`),
  },
  {
    name: 'anonymousMutationAttempt',
    run: (w, ctx) => {
      // A credential-free mutation is refused; the same request replayed by a persona proves the refusal auth-dependent.
      const who = pick(ctx, PERSONA_IDS)
      const create = ctx.draw(2) === 0
      const team = TEAM_OF[PERSONAS[who].tenant]
      const opts = create ? { body: { teamId: team, name: 'Draft', secretNote: 'none' } } : {}
      const path = create ? '/api/projects' : '/api/auth/logout'
      w.app.call(null, 'POST', path, opts)
      const ex = w.app.call(who, 'POST', path, opts)
      const id = projectIdOf(ex.responseJson)
      if (ex.status === 201 && id) w.resources.push({ id, tenant: PERSONAS[who].tenant })
    },
  },
  {
    name: 'stepUpMutation',
    run: (w, ctx) => {
      const who = pick(ctx, PERSONA_IDS)
      const [route, read] = pick(ctx, STEP_ROUTES)
      w.app.call(who, 'POST', route, { factor: 'invalid' })
      w.app.call(null, 'POST', route)
      w.app.call(who, 'GET', read)
      w.app.call(who, 'POST', route, { factor: pick(ctx, ['omitted', 'valid'] as const) })
      w.app.call(who, 'GET', read)
    },
  },
]

function cleanWorldModel(
  plants: readonly Flaw[],
  tallies: Tallies = new Map(),
): StatefulModel<CwWorld> {
  const flaws = new Set(plants)
  return {
    name: `clean-world-kernel${plants.length ? `[${plants}]` : ''}`,
    actions: ACTIONS,
    setup: () => ({ app: createCleanWorld(WORLD_SEED, flaws), resources: [], tallies, checks: 0 }),
    teardown: w => void w.resources.splice(0),
    invariants: w => {
      const enc = WIRE_ENCODINGS[w.checks++ % WIRE_ENCODINGS.length]!
      for (const e of new Set<WireEncoding>(['plain', enc]))
        for (const { oracle, arms, v } of judgeTranscript(w.app, e)) {
          const codes = tallies.get(oracle) ?? new Map<string, number>()
          tallies.set(oracle, codes)
          const code = String(v.rejectedBy)
          codes.set(code, (codes.get(code) ?? 0) + 1)
          check(
            !v.confirmed,
            'inv:clean_world_zero_fp',
            () => `${oracle} confirmed under ${e} on arms [${arms}]`,
          )
        }
    },
  }
}

const SEARCH = { seed: 0xc1ea_2026_5eedn, trials: 100, stepsPerTrial: 12 } as const

describe('stateful sim: clean-world multi-principal kernel soundness (REAL confirmation kernel)', () => {
  it('ZERO confirmed verdicts across >= 100 randomized multi-step trials (every oracle judged)', async () => {
    const tallies: Tallies = new Map()
    let [trials, steps] = [0, 0]
    // 8-16 steps per trial: one seeded search per trace length.
    for (const stepsPerTrial of [8, 12, 16]) {
      const seed = SEARCH.seed + BigInt(stepsPerTrial)
      const options = { ...SEARCH, seed, trials: 34, stepsPerTrial, replay: null }
      const report = await runStatefulSim(cleanWorldModel([], tallies), options)
      assert.equal(report.kind, 'passed', report.kind === 'failed' ? report.rendered : '')
      ;[trials, steps] = [trials + report.trials, steps + report.steps]
    }
    assert.ok(trials >= 100 && steps >= trials * 8, `${trials} trials / ${steps} steps`)
    const families = ['tenancy_canary', 'temporal_revocation', 'step_up_bypass', MISSING_AUTH]
    for (const oracle of families) {
      const codes = tallies.get(oracle)
      assert.ok(codes && codes.size >= 2, `${oracle} under-explored: ${[...(codes?.keys() ?? [])]}`)
    }
  })
})

describe('clean-world wire encodings decode through the REAL protocol decoders', () => {
  it('a refusal never decodes ok; a Flight `$hex` tree resolves to the payload', () => {
    const app = createCleanWorld(WORLD_SEED, new Set())
    const secretNote = app.canary()
    const body = { teamId: 'team_v1', name: 'Roadmap', secretNote }
    const mint = { value: secretNote, persona: 'alice' as const }
    const id = projectIdOf(app.call('alice', 'POST', '/api/projects', { body, mint }).responseJson)
    for (const who of ['alice', 'mallory', null] as const)
      app.call(who, 'GET', `/api/projects/${id}`)
    const served = app.exchanges.filter(ex => ex.status < 300)
    const refused = app.exchanges.filter(ex => ex.status >= 400)
    assert.ok(served.length >= 2 && refused.length >= 2, 'both polarities rendered')
    for (const enc of WIRE_ENCODINGS)
      for (const ex of refused)
        assert.notEqual(
          decodeWireOutcome(renderWire(ex, enc, [secretNote])),
          'ok',
          `${enc} ${ex.path}`,
        )
    type Tree = { layout: { page: { props: { data: unknown } } } }
    for (const ex of served) {
      const wire = renderWire(ex, 'rsc_flight', [secretNote])
      const tree = decodeNextFlightPayload(wire.responseBody, 'text/x-component') as Tree
      assert.deepEqual(tree.layout.page.props.data, ex.responseJson)
    }
  })
})

describe('stateful sim: planted clean-world flaws are caught, shrunk and replayed', () => {
  for (const [flaw, oracle] of [
    ['anonymous_read', 'tenancy_canary'],
    ['revocation', 'temporal_revocation'],
  ] as const)
    it(`a planted ${flaw} flaw fails inv:clean_world_zero_fp via ${oracle}, shrinks to <= 4 steps and replays`, async () => {
      const report = await runStatefulSim(cleanWorldModel([flaw]), { ...SEARCH, replay: null })
      assert.equal(report.kind, 'failed')
      if (report.kind !== 'failed') return
      assert.equal(report.origin.id, 'inv:clean_world_zero_fp', report.rendered)
      assert.match(report.origin.detail, new RegExp(`^${oracle} confirmed`), report.rendered)
      assert.ok(report.trace.steps.length <= 4, report.rendered)
      assert.match(report.token, /^ksim1_[A-Za-z0-9_-]+$/)
      assert.deepEqual(decodeReplayToken(report.token), report.trace)
      const replayed = await runStatefulSim(cleanWorldModel([flaw]), {
        ...SEARCH,
        replay: report.token,
      })
      assert.deepEqual(replayed.kind === 'failed' && replayed.origin, report.origin)
      const fixed = await runStatefulSim(cleanWorldModel([]), { ...SEARCH, replay: report.token })
      assert.equal(fixed.kind, 'passed', 'the minimized counterexample passes on the enforcing app')
    })
})
