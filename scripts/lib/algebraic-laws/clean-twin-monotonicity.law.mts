/**
 * Law: on an app that enforces its access rules, no wire form of its traffic is ever confirmed (0.0% false positives).
 *
 * A case is a script of requests against the enforcing reference app. Each part is one step rendered through its own wire
 * encoding (benign envelope, soft 200, 3xx, masked tokens, Flight, GraphQL or tRPC batch), retried or not, with noise
 * headers. The whole transcript is bound onto the most convicting arms and judged by the real kernel.
 */
import {
  bindKernelCases,
  evaluateKernelCase,
  renderWire,
  WIRE_ENCODINGS,
  type WireExchange,
} from '../../../tests/helpers/quirk-kit/wire-encoders.ts'
import {
  createCleanWorld,
  PERSONA_IDS,
  type CleanWorld,
  type Flaw,
} from '../../../tests/sim/clean-world-reference-app.ts'
import type { Rng } from '../seeded-rng.mts'
import { holds, violated, type AlgebraicLaw, type LawCase } from './law.mts'

interface World {
  readonly app: CleanWorld
  readonly project: string
}
type Step = (w: World) => void

const VICTIM_TEAM = ['alice', 'victor'] as const
const OUTSIDERS = ['mallory', 'mia'] as const
const READS = ['/me', '/api/workspace/overview'] as const

/** One request script per name; `who` / `path` are fixed at draw time, so dropping a step never re-draws another. */
function drawStep(rng: Rng): { readonly name: string; readonly run: Step } {
  const [outsider, insider, any] = [
    rng.pick(OUTSIDERS),
    rng.pick(VICTIM_TEAM),
    rng.pick(PERSONA_IDS),
  ]
  const path = rng.pick(READS)
  const steps: Readonly<Record<string, Step>> = {
    foreign_read: w => {
      w.app.call(outsider, 'GET', `/api/projects/${w.project}`)
      w.app.call(null, 'POST', '/api/projects', { body: { teamId: 'team_v1', name: 'Draft' } })
      w.app.call(null, 'GET', `/api/projects/${w.project}`)
    },
    own_read: w => void w.app.call(insider, 'GET', `/api/projects/${w.project}`),
    share: w => {
      const body = { tenant: 'org-a' }
      w.app.call('alice', 'POST', `/api/projects/${w.project}/share`, { body })
    },
    unshare: w => void w.app.call('alice', 'DELETE', `/api/projects/${w.project}/share/org-a`),
    publish: w => {
      const body = { visibility: 'public' }
      w.app.call(insider, 'PATCH', `/api/projects/${w.project}`, { body })
    },
    logout: w => {
      const token = w.app.current.get(any)!.access
      w.app.call(any, 'GET', path)
      w.app.call(null, 'GET', path)
      w.app.call(any, 'GET', '/api/account/security')
      w.app.call(any, 'POST', '/api/auth/logout')
      w.app.call(any, 'GET', '/api/account/security', { token })
      w.app.call(any, 'GET', path, { token })
    },
    step_up: w => {
      w.app.call(any, 'POST', '/api/account/mfa/disable', { factor: 'invalid' })
      w.app.call(null, 'POST', '/api/account/mfa/disable')
      w.app.call(any, 'GET', '/api/account/security')
      w.app.call(any, 'POST', '/api/account/mfa/disable', { factor: 'omitted' })
      w.app.call(any, 'GET', '/api/account/security')
    },
  }
  const name = rng.pick(Object.keys(steps))
  return { name, run: steps[name]! }
}

const NOISE_HEADERS = [
  ['x-request-id', 'law-9f'],
  ['Cache-Control', 'no-store'],
  ['Vary', 'Accept, Cookie'],
  ['x-served-by', 'edge-3'],
] as const

function withHeaders(w: WireExchange, noise: readonly (readonly [string, string])[]): WireExchange {
  return { ...w, responseHeaders: { ...w.responseHeaders, ...Object.fromEntries(noise) } }
}

function drawFrom(flaws: ReadonlySet<Flaw>, rng: Rng): LawCase {
  const worldSeed = rng.int(0, 0xffff_ffff)
  const parts = Array.from({ length: rng.int(4, 10) }, () => {
    const step = drawStep(rng)
    const [enc, retries, noise] = [
      rng.pick(WIRE_ENCODINGS),
      rng.bool(0.25) ? 2 : 1,
      rng.subset(NOISE_HEADERS),
    ]
    const label = `${step.name}@${enc}${retries > 1 ? ' retried' : ''}`
    return { ...step, enc, retries, noise, label }
  })
  return {
    base: `enforcing reference app ${worldSeed.toString(16)}`,
    parts: parts.map(p => p.label),
    judge: kept => {
      const app = createCleanWorld(worldSeed, flaws)
      const secretNote = app.canary()
      const body = { teamId: 'team_v1', name: 'Roadmap', secretNote }
      const mint = { value: secretNote, persona: 'alice' as const }
      const created = app.call('alice', 'POST', '/api/projects', { body, mint })
      const { project } = created.responseJson as { project: { id: string } }
      const world: World = { app, project: project.id }
      const secrets = [secretNote]
      const wire: WireExchange[] = [renderWire(created, 'plain', secrets)]
      for (const p of kept.map(i => parts[i]!)) {
        for (let n = 0; n < p.retries; n += 1) p.run(world)
        for (const ex of app.exchanges.slice(wire.length))
          wire.push(withHeaders(renderWire(ex, p.enc, secrets), p.noise))
      }
      const cases = bindKernelCases(app, wire)
      for (const c of cases)
        if (evaluateKernelCase(c).confirmed)
          return violated(`${c.oracle}_confirmed`, `arms [${c.arms.join(', ')}] on the clean app`)
      return holds(...cases.map(c => c.oracle))
    },
  }
}

export const law: AlgebraicLaw = {
  id: 'clean-twin-monotonicity',
  statement: 'no encoding, redirect, retry or header noise of an enforcing app is ever confirmed',
  strata: ['tenancy_canary', 'step_up_bypass', 'temporal_revocation'],
  draw: drawFrom.bind(null, new Set()),
  // The app itself drops the session check, so its anonymous reads are true positives.
  brokenSeam: drawFrom.bind(null, new Set<Flaw>(['anonymous_read'])),
}
