/**
 * Step-up OTP advertised as a per-run fact, and the bootstrap-account note on the persona line. Rung 1, hermetic, `$0`:
 * the real persona resolver feeds the real prompt builder.
 *
 *   - `resolvePersonas` attests `hasStepUpFactor` only for a persona whose vault seed is usable, never the seed;
 *   - the step-up line rides the `Run facts:` tail of a session that proves only then, never a coordinating Root's, and the
 *     static head never changes with it;
 *   - the persona line forbids invented sign-ins but allows accounts the source's initialization code declares.
 */
import assert from 'node:assert/strict'
import { after, test } from 'node:test'

import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { resolvePersonas } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import type { SwarmFloorPersona } from '../src/server/engine/coding-swarm/swarm-floor.ts'
import {
  buildWorkerSystemPrompt,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { createTestExecutionSeam } from './helpers/seam-test-factory.ts'

const ORIGIN = 'https://app-a.example.test'
const SEED = 'JBSWY3DPEHPK3PXP'
const BAD_SEED = 'not a base32 secret!'
const KINDS = ['root', 'root_solo', 'child_prover'] as const
const STEP_UP_LINE =
  "Step-up OTP: kovo.mint('stepUpFactor', { persona: <id> }) returns a valid enrolled code; " +
  'decoy: true returns an invalid one.'

function login(id: string, totpSeed?: string): ResolvedPersona {
  return {
    ...{ id, handle: id, tenantRef: 'tenant-a', authKind: 'login', headerName: null },
    ...{ roleLabel: 'member', originAllowlist: [ORIGIN], secret: `session-of-${id}` },
    canaryMarkers: [],
    loginConfig: {
      ...{ loginUrl: `${ORIGIN}/login`, email: `${id}@example.test` },
      ...(totpSeed === undefined ? {} : { totpSeed }),
    } as never,
  }
}

function summariesOf(...personas: ResolvedPersona[]): SwarmFloorPersona[] {
  const seam = createTestExecutionSeam({
    storage: realRunStore(after).store,
    swarmRuntime: {
      persistSwarmLead: () => {}, // no durable run board in this harness
      personas: new Map(personas.map(p => [p.id, p])),
    },
    principals: [],
  })
  return resolvePersonas(seam).summaries
}

function render(personas: readonly SwarmFloorPersona[], kind: (typeof KINDS)[number]) {
  const rt: WorkerPromptRuntime = {
    allowedOrigins: [ORIGIN],
    personas,
    kernel: { listOracles: () => ['cross_tenant_read'] },
    telemetry: { recordCounter: () => {} },
  }
  const prompt = buildWorkerSystemPrompt(rt, `${ORIGIN}/`, kind)
  const at = prompt.indexOf('\nRun facts:\n')
  assert.ok(at > 0, 'per-run facts block present')
  return { prompt, head: prompt.slice(0, at), tail: prompt.slice(at) }
}

const enrolled = summariesOf(login('plain'), login('enrolled', SEED))
const unenrolled = summariesOf(login('plain'), login('broken', BAD_SEED))

test('resolvePersonas attests a usable enrolled factor and never exposes the seed', () => {
  const flags = (ps: readonly SwarmFloorPersona[]) =>
    Object.fromEntries(ps.filter(p => p.authenticated).map(p => [p.id, p.hasStepUpFactor]))
  assert.deepEqual(flags(enrolled), { plain: false, enrolled: true })
  assert.deepEqual(flags(unenrolled), { plain: false, broken: false })
  assert.equal(JSON.stringify([enrolled, unenrolled]).includes(SEED), false)
  assert.equal(JSON.stringify([enrolled, unenrolled]).includes(BAD_SEED), false)
})

for (const kind of KINDS) {
  test(`${kind}: the step-up line is a run fact of enrolled runs only; the static head never moves`, () => {
    const [on, off] = [render(enrolled, kind), render(unenrolled, kind)]
    assert.equal(on.head, off.head, 'byte-identical static head')
    // The mint-kind list still names the SDK kind; the head carries no recipe that advertises it.
    assert.doesNotMatch(on.head, /Step-up OTP|kovo\.mint\('stepUpFactor'/)
    assert.equal(on.tail.split('\n').includes(STEP_UP_LINE), kind !== 'root')
    assert.equal(on.tail.includes('stepUpFactor'), kind !== 'root')
    assert.equal(off.prompt.includes('Step-up OTP'), false)
    assert.equal(off.tail.includes('stepUpFactor'), false)
    assert.equal(on.prompt.includes(SEED), false)
  })

  test(`${kind}: the persona line allows bootstrap accounts and default tokens declared in /repos, never invented sign-ins`, () => {
    const line = render(unenrolled, kind)
      .tail.split('\n')
      .find(l => l.startsWith('Configured personas ('))
    assert.match(
      line ?? '',
      /never invent sign-in values; bootstrap accounts and default tokens declared in \/repos initialization code or config may be checked\): /,
    )
  })
}
