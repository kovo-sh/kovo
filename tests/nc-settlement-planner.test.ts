/**
 * NEG-CONTROLS Track A2: the unified host negative-control planner (`choreography/neg-controls.ts`) and its family
 * planners. The plan is pure and deterministic, the executor sends arms strictly in plan order (the host order the
 * kernel reads), and the secondary-FK small-int premise lives in the non-kernel int-control module (kernel parity). A
 * settlement's anonymous replay is planned only off its declared call's armed gate, and the planner's arm is the one
 * production importer of `ensureAnonControl`.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join, relative, sep } from 'node:path'
import { describe, test } from 'node:test'
import ts from 'typescript-v6'
import { isSmallIntKey } from '../src/server/kernel/support/shared-authz-bedrock.ts'
import {
  ANY_ANON_CONTROL as ANY,
  type AnonControlPlan,
} from '../src/server/verify/coding-prove/choreography/control-arm-builders.ts'
import {
  armNegControls,
  planNegControls,
  type NegControlPorts,
} from '../src/server/verify/coding-prove/choreography/neg-controls.ts'
import { planRedirectBenignTwin } from '../src/server/verify/coding-prove/prove-redirect-benign-twin.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { isSmallIntFkId, mapFkLeaves } from '../src/server/verify/coding-prove/prove-secondary-fk-leaves.ts'

function exchange(over: Partial<RecordedProveExchange> = {}): RecordedProveExchange {
  return {
    exchangeId: 'ex-probe',
    seq: 3,
    origin: 'http://127.0.0.1:4000',
    method: 'POST',
    path: '/api/tasks',
    pathAndQuery: '/api/tasks',
    query: {},
    rawRequestUrl: 'http://127.0.0.1:4000/api/tasks',
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '',
    responseJson: undefined,
    actorPersona: 'attacker',
    actorTenant: 't-b',
    actorRole: null,
    credentialFingerprint: 'fp-attacker',
    usedHandles: [],
    ...over,
  }
}

const anonReadProbe = exchange({
  method: 'GET',
  actorPersona: 'anonymous',
  actorTenant: null,
  credentialFingerprint: null,
})

type Sent = { readonly kind: string; readonly persona: string; readonly detail: string }

const OWN_UNARMED = { kind: 'unarmed', reason: 'no_after_read' } as const

/** Recording ports: each send resolves only after a macrotask, so an unawaited next arm would interleave. */
function recordingPorts(): { readonly ports: NegControlPorts; readonly log: string[] } {
  const log: string[] = []
  const slow = (entry: Sent) => async () => {
    log.push(`start:${entry.kind}`)
    await new Promise(r => setTimeout(r, 1))
    log.push(`end:${entry.kind}:${entry.detail}`)
  }
  const ports: NegControlPorts = {
    onCounter: name => log.push(`counter:${name}`),
    anonReplay: (probe, plan: AnonControlPlan) =>
      slow({ kind: 'anon', persona: probe.actorPersona, detail: plan.placement })(),
    smallIntFk: (probe, premise) =>
      slow({ kind: 'int', persona: probe.actorPersona, detail: premise.kind })(),
    ownFk: (probe, premise) =>
      slow({ kind: 'own', persona: probe.actorPersona, detail: premise.kind })(),
    smallIntPath: (probe, premise) =>
      slow({ kind: 'path', persona: probe.actorPersona, detail: premise.kind })(),
    redirectTwin: (variant, canaryOrigin) =>
      slow({ kind: 'twin', persona: variant.actorPersona, detail: canaryOrigin })(),
    hostRoleLeg: (role, send) => slow({ kind: 'role', persona: role, detail: send.kind })(),
  }
  return { ports, log }
}

describe('planNegControls', () => {
  test('tenancy canary: a minted victim anonymous read probe is its own control (no self-vetoing replay)', () => {
    const arms = planNegControls({
      family: 'tenancy_canary',
      mode: 'read',
      probe: anonReadProbe,
      victimMinted: true,
      keepSecrets: ['victim'],
    })
    assert.deepEqual(arms, [])
  })

  test('tenancy canary: a no-mint baseline still arms the anonymous replay of an anonymous read probe', () => {
    const arms = planNegControls({
      family: 'tenancy_canary',
      mode: 'read',
      probe: anonReadProbe,
      victimMinted: false,
      keepSecrets: ['baseline'],
    })
    assert.equal(arms.length, 1)
    assert.equal(arms[0]!.kind, 'anon_replay')
  })

  test('tenancy canary: delete places the control before the probe, write after it, secrets kept verbatim', () => {
    const plan = (mode: 'delete' | 'write') =>
      planNegControls({
        family: 'tenancy_canary',
        mode,
        probe: exchange(),
        victimMinted: true,
        keepSecrets: ['victim', 'mutation'],
      })
    const [del] = plan('delete')
    const [write] = plan('write')
    assert.ok(del?.kind === 'anon_replay' && write?.kind === 'anon_replay')
    assert.deepEqual(del.plan, { placement: 'before_probe', keepSecrets: ['victim', 'mutation'] })
    assert.deepEqual(write.plan, { placement: 'after_probe', keepSecrets: ['victim', 'mutation'] })
  })

  test('handle squat: the post-probe anonymous replay keeps the squat secrets', () => {
    const [arm] = planNegControls({ family: 'handle_squat', probe: exchange(), keepSecrets: ['h'] })
    assert.ok(arm?.kind === 'anon_replay')
    assert.deepEqual(arm.plan, { placement: 'after_probe', keepSecrets: ['h'] })
  })

  test('header contract: the variant anonymous replay on either side of the variant', () => {
    const variant = exchange({ exchangeId: 'ex-variant' })
    const [arm] = planNegControls({ family: 'header_contract', variant })
    assert.ok(arm?.kind === 'anon_replay')
    assert.equal(arm.probe, variant)
    assert.equal(arm.plan.placement, 'any')
  })

  test('open redirect: one frozen benign-twin arm of the variant against the minted canary origin', () => {
    const variant = exchange({ exchangeId: 'ex-variant', method: 'GET' })
    const arms = planNegControls({
      family: 'open_redirect',
      variant,
      canaryOrigin: 'https://c1.canary.test',
    })
    assert.equal(arms.length, 1)
    const [arm] = arms
    assert.ok(arm?.kind === 'redirect_benign_twin')
    assert.equal(arm.variant, variant)
    assert.equal(arm.canaryOrigin, 'https://c1.canary.test')
    assert.ok(Object.isFrozen(arm))
  })

  test('anon replay: planned under its plan only for a declared call whose gate the host arms', () => {
    const probe = exchange()
    const plan = { placement: 'after_probe', keepSecrets: ['victim'] } as const
    const armed = planNegControls({
      family: 'anon_replay',
      call: { oracle: 'cross_tenant_write', mode: 'write' },
      probe,
      plan,
    })
    assert.deepEqual(armed, [{ kind: 'anon_replay', probe, plan }])
    for (const call of [
      { oracle: 'protocol_state', mode: 'csrf_bypass' },
      { oracle: 'egress_exfil', mode: undefined },
      { oracle: 'field_scope_rls', mode: 'secret_mint' },
      { oracle: 'temporal_revocation', mode: 'same_surface_reuse' },
    ])
      assert.deepEqual(
        planNegControls({ family: 'anon_replay', call, probe, plan }),
        [],
        call.oracle,
      )
  })
})

describe('armNegControls', () => {

  test('an empty plan sends nothing and is counted, never silent', async () => {
    const { ports, log } = recordingPorts()
    await armNegControls(ports, 'tenancy_canary', [])
    assert.deepEqual(log, ['counter:coding_prove.neg_control.tenancy_canary.empty'])
  })

  test('a declined anon replay sends nothing and is counted, never silent', async () => {
    const { ports, log } = recordingPorts()
    const call = { oracle: 'auth_state_machine', mode: 'state_transition' }
    const arms = planNegControls({ family: 'anon_replay', call, probe: exchange(), plan: ANY })
    await armNegControls(ports, 'anon_replay', arms)
    assert.deepEqual(log, ['counter:coding_prove.neg_control.anon_replay.empty'])
  })
})

describe('secondary-FK small-int premise (non-kernel int-control module)', () => {
  test('isSmallIntFkId is the kernel predicate, unchanged', () => {
    for (const id of [
      '0',
      '1',
      '42',
      '999999999',
      '0042',
      '-1',
      '1.5',
      'abc',
      '',
      '12345678901234567890',
    ])
      assert.equal(isSmallIntFkId(id), isSmallIntKey(id), id)
  })

  test('mapFkLeaves rewrites only the fkLeafPath leaves and keeps every other node verbatim', () => {
    const root = { team_id: 42, title: 'x', items: [{ team_id: 42 }, { team_id: 7 }] }
    const { root: out, truncated } = mapFkLeaves(root, ['team_id'], leaf =>
      String(leaf) === '42' ? 9001 : leaf,
    )
    assert.equal(truncated, false)
    assert.deepEqual(out, { team_id: 9001, title: 'x', items: [{ team_id: 9001 }, { team_id: 7 }] })
  })
})

/** A round state carrying only the host mints the int-control blanks (`mutation` plaintext). */
const mintState = (plaintexts: readonly string[]): RoundState =>
  ({
    mints: new Map(plaintexts.map((p, i) => [`h${i}`, { kind: 'mutationCanary', plaintext: p }])),
  }) as unknown as RoundState

describe("HTTP open-redirect benign '/' twin (pure plan)", () => {
  const canary = 'https://c1.canary.test'
  const redirect = (over: Partial<RecordedProveExchange>) =>
    exchange({ method: 'GET', path: '/go', exchangeId: 'ex-variant', roleTag: 'variant', ...over })

  test('every query parameter carrying the canary host becomes "/", every other raw byte kept', () => {
    const pq = `/go?next=${encodeURIComponent(`${canary}/landing`)}&lang=en%20GB`
    const plan = planRedirectBenignTwin(redirect({ pathAndQuery: pq }), canary)
    assert.ok(plan.kind === 'send', JSON.stringify(plan))
    assert.equal(plan.request.url, 'http://127.0.0.1:4000/go?next=%2F&lang=en%20GB')
    assert.equal(plan.request.role, 'control')
    assert.equal(plan.persona, 'attacker')
  })

  test('a url-encoded form field carrying the canary is rewritten in the body', () => {
    const body = `return_to=${encodeURIComponent(canary)}&x=1`
    const plan = planRedirectBenignTwin(
      redirect({
        method: 'POST',
        pathAndQuery: '/go',
        requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
        requestBody: body,
      }),
      canary,
    )
    assert.ok(plan.kind === 'send', JSON.stringify(plan))
    assert.equal(plan.request.body, 'return_to=%2F&x=1')
  })

  test('a canary in the path, a header or no parameter at all sends no twin (fail closed)', () => {
    const inPath = planRedirectBenignTwin(
      redirect({
        pathAndQuery: `/go/${encodeURIComponent(canary)}?next=${encodeURIComponent(canary)}`,
      }),
      canary,
    )
    assert.deepEqual(inPath, { kind: 'skipped', reason: 'canary_residual' })
    const inHeader = planRedirectBenignTwin(
      redirect({
        pathAndQuery: `/go?next=${encodeURIComponent(canary)}`,
        rawRequestHeaders: { 'x-to': canary },
      }),
      canary,
    )
    assert.deepEqual(inHeader, { kind: 'skipped', reason: 'canary_residual' })
    const unplaced = planRedirectBenignTwin(redirect({ pathAndQuery: '/go?next=%2Fhome' }), canary)
    assert.deepEqual(unplaced, { kind: 'skipped', reason: 'canary_unplaced' })
    const invalid = planRedirectBenignTwin(redirect({ pathAndQuery: '/go?next=x' }), 'not a url')
    assert.deepEqual(invalid, { kind: 'skipped', reason: 'canary_origin_invalid' })
  })
})

describe('one anonymous-control path', () => {
  /** Every production `.ts` file under `dir` (recursive). */
  const sources = (dir: string): string[] =>
    readdirSync(dir, { withFileTypes: true }).flatMap(d => {
      const path = join(dir, d.name)
      if (d.isDirectory()) return d.name === 'node_modules' ? [] : sources(path)
      return d.name.endsWith('.ts') ? [path] : []
    })

  test("only the planner's anon-replay arm imports ensureAnonControl (zero bypassing call sites)", () => {
    const importers = ['src', 'worker']
      .flatMap(sources)
      .filter(path => {
        const sf = ts.createSourceFile(path, readFileSync(path, 'utf8'), ts.ScriptTarget.Latest)
        return sf.statements.some(
          st =>
            ts.isImportDeclaration(st) &&
            st.importClause?.namedBindings !== undefined &&
            ts.isNamedImports(st.importClause.namedBindings) &&
            st.importClause.namedBindings.elements.some(
              e => (e.propertyName ?? e.name).text === 'ensureAnonControl',
            ),
        )
      })
      .map(path => relative('.', path).split(sep).join('/'))
    assert.deepEqual(importers, ['src/server/verify/coding-prove/choreography/neg-controls.ts'])
  })
})
