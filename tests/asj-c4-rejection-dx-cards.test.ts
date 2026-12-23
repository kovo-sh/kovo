/**
 * ASJ-C4 Rung-1 guard (<5s, `$0`, no network): the compact tag-free rejection DX a worker reads verbatim in the
 * `kovo-run --prove` verdict:
 *   1. the `protocol_state` witness lines (`Fix first`, `Cited arms`, sibling oracles) teach pure SDK v2: slots named
 *      only by `kovo.bind` / `kovo.diff` keys, never a `role:'<tag>'` ritual;
 *   2. every `/kovo-sdk/examples/*.ts` sends through a `KovoUser` jar (zero `kovo.http(persona, ..)` calls) and only a
 *      `kovo.browser.visit` navigation names a slot in its options (AST, never text search).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import ts from 'typescript-v6'
import { KOVO_SDK_DOCS } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import {
  armGapLines,
  citedArmsOf,
  custodyGapFacts,
} from '../src/server/verify/coding-prove/prove-protocol-state-witness.ts'
import { PROTOCOL_STATE_CONTRACTS } from '../src/server/verify/coding-prove/prove-protocol-state-contracts.ts'
import { shapeStepUp } from '../src/server/verify/coding-prove/prove-protocol-step-up-settlement.ts'
import { roleSlotArmOf } from '../src/server/verify/coding-prove/prove-rejection-browser-checklist.ts'
import {
  type RecordedProveExchange,
  type RejectedRoundResult,
  rejectedProofOutcome,
} from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import type { StepUpSettlementParams } from '../src/server/verify/coding-prove/prove-protocol-step-up-settlement.ts'

const ROLE_TAG = /\brole\s*:\s*['"]/

/** A host-recorded exchange carrying only the fields the witness lines read. */
const exchange = (roleTag: string, method: string, path: string): RecordedProveExchange =>
  ({ roleTag, method, path }) as unknown as RecordedProveExchange

describe('ASJ-C4 rejection witness and guidance lines: tag-free SDK v2', () => {
  it('protocol_state Fix first lines name each missing slot by the statement that fills it', () => {
    const lines = armGapLines('csrf_bypass', [
      { gap: 'role_arm_missing', role: 'control' },
      { gap: 'role_arm_missing', role: 'unauthControl' },
      { gap: 'mint_missing', kinds: ['mutationCanary'] },
    ])
    assert.deepEqual(lines, [
      'missing kovo.diff({ control: () => user.fetch(url, init), ... }); ' +
        'kovo.bind({ unauthControl: await user.fetch(url, init) })',
      "each `probe` slot request body must carry its own kovo.mint('mutationCanary') handle " +
        "(const c = kovo.mint('mutationCanary'); json: { FIELD: c })",
    ])
    for (const line of lines) assert.doesNotMatch(line, ROLE_TAG, line)
  })

  it('Cited arms name each bound slot, method and redacted path (no role tag)', () => {
    assert.equal(
      citedArmsOf([
        exchange('control', 'post', '/api/a'),
        exchange('probe', 'post', '/api/b'),
        exchange('probe', 'post', '/api/b'),
        undefined,
      ]),
      'Cited arms: control POST /api/a; probe POST /api/b. ',
    )
  })
})

/** `kovo.http(..)` calls and every call passing an object literal with a `role` key, outside `kovo.browser.visit`. */
function legacySites(script: string): string[] {
  const sf = ts.createSourceFile('ex.ts', script, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const sites: string[] = []
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const callee = node.expression.getText(sf)
      const roleArg = node.arguments.some(
        a =>
          ts.isObjectLiteralExpression(a) &&
          a.properties.some(p => p.name !== undefined && p.name.getText(sf) === 'role'),
      )
      if (callee === 'kovo.http' || (roleArg && callee !== 'kovo.browser.visit'))
        sites.push(node.getText(sf))
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return sites
}

describe('ASJ-C4 /kovo-sdk/examples: KovoUser jars only', () => {
  const examples = Object.entries(KOVO_SDK_DOCS).filter(
    ([name]) => name.startsWith('examples/') && name.endsWith('.ts'),
  )

  it('every example sends through user.fetch, never kovo.http or a request role tag', () => {
    assert.ok(examples.length > 0)
    for (const [name, render] of examples) assert.deepEqual(legacySites(render()), [], name)
    assert.equal(legacySites("await kovo.http('anonymous', '/x')").length, 1)
    assert.equal(legacySites("await owner.fetch('/x', { role: 'probe' })").length, 1)
  })

  it('the index teaches slot names, not role tags', () => {
    const index = KOVO_SDK_DOCS['examples/index.md']!()
    assert.ok(index.includes('keep the slot names and `kovo.mint` calls'), index)
    assert.doesNotMatch(index, /role tags/)
  })
})

describe('ASJ sign-off fix 4: rejection-DX and example bugs', () => {
  const emptyRound = { exchanges: [] } as unknown as RoundState

  it('sibling protocol_state oracles name the registry key and never list the round oracle itself', () => {
    const aliased = [...PROTOCOL_STATE_CONTRACTS].filter(([name, c]) => name !== c.mode)
    assert.ok(aliased.length > 0, 'a sub-oracle whose registry mode name differs from its key')
    for (const [oracle, contract] of aliased) {
      const facts = custodyGapFacts(oracle as Parameters<typeof custodyGapFacts>[0], emptyRound)
      assert.ok(!facts.includes(`${oracle} needs`), facts)
      assert.ok(!facts.includes(`${contract.mode} needs`), facts)
      for (const [sibling] of PROTOCOL_STATE_CONTRACTS)
        if (sibling !== oracle)
          assert.ok(facts.includes(`${sibling} needs`), `${oracle}: ${sibling}`)
    }
  })

  it('a multi-exchange slot is filled by array kovo.bind syntax, never a bare exchange', () => {
    assert.equal(
      roleSlotArmOf('parallel'),
      'kovo.bind({ parallel: await kovo.sync([() => user.fetch(url, init), () => user.fetch(url, init)]) })',
    )
    assert.equal(
      roleSlotArmOf('serial'),
      'kovo.bind({ serial: [await user.fetch(url, init), await user.fetch(url, init)] })',
    )
    assert.equal(
      roleSlotArmOf('controls'),
      'kovo.bind({ controls: [await user.fetch(url, init), await user.fetch(url, init)] })',
    )
    assert.equal(
      roleSlotArmOf('wrongFactor'),
      'kovo.bind({ wrongFactor: await user.fetch(url, init) })',
    )
  })

  it('an in-script kovo.bind({ params }) settlement param is not flagged missing', () => {
    const paramGaps = (boundParams: readonly string[]) =>
      rejectedProofOutcome({
        round: 1,
        round1: {
          exchanges: [],
          mintKinds: [],
          browserRoleTags: [],
          boundParams,
          console: [],
          scrub: t => t,
        },
        input: { oracle: 'cross_tenant_write', mode: 'secondary_fk_write', script: '' },
        result: {
          reasonCode: 'missing_fk_leaf_path',
          failedStage: 'host',
        } as unknown as RejectedRoundResult,
        evidence: { kind: 'unbound', reason: 'test_no_fact_log' },
        notes: new Map(),
        onCounter: undefined,
        detail: [],
      }).rejectionFacts?.contractGaps.filter(g => g.slot === 'param')
    assert.deepEqual(paramGaps([]), [{ slot: 'param', name: 'fkLeafPath' }])
    assert.deepEqual(paramGaps(['fkLeafPath']), [])
  })

  it('the a07 step-up example binds an effect the step_up_bypass shaper accepts', () => {
    const script = KOVO_SDK_DOCS['examples/a07-step-up-bypass.ts']!()
    const effect = /effect: '([a-z_]+)'/.exec(script)?.[1]
    assert.ok(effect, script)
    const params = {
      effect,
      malformed: (_gap: unknown, why: string) => {
        throw new Error(why)
      },
    } as unknown as StepUpSettlementParams
    const core = { evidence: { kind: 'unbound' } } as unknown as ProveHostCore
    assert.equal(shapeStepUp(core, emptyRound, params), null)
    assert.throws(
      () => shapeStepUp(core, emptyRound, { ...params, effect: 'payout_created' }),
      /expected one of/,
    )
  })
})
