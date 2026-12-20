/**
 * ASJ-C4 Rung-1 guard (<5s, `$0`, no network): the compact tag-free rejection DX a worker reads verbatim in the
 * `kovo-run --prove` verdict (a family's first hit auto-includes its `/kovo-sdk/errors/<kind>.md` card):
 *   1. the `role_premise_gap`, `protocol_custody_gap` and `object_binding_gap` cards render byte-for-byte as pinned
 *      (verbatim snapshots: a structural pin, never a token ceiling);
 *   2. the cards, the `protocol_state` witness lines (`Fix first`, `Cited arms`, sibling oracles) and the `fix:`
 *      guidance teach pure SDK v2: `kovo.users` / `kovo.user(id)` jars, `user.fetch`, slots named only by `kovo.bind` /
 *      `kovo.diff` keys, never a `role:'<tag>'` ritual or a `kovo.users.all.find(..)` lookup;
 *   3. every `/kovo-sdk/examples/*.ts` sends through a `KovoUser` jar (zero `kovo.http(persona, ..)` calls) and only a
 *      `kovo.browser.visit` navigation names a slot in its options (AST, never text search).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import ts from 'typescript-v6'
import { KOVO_SDK_DOCS } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { KOVO_SDK_ERROR_DOCS } from '../src/server/verify/coding-prove/kovo-sdk-error-cards/index.ts'
import { rejectGuidanceOf } from '../src/server/verify/coding-prove/prove-reject-guidance.ts'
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

const SNAPSHOTS: Readonly<Record<string, readonly string[]>> = {
  role_premise_gap: [
    '# role_premise_gap',
    '- `probeMethod`: probe method',
    '- `probePath`: probe path template',
    '- `probePersona`: probe persona id',
    '- `denialWitnessCount`: host-ledger denials of the probe role',
    '- `unresolved`: first unsettled premise check',
    '- `writeDenialWitnesses`: write-side denials',
    '- `writeDenialRoutes`: denied `METHOD <path>` routes',
    '- `autoGuardUnresolved`: why no repo route guard auto-bound',
    '- `peerPivot`: equal-rank peers + the route they settle',
    '`kovo-run --prove intra_tenant_rbac --mode bfla | mint mutationCanary | roles privilegedControl probe ? beforeRead afterRead | +anon denied control`',
    '```ts',
    "// kovo-run --prove intra_tenant_rbac --mode bfla <<'EOF' ... EOF",
    "const admin = kovo.users.admin, probe = kovo.user('<probePersona>')",
    "if (!admin) throw new Error('needs a higher-ranked user')",
    "const list = '/fixture-a/flags', url = `${list}/7`",
    "const w = () => ({ method: 'PATCH', json: { label: kovo.mint('mutationCanary') } })",
    'await admin.fetch(list) // 200, lists id 7',
    'await probe.fetch(list) // 403: the role premise on the wire',
    "await probe.fetch('/fixture-a/me') // 200: session alive after the denial",
    'kovo.bind({ privilegedControl: await admin.fetch(url, w()) })',
    'await kovo.diff({ observe: () => admin.fetch(url), probe: () => probe.fetch(url, w()) })',
    '```',
    '',
  ],
  protocol_custody_gap: [
    '# protocol_custody_gap',
    '- `subOracle`: the `protocol_state` sub-oracle',
    '- `subGap`: `gap`: sub-oracle, missing slot arm, mint, param, token custody, arm target / order or credential',
    '`kovo-run --prove protocol_state --mode csrf_bypass | mint mutationCanary | roles control unauthControl > beforeRead > probe > afterRead | +anon denied control`',
    '```ts',
    'const { owner } = kovo.users',
    "if (!owner) throw new Error('needs an owner')",
    "const url = '/fixture-a/profile', name = kovo.mint('mutationCanary')",
    '// Zero slot tags: the host sends the anonymous unauthControl (a replay of the control) after the round.',
    'await kovo.diff({',
    "  control: () => owner.fetch(url, { method: 'POST', form: { name: 'ctl-name' } }),",
    '  observe: () => owner.fetch(url),',
    "  probe: () => owner.fetch(url, { method: 'POST', form: { name }, csrf: 'omit', headers: { origin: kovo.mint.origin() } }),",
    '})',
    '```',
    '',
  ],
  object_binding_gap: [
    '# object_binding_gap',
    '- `skippedOwnerResponseStep`: unused owner step',
    '- `anchorRootIds`: `key:shape:kind`',
    '- `locationStaticTail`: `Location` tail',
    '- `candidateIds`: shown',
    '- `observedIds`: sent',
    '`kovo-run --prove cross_tenant_write --mode write | mint victimCanary mutationCanary | roles victimSetup > beforeRead > probe > afterRead ? attackerBaseline control | +anon denied control`',
    '```ts',
    'const { owner, outsider } = kovo.users',
    "if (!owner || !outsider) throw new Error('2 orgs')",
    "const list = '/fixture-a/items', patch = { method: 'PATCH', json: { n: kovo.mint('mutationCanary') } }",
    'await owner.fetch(list) // Pattern A: L0 -> victimSetup -> L1',
    "const res = await owner.fetch(list, { method: 'POST', json: { n: kovo.mint('victimCanary') } })",
    'kovo.bind({ victimSetup: res })',
    'await owner.fetch(list)',
    'await outsider.fetch(`${list}/999999`, patch) // unissued int: refused',
    "const loc = res.headers.get('location'), url = loc ?? `${list}?id=${(await res.json()).id}`",
    'if (!loc) { // Pattern B, query slot: own-row baseline, third outsider denied',
    "  const own = await (await outsider.fetch(list, { method: 'POST', json: {} })).json()",
    '  kovo.bind({ attackerBaseline: await outsider.fetch(`${list}?id=${own.id}`) })',
    "  await kovo.user('<thirdOutsider>').fetch(url)",
    '}',
    'await kovo.diff({ observe: () => owner.fetch(url), probe: () => outsider.fetch(url, patch) })',
    '```',
    '',
  ],
}

/** A `role:'<tag>'` / `role: '<tag>'` ritual anywhere in rendered guidance text. */
const ROLE_TAG = /\brole\s*:\s*['"]/

describe('ASJ-C4 error cards: verbatim, compact, tag-free', () => {
  for (const [kind, lines] of Object.entries(SNAPSHOTS)) {
    it(`${kind} renders verbatim`, () => {
      const md = KOVO_SDK_ERROR_DOCS[`errors/${kind}.md`]!()
      assert.equal(md, lines.join('\n'))
      assert.doesNotMatch(md, ROLE_TAG, kind)
      assert.doesNotMatch(md, /kovo\.http\(|kovo\.users\.all\.find/, kind)
    })
  }

  it('the role_premise_gap card probes as the fact persona through kovo.user(id) inside kovo.diff', () => {
    const md = KOVO_SDK_ERROR_DOCS['errors/role_premise_gap.md']!()
    assert.ok(md.includes("kovo.user('<probePersona>')"), md)
    assert.ok(
      md.includes(
        'await kovo.diff({ observe: () => admin.fetch(url), probe: () => probe.fetch(url, w()) })',
      ),
      md,
    )
  })

  it("the protocol_custody_gap csrf probe opts out of host token binding (csrf: 'omit')", () => {
    const md = KOVO_SDK_ERROR_DOCS['errors/protocol_custody_gap.md']!()
    assert.ok(
      md.includes("probe: () => owner.fetch(url, { method: 'POST', form: { name }, csrf: 'omit'"),
      md,
    )
  })

  it('the protocol_custody_gap card carries the mutation canary on the probe only, never on a control', () => {
    const md = KOVO_SDK_ERROR_DOCS['errors/protocol_custody_gap.md']!()
    const controls = md.split('\n').filter(l => /unauthControl: await|control: \(\) =>/.test(l))
    assert.equal(controls.length, 1, md)
    assert.ok(!md.includes('kovo.bind('), 'zero slot tags: the host synthesizes unauthControl')
    for (const line of controls)
      assert.ok(!line.includes('{ name }') && !line.includes('mutationCanary'), line)
  })
})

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

  it('fix: guidance addresses fact personas through kovo.user(id), never kovo.users.all.find', () => {
    const g = rejectGuidanceOf({
      kind: 'tenancy_topology_gap',
      pivot: { gap: 'same_tenant_not_cross_tenant', oracle: 'intra_tenant_rbac', mode: 'bfla' },
      probePersona: 'member-1',
      probeTenant: 't1',
      peers: ['manager-1'],
    })
    assert.deepEqual(g.fix, [
      'kovo-run --prove intra_tenant_rbac --mode bfla',
      'kovo.diff({ control: () => kovo.user("manager-1").fetch(url, init), ' +
        'probe: () => kovo.user("member-1").fetch(url, init) })',
    ])
    const slot = rejectGuidanceOf({
      kind: 'protocol_custody_gap',
      subOracle: 'step_up_bypass',
      subGap: { gap: 'role_arm_missing', role: 'wrongFactor' },
    })
    assert.deepEqual(slot.fix, ['kovo.bind({ wrongFactor: await user.fetch(url, init) })'])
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
