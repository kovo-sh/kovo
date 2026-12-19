/**
 * ASJ-C4 Rung-1 guard (<5s, `$0`, no network): the compact tag-free rejection DX a worker reads verbatim in the
 * `kovo-run --prove` verdict (a family's first hit auto-includes its `/kovo-sdk/errors/<kind>.md` card):
 *   1. the `role_premise_gap`, `protocol_custody_gap` and `object_binding_gap` cards render byte-for-byte as pinned
 *      (verbatim snapshots), each within the 270-token card budget (`estimatePromptTokens`, the prompt-budget estimator);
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
import { estimatePromptTokens } from '../src/server/engine/prompt-budget.ts'
import { KOVO_SDK_ERROR_DOCS } from '../src/server/verify/coding-prove/kovo-sdk-error-cards/index.ts'
import { rejectGuidanceOf } from '../src/server/verify/coding-prove/prove-reject-guidance.ts'
import {
  armGapLines,
  citedArmsOf,
} from '../src/server/verify/coding-prove/prove-protocol-state-witness.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'

/** The ASJ-C4 DX contract: an auto-included card spends at most this many prompt tokens of the verdict. */
const CARD_TOKEN_CEILING = 270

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
    "// first: kovo-run --premise 'POST /fixture-a/flags' --as <probePersona>",
    "const admin = kovo.users.admin, probe = kovo.user('<probePersona>')",
    "if (!admin) throw new Error('needs a higher-ranked user')",
    "const url = '/fixture-a/flags', init = { method: 'POST', json: { label: kovo.mint('mutationCanary') } }",
    'kovo.bind({ privilegedControl: await admin.fetch(url, init) })',
    'await kovo.diff({ probe: () => probe.fetch(url, init) })',
    '```',
    '',
  ],
  protocol_custody_gap: [
    '# protocol_custody_gap',
    '- `subOracle`: the `protocol_state` sub-oracle',
    '- `subGap`: `gap`: sub-oracle, missing slot arm, mint, param, token custody, arm target / order or credential',
    '`kovo-run --prove protocol_state --mode csrf_bypass | mint mutationCanary | roles control unauthControl > beforeRead > probe > afterRead | +anon denied control`',
    '```ts',
    'const { owner, anon } = kovo.users',
    "if (!owner) throw new Error('needs an owner')",
    "const url = '/fixture-a/profile', name = kovo.mint('mutationCanary')",
    '// unauthControl is a csrf_bypass contract slot the host never synthesizes: bind it.',
    "kovo.bind({ unauthControl: await anon.fetch(url, { method: 'POST', form: { name: 'anon-name' } }) })",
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
    "const url = res.headers.get('location') ?? `${list}/${(await res.json()).id}`",
    '// Pattern B, query slot: kovo.bind({ attackerBaseline: await outsider.fetch(scoped) })',
    'await kovo.diff({ observe: () => owner.fetch(url), probe: () => outsider.fetch(url, patch) })',
    '```',
    '',
  ],
}

const tokensOf = (text: string): number =>
  text.split('\n').reduce((sum, line) => sum + estimatePromptTokens(line), 0)

/** A `role:'<tag>'` / `role: '<tag>'` ritual anywhere in rendered guidance text. */
const ROLE_TAG = /\brole\s*:\s*['"]/

describe('ASJ-C4 error cards: verbatim, compact, tag-free', () => {
  for (const [kind, lines] of Object.entries(SNAPSHOTS)) {
    it(`${kind} renders verbatim within the card token budget`, () => {
      const md = KOVO_SDK_ERROR_DOCS[`errors/${kind}.md`]!()
      assert.equal(md, lines.join('\n'))
      assert.ok(tokensOf(md) <= CARD_TOKEN_CEILING, `${kind}: ${tokensOf(md)} tokens`)
      assert.doesNotMatch(md, ROLE_TAG, kind)
      assert.doesNotMatch(md, /kovo\.http\(|kovo\.users\.all\.find/, kind)
    })
  }

  it('the role_premise_gap card probes as the fact persona through kovo.user(id) inside kovo.diff', () => {
    const md = KOVO_SDK_ERROR_DOCS['errors/role_premise_gap.md']!()
    assert.ok(md.includes("kovo.user('<probePersona>')"), md)
    assert.ok(md.includes('await kovo.diff({ probe: () => probe.fetch(url, init) })'), md)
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
    assert.equal(controls.length, 2, md)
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
