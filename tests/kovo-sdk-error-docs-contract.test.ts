/**
 * PROVE-DX W1 contract for the `/kovo-sdk/errors/` cards (`KOVO_SDK_ERROR_DOCS`, <5s, `$0`, no network):
 *   1. every card's SDK v2 example type-checks under `--strict` against `renderKovoSdkDts()`, passes the host's static
 *      `--prove` preflight, names no deleted SDK v1 alias and never passes `role` to `user.fetch`;
 *   2. every recipe line equals its contract's `oracleModeContractsOf` row (`renderOracleRecipe` + synonyms) and every
 *      card (auto-included verbatim on a family's first hit) stays within its token ceiling;
 *   3. `RoundRejectKind` is disjoint from every closed reject-code registry;
 *   4. card modules on disk and the docs table agree one-to-one (no hand-kept list drifts); every PROVEDX-W2
 *      reject-code card answers registered codes, leads with the valid-role guardrail and routes by exact code.
 */
import assert from 'node:assert/strict'
import { readdirSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'
import {
  KOVO_SDK_ERROR_DOCS,
  rejectCodeCardOf,
} from '../src/server/verify/coding-prove/kovo-sdk-error-cards/index.ts'
import type { RejectCodeCardKind } from '../src/server/verify/coding-prove/kovo-sdk-error-cards/reject-code-card.ts'
import { renderKovoSdkDts } from '../src/server/verify/coding-prove/kovo-sdk-dts.ts'
import {
  oracleModeContractsOf,
  resolveOracleRoute,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import type { RoundRejectKind } from '../src/server/verify/coding-prove/prove-reject-facts-types.ts'
import { lintProofScriptBeforeRun } from '../src/server/verify/coding-prove/prove-script-preflight.ts'
import { renderOracleRecipe } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { estimatePromptTokens } from '../src/server/engine/prompt-budget.ts'
import { ORACLE_REJECT_CODE_REGISTRIES } from '../src/server/verify/leads/reject-codes/registry.ts'

const REPO = fileURLToPath(new URL('..', import.meta.url))
const CARD_DIR = 'src/server/verify/coding-prove/kovo-sdk-error-cards'

/** Compile-time closed set: a new `RoundRejectKind` fails this file until listed (and carded). */
const ALL_KINDS = {
  role_premise_gap: true,
  grant_veto: true,
  object_binding_gap: true,
  role_slot_gap: true,
  protocol_custody_gap: true,
  baseline_readback_unbound: true,
  readback_shape_diff: true,
  control_or_budget_gap: true,
  tenancy_topology_gap: true,
  field_scope_claim_gap: true,
  causal_transition_gap: true,
  private_read_custody_gap: true,
  unwitnessed: true,
} as const satisfies Record<RoundRejectKind, true>

/** `estimatePromptTokens` ceiling of one rendered card (the median card is ~225). */
const ERROR_CARD_MAX_TOKENS = 384

const DELETED_V1 =
  /\bkovo\s*\.\s*(note|adopt|burst|race|defer|get|post|put|patch|delete)\b(?![-.\w])/

interface Card {
  readonly kind: string
  readonly markdown: string
  readonly oracle: string
  readonly mode: string
  readonly example: string
}

const cards: readonly Card[] = Object.entries(KOVO_SDK_ERROR_DOCS)
  .filter(([file]) => file !== 'errors/index.md')
  .map(([file, render]) => {
    const markdown = render()
    const kind = /^errors\/(\w+)\.md$/.exec(file)?.[1]
    const contract = /^`kovo-run --prove (\S+) --mode (\S+)/m.exec(markdown)
    const example = /^```ts\n([\s\S]*?)^```$/m.exec(markdown)?.[1]
    assert.ok(kind && contract && example !== undefined, `${file}: malformed card`)
    return { kind, markdown, oracle: contract[1]!, mode: contract[2]!, example }
  })

function strictDiagnostics(files: Readonly<Record<string, string>>): string[] {
  const options: ts.CompilerOptions = {
    strict: true,
    noEmit: true,
    target: ts.ScriptTarget.ES2022,
    lib: ['lib.es2022.d.ts', 'lib.dom.d.ts'],
    skipLibCheck: true,
    types: [],
  }
  const host = ts.createCompilerHost(options)
  const base = {
    getSourceFile: host.getSourceFile,
    fileExists: host.fileExists,
    readFile: host.readFile,
  }
  host.getSourceFile = (name, lang, ...rest) =>
    name in files
      ? ts.createSourceFile(name, files[name]!, lang)
      : base.getSourceFile(name, lang, ...rest)
  host.fileExists = name => name in files || base.fileExists(name)
  host.readFile = name => files[name] ?? base.readFile(name)
  const program = ts.createProgram(Object.keys(files), options, host)
  return ts.getPreEmitDiagnostics(program).map(d => {
    const at = d.file
      ? `${d.file.fileName}:${d.file.getLineAndCharacterOfPosition(d.start ?? 0).line + 1}`
      : ''
    return `${at} ${ts.flattenDiagnosticMessageText(d.messageText, '\n')}`
  })
}

const asRound = (script: string): string => `void (async () => {\n${script}\n})()\n`

/** `x.fetch(url, { ..., role })` calls on any receiver but `kovo` (a `kovo.users` user): AST, never text search. */
function userFetchRoleSites(script: string): string[] {
  const sf = ts.createSourceFile('card.ts', script, ts.ScriptTarget.Latest, true, ts.ScriptKind.TS)
  const sites: string[] = []
  const visit = (node: ts.Node): void => {
    if (
      ts.isCallExpression(node) &&
      ts.isPropertyAccessExpression(node.expression) &&
      node.expression.name.text === 'fetch' &&
      node.expression.expression.getText(sf) !== 'kovo'
    ) {
      const init = node.arguments[1]
      if (
        init !== undefined &&
        ts.isObjectLiteralExpression(init) &&
        init.properties.some(p => p.name !== undefined && p.name.getText(sf) === 'role')
      )
        sites.push(node.getText(sf))
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return sites
}

/** Compile-time closed set of the PROVEDX-W2 reject-code cards and the exact codes each one answers. */
const REJECT_CODE_CARDS = {
  invalid_privileged_control: ['invalid_privileged_control'],
  small_int_fk_unproven: ['small_int_fk_unproven'],
  slot_delta_readback: ['missing_readback_field'],
  caller_rendering_calibration: ['read_only_response_mismatch'],
} as const satisfies Record<RejectCodeCardKind, readonly string[]>

const HELPER_MODULES = new Set(['index.ts', 'card.ts', 'reject-code-card.ts'])

describe('/kovo-sdk/errors cards', () => {
  it('one card per witness family and reject-code card, and the card modules on disk match the docs table', () => {
    const expected = [
      ...Object.keys(ALL_KINDS).filter(k => k !== 'unwitnessed'),
      ...Object.keys(REJECT_CODE_CARDS),
    ]
    assert.deepEqual(cards.map(c => c.kind).sort(), [...expected].sort())
    const modules = readdirSync(join(REPO, CARD_DIR))
      .filter(f => f.endsWith('.ts') && !HELPER_MODULES.has(f))
      .map(f => f.slice(0, -3).replaceAll('-', '_'))
      .sort()
    assert.deepEqual(modules, [...expected].sort())
    const index = KOVO_SDK_ERROR_DOCS['errors/index.md']!()
    for (const c of cards) assert.ok(index.includes(`(${c.kind}.md)`), `index.md misses ${c.kind}`)
  })

  it('every SDK v2 example type-checks under --strict against the generated kovo.d.ts', () => {
    const files: Record<string, string> = { '/kovo-sdk/kovo.d.ts': renderKovoSdkDts() }
    for (const c of cards) files[`/work/${c.kind}.ts`] = asRound(c.example)
    assert.deepEqual(strictDiagnostics(files), [])
    const vacuous = strictDiagnostics({
      '/kovo-sdk/kovo.d.ts': files['/kovo-sdk/kovo.d.ts']!,
      '/work/role.ts': asRound("await kovo.users.owner?.fetch('/x', { role: 'probe' })"),
    })
    assert.ok(
      vacuous.some(d => d.includes("'role'")),
      `user.fetch role must not type-check: ${vacuous.join('\n')}`,
    )
  })

  it('every example passes the --prove preflight with no v1 alias and no role on user.fetch', () => {
    for (const c of cards) {
      const refused = lintProofScriptBeforeRun(
        { oracle: c.oracle, mode: c.mode, script: c.example },
        {
          routesOracle: o => resolveOracleRoute(o) !== null,
          oracleCapabilityStatus: () => ({ available: true }),
          tenantCount: 2,
          peerPairTenantCount: 1,
        },
      )
      assert.equal(refused, null, `${c.kind}: ${JSON.stringify(refused?.diagnostic)}`)
      assert.doesNotMatch(c.example, DELETED_V1, c.kind)
      assert.deepEqual(userFetchRoleSites(c.example), [], c.kind)
    }
    assert.deepEqual(
      userFetchRoleSites("await owner.fetch(url, { method: 'GET', role: 'probe' })").length,
      1,
    )
  })

  it('every recipe line equals its oracleModeContractsOf row verbatim (no hand-kept role table)', () => {
    for (const c of cards) {
      const rows = oracleModeContractsOf(c.oracle, c.mode)
      assert.equal(rows.length, 1, `${c.kind}: ${c.oracle} --mode ${c.mode}`)
      const m = rows[0]!
      const canonical = resolveOracleRoute(c.oracle)!.canonical
      const lines = c.markdown.split('\n')
      const at = lines.indexOf(`\`${renderOracleRecipe(canonical, m)}\``)
      assert.ok(at > 0, c.kind)
      const synonyms = Object.entries(m.roleAliases).map(([r, a]) => `${r}=${a.join('/')}`)
      if (synonyms.length > 0)
        assert.equal(lines[at + 1], `synonyms: ${synonyms.join(', ')}`, c.kind)
      assert.doesNotMatch(c.markdown, /^\| role \| required \|/m, c.kind)
    }
  })

  it('every card stays one compact screen (it is auto-included verbatim on the first hit)', () => {
    for (const c of cards) {
      const tokens = estimatePromptTokens(c.markdown)
      assert.ok(
        tokens <= ERROR_CARD_MAX_TOKENS,
        `${c.kind}: ${tokens} > ${ERROR_CARD_MAX_TOKENS} tokens`,
      )
    }
  })

  it('PROVEDX-W2: every reject-code card answers registered codes, leads with the valid-role guardrail and routes', () => {
    const registered = new Set(
      ORACLE_REJECT_CODE_REGISTRIES.flatMap(r => [
        ...Object.keys(r.kernel),
        ...Object.keys(r.host),
        ...Object.keys(r.refuted),
      ]),
    )
    for (const [kind, codes] of Object.entries(REJECT_CODE_CARDS)) {
      assert.ok(!(kind in ALL_KINDS), `${kind} collides with a witness family`)
      const md = KOVO_SDK_ERROR_DOCS[`errors/${kind}.md`]!()
      assert.match(md, /^Bind only the recipe's roles \(never a custom tag\); /m, kind)
      assert.match(md, /^1\. \S/m, `${kind}: numbered next moves`)
      for (const code of codes) {
        assert.ok(registered.has(code), `${kind}: ${code} is no registered reject code`)
        assert.ok(md.includes(`\`${code}\``), `${kind}: names ${code}`)
        assert.equal(rejectCodeCardOf(code), kind)
      }
    }
    assert.equal(rejectCodeCardOf('missing_privileged_control'), null)
    assert.equal(rejectCodeCardOf(undefined), null)
  })

  it('RoundRejectKind is disjoint from every closed reject-code registry', () => {
    const codes = new Set(
      ORACLE_REJECT_CODE_REGISTRIES.flatMap(r => [
        ...Object.keys(r.kernel),
        ...Object.keys(r.host),
        ...Object.keys(r.refuted),
      ]),
    )
    assert.ok(codes.size > 0)
    assert.deepEqual(
      Object.keys(ALL_KINDS).filter(k => codes.has(k)),
      [],
    )
  })
})
