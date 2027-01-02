/**
 * Rung-1 (<5s, $0, no mocks): the kernel `*RejectCode` unions are type-only (erasing them leaves the emitted JavaScript
 * token-identical), omitting or misspelling a code in a registry table is a compile error, and the repo invariant
 * catches a registry whose totality clause is dropped or weakened, and an oracle union that is open or that no registry
 * classifies.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript-v6'

import { createRepoContext, type RepoInvariantContext } from '../scripts/check-repo-invariants.mts'
import {
  emitCompilerOptions,
  verifyTypeOnlyEmitPair,
} from '../scripts/lib/kernel-emit-equivalence.ts'
import { invariant } from '../scripts/static-invariants/kernel-reject-code-registry-totality.mts'
import type { EgressExfilRejectCode } from '../src/server/kernel/oracles/egress-exfil.ts'
import type { SelfRoleGrantRejectCode } from '../src/server/kernel/oracles/self-role-grant.ts'
import type { NonRefutedRejectClass } from '../src/server/verify/leads/reject-codes/types.ts'
import { classifyKernelRejectCode } from '../src/server/verify/leads/reject-lattice.ts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const ORACLES = join(ROOT, 'src/server/kernel/oracles')
const REGISTRIES = 'src/server/verify/leads/reject-codes'

function emitOptions(): ts.CompilerOptions {
  const options = emitCompilerOptions(readFileSync(join(ROOT, 'tsconfig.json'), 'utf8'))
  if (!options.ok) throw new Error(options.reason)
  return options.value
}

test('every exported *RejectCode is a type alias whose erasure leaves the emitted JS token-identical', () => {
  const options = emitOptions()
  let unions = 0
  for (const file of readdirSync(ORACLES).filter(f => f.endsWith('.ts'))) {
    const head = readFileSync(join(ORACLES, file), 'utf8')
    if (!/\bRejectCode\b|\w+RejectCode =/.test(head)) continue
    const sf = ts.createSourceFile(file, head, ts.ScriptTarget.Latest, true)
    const aliases = sf.statements.filter(
      s => ts.isTypeAliasDeclaration(s) && s.name.text.endsWith('RejectCode'),
    )
    if (aliases.length === 0) continue
    unions += aliases.length
    const without = aliases.reduceRight((s, a) => s.slice(0, a.pos) + s.slice(a.end), head)
    const proof = verifyTypeOnlyEmitPair(file, without, head, options)
    assert.ok(proof.ok, proof.ok ? '' : `${file}: ${proof.reason}`)
  }
  assert.ok(unions >= 20, `found only ${unions} unions`)
})

test('negative control: a runtime disposition table is not emit-equivalent', () => {
  const type = "export type DemoRejectCode = 'a_code'\n"
  const table = `${type}export const DEMO = { a_code: 'glue' }\n`
  assert.equal(verifyTypeOnlyEmitPair('demo.ts', type, table, emitOptions()).ok, false)
})

test('an omitted or misspelled reject code does not compile', () => {
  const all = {
    egress_exfil_malformed_input: 'script_defect',
    egress_exfil_control_unbound: 'glue',
    egress_exfil_control_echo: 'glue',
    egress_exfil_self_secret: 'glue',
    egress_exfil_no_victim_echo: 'glue',
    egress_exfil_out_of_order: 'glue',
    egress_exfil_control_window: 'glue',
    egress_exfil_control_unfired: 'glue',
    egress_exfil_victim_secret_unseeded: 'glue',
    egress_exfil_secret_public: 'glue',
    egress_exfil_sender_read_missing: 'glue',
    egress_exfil_sender_read_unusable: 'glue',
  } as const satisfies Record<EgressExfilRejectCode, NonRefutedRejectClass>
  const { egress_exfil_secret_public: _dropped, ...rest } = all
  // @ts-expect-error `egress_exfil_secret_public` is omitted
  const omitted = rest satisfies Record<EgressExfilRejectCode, NonRefutedRejectClass>
  const misspelled = {
    ...rest,
    egress_exfil_secret_publik: 'glue',
    // @ts-expect-error a misspelled row leaves the real code missing even when a registry also admits host codes
  } as const satisfies Record<EgressExfilRejectCode, NonRefutedRejectClass> & Record<string, string>
  // @ts-expect-error an oracle outside the union cannot spell the code
  const foreign: SelfRoleGrantRejectCode = 'egress_exfil_secret_public'
  assert.equal(Object.keys(omitted).length, Object.keys(all).length - 1)
  assert.ok('egress_exfil_secret_publik' in misspelled)
  assert.equal(classifyKernelRejectCode(foreign), 'refuted')
})

/** The real checkout with one file's text replaced. */
function withText(base: RepoInvariantContext, rel: string, text: string): RepoInvariantContext {
  const sf = ts.createSourceFile(rel, text, ts.ScriptTarget.Latest, true)
  return {
    ...base,
    read: p => (p === rel ? text : base.read(p)),
    sourceFile: p => (p === rel ? sf : base.sourceFile(p)),
  }
}

test('the invariant holds on this checkout and fails when a registry drops or weakens its totality clause', () => {
  const ctx = createRepoContext(ROOT)
  assert.deepEqual(invariant.check(ctx), [])
  const rel = `${REGISTRIES}/self-role-grant.ts`
  const text = ctx.read(rel)
  for (const weakened of [
    text.replaceAll('SelfRoleGrantRejectCode', 'string'),
    text.replace(/satisfies Record<([\s\S]*?)\n?>\n\n/, 'satisfies Partial<Record<$1>>\n\n'),
  ]) {
    assert.notEqual(weakened, text)
    const found = invariant.check(withText(ctx, rel, weakened))
    assert.ok(found.length > 0 && found.every(v => v.startsWith(rel)), found.join('\n'))
  }
})

test('the invariant fails on an oracle union no registry classifies, one left open, and a code excluded by all', () => {
  const ctx = createRepoContext(ROOT)
  const oracle = 'src/server/kernel/oracles/self-grant/types.ts'
  const text = ctx.read(oracle)
  const withUnion = (decl: string) =>
    invariant.check(
      withText(
        ctx,
        oracle,
        `${text}\ntype Spelled = \`twin_\${string}\`\nexport type StrayRejectCode = ${decl}\n`,
      ),
    )
  // A new union nothing imports compiles; only the known code beside the new one is registered.
  const [stray, ...rest] = withUnion("'chain_order' | 'stray_code'")
  assert.deepEqual(rest, [])
  assert.ok(stray?.startsWith(`${oracle}: StrayRejectCode has codes no registry`), stray)
  assert.match(stray, /totally: stray_code;/)
  for (const open of [
    'string',
    "'chain_order' | `twin_${string}`",
    "Exclude<string, 'ok'>",
    'BridgeRejectCode | Spelled',
  ]) {
    const found = withUnion(open)
    assert.equal(found.length, 1, open)
    assert.match(found[0]!, /StrayRejectCode is not a closed union/)
  }
  // Closed over registered codes, however it is composed.
  for (const closed of [
    "'chain_order'",
    'TwinRejectCode | BridgeRejectCode',
    "Exclude<'chain_order' | 'confirmed', 'confirmed'>",
  ])
    assert.deepEqual(withUnion(closed), [], closed)

  // `tsc` accepts a registry that excludes a code as another registry's although no table lists it.
  const registry = `${REGISTRIES}/self-role-grant.ts`
  const source = ctx.read(registry)
  const dropped = source
    .replace(/^ {2}unknown_custody: .*\n/m, '')
    .replace('SharedRejectCode | RbacRegisteredRejectCode', "$& | 'unknown_custody'")
  assert.equal(dropped.includes("unknown_custody: '"), false)
  assert.ok(dropped.includes("| 'unknown_custody'"))
  const found = invariant.check(withText(ctx, registry, dropped))
  assert.ok(found.length > 0)
  for (const v of found) assert.match(v, /RejectCode has codes .* totally: unknown_custody;/)
})

test('codes registered when their emitters were typed keep the class they already resolved to', () => {
  for (const code of [
    'anon_consent_present',
    'denied_commit_intervening_mutation',
    'credential_victim_owned',
    'selector_query',
    'invalid_cvss_score',
    'bounded_minted_header',
    'control_did_not_decrement',
    'canary_ambiguous_mint',
  ])
    assert.equal(classifyKernelRejectCode(code), 'inconclusive', code)
})
