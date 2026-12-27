/**
 * Test-only `ORACLE_SPEC_REGISTRY` contract checks that never import the static preflight module:
 *   - `registryExampleContractGaps`: a static AST read of one registry mode's worked example against its own row
 *     (required roles, a registry synonym counting, and host premise mints, a premise alternative counting);
 *   - `dryRunContract`: the host's `--dry-run` checklist of one call through the public seam
 *     (`CodingProveHost.runProofScript(input, { dryRun: true })` on a zero-egress, two-tenant host).
 */
import assert from 'node:assert/strict'
import ts from 'typescript-v6'
import type {
  ProofScriptExpectedRoles,
  ProofScriptInput,
} from '../../src/server/core/ports/kovo-scan-runtime.ts'
import { createCodingProveHost } from '../../src/server/verify/coding-prove/index.ts'
import {
  type OracleModeSpec,
  premiseMintAlternatives,
} from '../../src/server/verify/coding-prove/oracle-spec-registry.ts'
import { roleTagsWithSynonyms } from '../../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { attestedPersonas, proveHostTestPorts } from './prove-host-test-ports.ts'

/** Literal role tags / mint kinds an example provably carries, and whether any of them is computed. */
interface ExampleFacts {
  readonly roleTags: Set<string>
  readonly mintKinds: Set<string>
  rolesDynamic: boolean
  mintsDynamic: boolean
}

const skipParens = (e: ts.Expression): ts.Expression =>
  ts.isParenthesizedExpression(e) ? skipParens(e.expression) : e

const kovoMemberCalled = (call: ts.CallExpression): string | null => {
  const callee = call.expression
  return ts.isPropertyAccessExpression(callee) &&
    ts.isIdentifier(callee.expression) &&
    callee.expression.text === 'kovo'
    ? callee.name.text
    : null
}

const propNameOf = (name: ts.PropertyName): string | null =>
  ts.isIdentifier(name) || ts.isStringLiteralLike(name) ? name.text : null

/** `kovo.prove` arm key -> the settlement slots its exchange binds. */
const PROVE_ARM_SLOTS: ReadonlyMap<string, readonly string[]> = new Map([
  ['probe', ['probe']],
  ['control', ['control']],
  ['before', ['beforeRead']],
  ['after', ['afterRead']],
  ['observe', ['beforeRead', 'afterRead']],
])

function noteKovoCall(call: ts.CallExpression, member: string, facts: ExampleFacts): void {
  const [first, second, third] = call.arguments.map(skipParens)
  if (member === 'mint') {
    if (first !== undefined && ts.isStringLiteralLike(first)) facts.mintKinds.add(first.text)
    else facts.mintsDynamic = true
    return
  }
  if (member === 'diff') {
    // `kovo.diff` binds its literal `control` / `probe` arms to the slots of the same name.
    if (first === undefined || !ts.isObjectLiteralExpression(first)) facts.rolesDynamic = true
    else
      for (const prop of first.properties) {
        const key = ts.isSpreadAssignment(prop) ? null : propNameOf(prop.name)
        if (key === null) facts.rolesDynamic = true
        else if (key === 'control' || key === 'probe') facts.roleTags.add(key)
      }
    return
  }
  // `kovo.prove` binds each marked arm to its slot; under `twins` the host stamps every twin's settlement roles at run
  // time (none is script-visible).
  if (member === 'prove' && first !== undefined && ts.isObjectLiteralExpression(first)) {
    for (const prop of first.properties) {
      const key = ts.isSpreadAssignment(prop) ? null : propNameOf(prop.name!)
      if (key === null || key === 'twins' || key === 'roles') facts.rolesDynamic = true
      else for (const slot of PROVE_ARM_SLOTS.get(key) ?? []) facts.roleTags.add(slot)
    }
    return
  }
  // A named `kovo.control('<slot>', fn)` fills that one slot.
  if (member === 'control' && first !== undefined && ts.isStringLiteralLike(first)) {
    facts.roleTags.add(first.text)
    return
  }
  // The phase blocks: `kovo.control(fn)` and `kovo.probe(fn, { observe? })` bind like the `kovo.prove` arms; the
  // control block is also the `benignControl` of a mode that names its clean twin so.
  if (member === 'control' || member === 'probe') {
    const arms: string[] = [member]
    if (member === 'control') facts.roleTags.add('benignControl')
    if (second !== undefined && ts.isObjectLiteralExpression(second))
      for (const prop of second.properties) {
        const key = ts.isSpreadAssignment(prop) ? null : propNameOf(prop.name!)
        if (key === null) facts.rolesDynamic = true
        else arms.push(key)
      }
    for (const arm of arms)
      for (const slot of PROVE_ARM_SLOTS.get(arm) ?? []) facts.roleTags.add(slot)
    return
  }
  if (member === 'bind') {
    if (first === undefined || !ts.isObjectLiteralExpression(first)) facts.rolesDynamic = true
    else
      for (const prop of first.properties) {
        const key = ts.isSpreadAssignment(prop) ? null : propNameOf(prop.name)
        if (key === null) facts.rolesDynamic = true
        else facts.roleTags.add(key)
      }
    return
  }
  // Request options: `(persona, url, opts)` or `(persona, { ...opts })`.
  const opts =
    third ?? (second !== undefined && ts.isObjectLiteralExpression(second) ? second : undefined)
  if (opts === undefined) return
  const specs = ts.isArrayLiteralExpression(opts) ? opts.elements : [opts]
  for (const spec of specs) {
    const literal = ts.isObjectLiteralExpression(spec)
    if (!literal || spec.properties.some(ts.isSpreadAssignment)) facts.rolesDynamic = true
  }
}

function noteRoleProperty(prop: ts.ObjectLiteralElementLike, facts: ExampleFacts): void {
  if (ts.isShorthandPropertyAssignment(prop) && prop.name.text === 'role') facts.rolesDynamic = true
  else if (ts.isPropertyAssignment(prop) && propNameOf(prop.name) === 'role') {
    const init = skipParens(prop.initializer)
    if (ts.isStringLiteralLike(init)) facts.roleTags.add(init.text)
    else facts.rolesDynamic = true
  }
}

function exampleFactsOf(script: string): ExampleFacts {
  const sf = ts.createSourceFile(
    'example.js',
    script,
    ts.ScriptTarget.Latest,
    true,
    ts.ScriptKind.JS,
  )
  const facts: ExampleFacts = {
    roleTags: new Set(),
    mintKinds: new Set(),
    rolesDynamic: false,
    mintsDynamic: false,
  }
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const member = kovoMemberCalled(node)
      if (member !== null) noteKovoCall(node, member, facts)
    }
    if (ts.isObjectLiteralExpression(node))
      for (const prop of node.properties) noteRoleProperty(prop, facts)
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return facts
}

/** What a registry mode's own worked example provably lacks (a computed role / mint is unknown, never missing). */
export interface ExampleContractGaps {
  readonly missingRoles: readonly string[]
  readonly missingMints: readonly string[]
}

export function registryExampleContractGaps(m: OracleModeSpec): ExampleContractGaps {
  const facts = exampleFactsOf(m.exampleScript)
  const hasRole = (r: string): boolean =>
    roleTagsWithSynonyms([m], r).some(t => facts.roleTags.has(t))
  const hasMint = (k: (typeof m.requiredMints)[number]): boolean =>
    premiseMintAlternatives(k).some(alt => facts.mintKinds.has(alt))
  return {
    missingRoles: facts.rolesDynamic ? [] : m.requiredRoles.filter(r => !hasRole(r)),
    missingMints: facts.mintsDynamic ? [] : m.requiredMints.filter(k => !hasMint(k)),
  }
}

/** The `--dry-run` contract view of one call: `ready` iff the host answered `dry_run_ready`. */
export interface DryRunContract {
  readonly ready: boolean
  /** The dry-run hint lines after the lead line (settlement gaps, mode contract rows, host capabilities). */
  readonly lines: readonly string[]
  readonly expectedRoles: ProofScriptExpectedRoles | null
}

const DRY_RUN_REASONS: ReadonlySet<string> = new Set(['dry_run_ready', 'dry_run_contract_gaps'])

let host: ReturnType<typeof createCodingProveHost> | undefined
const dryRunHost = (): ReturnType<typeof createCodingProveHost> =>
  (host ??= createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'example-contract-check',
    targetOrigin: 'http://127.0.0.1:9',
    personas: attestedPersonas([
      { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
      { id: 'bob', tenant: 't-b', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    send: async (_persona, req) => assert.fail(`a dry run sent ${req.method} ${req.url}`),
  }))

/** The host's `--dry-run` contract checklist of `input`; a preflight refusal fails the test (it is not a dry run). */
export async function dryRunContract(input: ProofScriptInput): Promise<DryRunContract> {
  const out = await dryRunHost().runProofScript(input, { dryRun: true })
  const label = `${input.oracle}/${input.mode ?? '-'}`
  assert.equal(out.confirmed, false, `${label}: a dry run never confirms`)
  assert.ok(
    out.reasonCode !== undefined && DRY_RUN_REASONS.has(out.reasonCode),
    `${label}: preflight refused the dry run (${out.reasonCode}): ${out.hint}`,
  )
  const [, ...lines] = (out.hint ?? '').split('\n')
  return {
    ready: out.reasonCode === 'dry_run_ready',
    lines,
    expectedRoles: out.expectedRoles ?? null,
  }
}
