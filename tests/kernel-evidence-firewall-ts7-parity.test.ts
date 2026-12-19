/**
 * TS 7 native-checker parity for `scripts/check-kernel-evidence-firewall.ts` (`typescript/sync` program).
 *
 * The firewall left the v6 JS `ts.createProgram` for a native TS 7 program over the same roots and compiler options.
 * An edge-case fixture repo drives all six rules through the constructs where the two checkers' APIs differ:
 * declarations come back as lazy node handles (helper bodies, brand tags, `vetoFromClaim` identity, the `Object`
 * lib declaration), union constituents are queried, and module specifiers resolve in-program (re-exports, `export *`,
 * `import()` types and calls, `import x = require`, an unresolved specifier). The pinned findings below are the
 * exact v6 output on this fixture (rule, file, line, detail, in scan order), so the native port keeps 0 false
 * negatives and 0 false positives, including the silent cases: methods named `seq`, index signatures, `any`, a
 * GraphQL-only `query`, plain spreads, a brand-carrying `Object.assign` target, a shadowed `Object`, a compared
 * (not negated) veto, and a non-seq helper ordering.
 *
 * 1. Real process (`--json`): exit 1, the pinned violations, the pre-seal waiver, no ratchet errors.
 * 2. Programmatic entry: the same report (the static runner's in-process path).
 * 3. A config error raised while the TS 7 API is open (inside the scan, before `api.close()`) fails closed: exit 2.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  checkKernelEvidenceFirewall,
  type FirewallFinding,
  type FirewallReport,
  type FirewallRule,
} from '../scripts/check-kernel-evidence-firewall.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts/check-kernel-evidence-firewall.ts')

const ORACLES = 'src/server/kernel/oracles'
const BRANDS = 'src/shared/fixture-brands.ts'
const SEAL = 'src/server/kernel/fixture-view/seal.ts'
const HOST_WINDOW = 'src/server/kernel/support/host-window.ts'
const VIEW = 'src/server/kernel/evidence-view/edge-view.ts'
const PRE_SEAL = 'src/server/host-fact-log.ts'

const FILES: Record<string, readonly string[]> = {
  [BRANDS]: [
    'declare const evidenceViewSealTag: unique symbol',
    'declare const attestedExchangeRefTag: unique symbol',
    'declare const attestedTag: unique symbol',
    'declare const claimedTag: unique symbol',
    'export type EvidenceViewSeal = { readonly [evidenceViewSealTag]: true }',
    'export type AttestedExchangeRef = { readonly [attestedExchangeRefTag]: true }',
    'export type Attested<T> = { readonly [attestedTag]: T }',
    'export type Claimed<T> = { readonly [claimedTag]: T }',
  ],
  [HOST_WINDOW]: [
    'export interface WindowArm { readonly seq: number }',
    'export function precedes(a: WindowArm, b: WindowArm): boolean { return a.seq < b.seq }',
  ],
  [SEAL]: [
    "import type { Attested, AttestedExchangeRef, Claimed, EvidenceViewSeal } from '../../../shared/fixture-brands.ts'",
    "import { precedes } from '../support/host-window.ts'",
    'export interface SealInputExchange { readonly seq: number; readonly responseBody: string }',
    'export interface EvidenceView extends EvidenceViewSeal {',
    '  query(x: AttestedExchangeRef): Attested<ReadonlyMap<string, string>>',
    '}',
    'export const ordered = (a: SealInputExchange, b: SealInputExchange): boolean =>',
    '  precedes({ seq: a.seq }, { seq: b.seq }) && a.responseBody !== b.responseBody',
    "export function vetoFromClaim(claimed: Claimed<unknown>): { kind: 'unobserved' } | null {",
    "  return claimed === null ? null : { kind: 'unobserved' }",
    '}',
  ],
  [`${ORACLES}/edge-types.ts`]: [
    'export interface Exchange { readonly seq: number; readonly responseBody: string; readonly query: string }',
    'export interface Request { readonly requestJson: unknown; readonly requestBody: string }',
    'export interface Gql { readonly query: string; readonly variables: unknown }',
    'export const fl = (x: Exchange): number => x.seq',
  ],
  [`${ORACLES}/edge-fields.ts`]: [
    "import type { Exchange, Gql, Request } from './edge-types.ts'",
    'export class Getter { get seq(): number { return 1 } }',
    "export class Field { seq = 1; requestBody = '' }",
    'export const optional = (x: Exchange | undefined): number | undefined => x?.seq',
    'export const getter = (g: Getter): number => g.seq',
    'export const field = (f: Field): string => f.requestBody',
    'export const method = (m: { seq(): number }): number => m.seq()',
    'export const indexed = (r: Record<string, number>): number | undefined => r.seq',
    'export const anyRead = (a: any): unknown => a.seq',
    'export const gqlQuery = (g: Gql): string => g.query',
    'export const exQuery = (x: Exchange): string => x.query',
    'export const template = (q: Request): unknown => q[`requestJson`]',
    "export const literal = (q: Request): unknown => q['requestBody']",
    'export const union = (u: Exchange | Request): unknown => (u as Request).requestJson',
    'export const both = (i: Exchange & Request): string => i.requestBody + i.responseBody',
    'export const generic = <T extends Exchange>(t: T): number => t.seq',
    'export const param = ({ seq, responseBody: body }: Exchange): string => `${seq}${body}`',
    "export const quoted = ({ 'requestBody': rb, ...rest }: Request): unknown => [rb, rest]",
    'export function locals(): number {',
    "  const lit = { seq: 1, responseBody: '' }",
    '  const seq = 2',
    '  const short = { seq }',
    '  return lit.seq + short.seq',
    '}',
    'export const nonNull = (x: Exchange | null): number => x!.seq',
    'export const gqlDestructure = ({ query }: Gql): string => query',
  ],
  [`${ORACLES}/edge-helpers.ts`]: [
    "import { fl as f, type Exchange } from './edge-types.ts'",
    'const inner = (x: Exchange): number => x.seq',
    'function outer(x: Exchange): number { return inner(x) }',
    'const H = { key(x: Exchange): number { return x.seq }, arrow: (x: Exchange): number => x.seq }',
    'function p(x: Exchange, n: number): number { return n > 0 ? q(x, n - 1) : 0 }',
    'function q(x: Exchange, n: number): number { return p(x, n) + x.seq }',
    'const len = (x: Exchange): number => x.responseBody.length',
    'export const transitive = (a: Exchange, b: Exchange): number => outer(a) - outer(b)',
    'export const method = (a: Exchange, b: Exchange): boolean => H.key(a) >= H.key(b)',
    'export const arrow = (a: Exchange, b: Exchange): boolean => H.arrow(a) > 0 && 0 < H.arrow(b)',
    'export const cycle = (a: Exchange): boolean => p(a, 2) <= 3',
    'export const unrelated = (a: Exchange, b: Exchange): boolean => len(a) < len(b)',
    'export const cast = (a: Exchange): boolean => (f(a) as number) < 3',
    'export function bound(a: Exchange, b: Exchange): boolean {',
    '  const s = a.seq',
    '  const t = f(b)',
    '  const u = len(b)',
    '  return s <= t || u > 1',
    '}',
  ],
  [`${ORACLES}/edge-brands.ts`]: [
    "import type { Attested, AttestedExchangeRef } from '../../../shared/fixture-brands.ts'",
    'export const maybe = (att: Attested<number> | undefined): object => ({ ...att })',
    'export const ref = (r: AttestedExchangeRef): object => ({ ...r })',
    'export const plain = (o: { a: number }): object => ({ ...o })',
    'export const assign = (o: object, att: Attested<number>): object => Object.assign(o, { a: 1 }, att)',
    'export const target = (att: Attested<number>): object => Object.assign(att, { a: 1 })',
    'export function shadow(att: Attested<number>): object {',
    '  const Object = { assign: (a: object, b: object): object => ({ a, b }) }',
    '  return Object.assign({}, att)',
    '}',
  ],
  [`${ORACLES}/edge-barrel.ts`]: ["export { vetoFromClaim as vfc } from '../fixture-view/seal.ts'"],
  [`${ORACLES}/edge-veto.ts`]: [
    "import type { Claimed } from '../../../shared/fixture-brands.ts'",
    "import * as seal from '../fixture-view/seal.ts'",
    "import { vfc } from './edge-barrel.ts'",
    'export const paren = (c: Claimed<unknown>): boolean => !(seal.vetoFromClaim(c))',
    'export const barrel = (c: Claimed<unknown>): boolean => !vfc(c)',
    'export const nonNull = (c: Claimed<unknown>): boolean => !vfc(c)!',
    'export const compare = (c: Claimed<unknown>): boolean => vfc(c) === null',
  ],
  [`${ORACLES}/edge-imports.ts`]: [
    "export { precedes } from '../support/host-window.ts'",
    "export * from '../support/host-window.ts'",
    "export type W = import('../support/host-window.ts').WindowArm",
    "export const lazy = () => import('../support/host-window.ts')",
    "export const missing = () => import('./does-not-exist.ts')",
    "import type { WindowArm } from '../support/host-window.ts'",
    'export type Arm = WindowArm',
  ],
  [`${ORACLES}/edge-require.ts`]: [
    "import hw = require('../support/host-window.ts')",
    'export const r = hw',
  ],
  [VIEW]: [
    "import type { Exchange } from '../oracles/edge-types.ts'",
    "import { precedes } from '../support/host-window.ts'",
    "export type Lazy = typeof import('../oracles/edge-veto.ts')",
    'export const view = (x: Exchange): unknown => [x, precedes]',
  ],
  [PRE_SEAL]: [
    "import type { Exchange } from './kernel/oracles/edge-types.ts'",
    'export const custody = (x: Exchange): string => x.responseBody',
  ],
}

const MANIFEST = [
  BRANDS,
  HOST_WINDOW,
  SEAL,
  PRE_SEAL,
  ...Object.keys(FILES).filter(f => f.startsWith(`${ORACLES}/`)),
]

const finding = (
  rule: FirewallRule,
  file: string,
  line: number,
  detail: string,
): FirewallFinding => ({
  rule,
  file,
  line,
  detail,
})
const raw = (name: string, line: number, field: string): FirewallFinding =>
  finding(
    'raw-exchange-field',
    `${ORACLES}/${name}.ts`,
    line,
    `raw exchange field '${field}' read outside the EvidenceView seal`,
  )
const seq = (line: number, helper: string): FirewallFinding =>
  finding(
    'seq-helper-comparison',
    `${ORACLES}/edge-helpers.ts`,
    line,
    `seq ordered through helper '${helper}' (use view.order / placeIn)`,
  )
const brand = (line: number, how: 'spread' | 'Object.assign'): FirewallFinding =>
  finding(
    'brand-spread-clone',
    `${ORACLES}/edge-brands.ts`,
    line,
    `${how} clone of a sealed EvidenceView handle`,
  )
const veto = (line: number): FirewallFinding =>
  finding(
    'veto-negation',
    `${ORACLES}/edge-veto.ts`,
    line,
    'negated vetoFromClaim(): an absent veto never credits',
  )
const hostWindow = (file: string, line: number): FirewallFinding =>
  finding('host-window-import', file, line, `${HOST_WINDOW} is private to the EvidenceView seal`)
const oracle = (line: number, target: string): FirewallFinding =>
  finding('kernel-oracle-import', VIEW, line, `${VIEW} -> ${ORACLES}/${target}.ts`)

/** v6 `ts.createProgram` firewall output on the fixture (HEAD before the TS 7 port), in scan order. */
const V6_VIOLATIONS: readonly FirewallFinding[] = [
  raw('edge-types', 4, 'seq'),
  raw('edge-fields', 4, 'seq'),
  raw('edge-fields', 5, 'seq'),
  raw('edge-fields', 6, 'requestBody'),
  raw('edge-fields', 11, 'query'),
  raw('edge-fields', 12, 'requestJson'),
  raw('edge-fields', 13, 'requestBody'),
  raw('edge-fields', 14, 'requestJson'),
  raw('edge-fields', 15, 'requestBody'),
  raw('edge-fields', 15, 'responseBody'),
  raw('edge-fields', 16, 'seq'),
  raw('edge-fields', 17, 'seq'),
  raw('edge-fields', 17, 'responseBody'),
  raw('edge-fields', 18, 'requestBody'),
  raw('edge-fields', 23, 'seq'),
  raw('edge-fields', 23, 'seq'),
  raw('edge-fields', 25, 'seq'),
  raw('edge-helpers', 2, 'seq'),
  raw('edge-helpers', 4, 'seq'),
  raw('edge-helpers', 4, 'seq'),
  raw('edge-helpers', 6, 'seq'),
  raw('edge-helpers', 7, 'responseBody'),
  seq(8, 'outer'),
  seq(9, 'H.key'),
  seq(10, 'H.arrow'),
  seq(10, 'H.arrow'),
  seq(11, 'p'),
  seq(13, 'f'),
  raw('edge-helpers', 15, 'seq'),
  seq(18, 's'),
  brand(2, 'spread'),
  brand(3, 'spread'),
  brand(5, 'Object.assign'),
  veto(4),
  veto(5),
  veto(6),
  hostWindow(`${ORACLES}/edge-imports.ts`, 1),
  hostWindow(`${ORACLES}/edge-imports.ts`, 2),
  hostWindow(`${ORACLES}/edge-imports.ts`, 3),
  hostWindow(`${ORACLES}/edge-imports.ts`, 4),
  hostWindow(`${ORACLES}/edge-imports.ts`, 6),
  hostWindow(`${ORACLES}/edge-require.ts`, 1),
  oracle(1, 'edge-types'),
  oracle(3, 'edge-veto'),
  hostWindow(VIEW, 2),
]

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

function fixtureRepo(overrides: Readonly<Record<string, readonly string[]>> = {}): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-evfw-ts7-'))
  roots.push(root)
  const put = (rel: string, text: string): void => {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  for (const [rel, lines] of Object.entries({ ...FILES, ...overrides }))
    put(rel, `${lines.join('\n')}\n`)
  put('scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: MANIFEST }))
  put(
    'scripts/evidence-view-pending.json',
    JSON.stringify({ version: 1, description: 'fixture', pending: [], oracleImports: [] }),
  )
  const ownedBySeal = { ownerFile: SEAL }
  const brands = {
    EvidenceViewSeal: ownedBySeal,
    AttestedExchangeRef: ownedBySeal,
    Attested: ownedBySeal,
    Claimed: ownedBySeal,
  }
  put(
    'scripts/brand-registry.json',
    JSON.stringify({ version: 1, brandsFile: BRANDS, files: [], brands }),
  )
  return root
}

function runCli(root: string): { code: number | null; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [SCRIPT, '--json', '--root', root], {
    encoding: 'utf8',
    timeout: 20_000,
  })
  assert.equal(res.error, undefined, String(res.error))
  return { code: res.status, stdout: res.stdout, stderr: res.stderr }
}

function assertV6Parity(report: Omit<FirewallReport, 'durationMs'>): void {
  assert.deepEqual(report.violations, V6_VIOLATIONS)
  assert.deepEqual(report.errors, [])
  assert.deepEqual(report.preSealWaived, { [PRE_SEAL]: 1 })
  assert.deepEqual(report.pendingDebt, {})
  assert.equal(report.ok, false)
  assert.equal(report.manifestFiles, MANIFEST.length)
  assert.equal(report.migratedFiles, MANIFEST.length)
}

describe('kernel EvidenceView firewall: TS 7 native checker keeps exact v6 parity', () => {
  test('real process: exit 1 with the exact v6 findings across all six rules', () => {
    const { code, stdout } = runCli(fixtureRepo())
    assert.equal(code, 1)
    assertV6Parity(JSON.parse(stdout) as FirewallReport)
  })

  test('programmatic entry returns the same report', () => {
    assertV6Parity(checkKernelEvidenceFirewall({ rootDir: fixtureRepo() }))
  })

  test('a config error raised while the TS 7 API is open fails closed with exit 2', () => {
    const untagged = fixtureRepo({
      [BRANDS]: ['export type EvidenceViewSeal = { readonly tag: true }'],
    })
    const { code, stderr } = runCli(untagged)
    assert.equal(code, 2)
    assert.match(
      stderr,
      /FAIL \[config\] check-kernel-evidence-firewall: .*no unique-symbol tag for brand/,
    )
    assert.throws(
      () => checkKernelEvidenceFirewall({ rootDir: untagged }),
      /no unique-symbol tag for brand/,
    )
  })
})
