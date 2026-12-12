/**
 * C60 kernel EvidenceView firewall (`scripts/check-kernel-evidence-firewall.ts`) + EvidenceView layer placement.
 *
 * 1. Real process, fixture repo: the TypeChecker firewall rejects the five counterexamples (raw `.seq` read,
 *    helper-aliased `fl(a) < fl(b)`, brand spread `{ ...att }`, aliased `!vetoFromClaim(...)`, direct host-window
 *    import) and stays silent on the seal, host-window and a clean view-using file (no false positives).
 * 2. Pending ratchet: non-manifest and already-clean entries fail; `--write-pending` only shrinks the list.
 * 3. Real repo: green, every `evidence-view/**` manifest file is migrated, and the pending list never grows.
 * 4. Rule 6: an evidence-view -> `kernel/oracles/**` import fails (on-disk view files outside the manifest too, and
 *    pending never exempts it) unless its exact edge is in the shrink-only `oracleImports` list.
 * 5. Layers: evidence-view sits in `kernel` (no separate layer: `kernel <-> view` imports would be an inter-layer
 *    cycle), so view -> kernel support imports are intra-layer and the oracle fence is rule 6.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  checkKernelEvidenceFirewall,
  EVIDENCE_VIEW_DIR,
  HOST_WINDOW_FILE,
  KERNEL_ORACLES_DIR,
  type FirewallReport,
} from '../scripts/check-kernel-evidence-firewall.ts'
import { createLayerResolver } from '../scripts/check-layer-boundaries.ts'
import { loadLayerMap } from '../scripts/lib/layer-map.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts/check-kernel-evidence-firewall.ts')
/**
 * Seeded pending size (S1b: 82 + main's later unmigrated protocol-state-mixed-race.ts and protocol-state-reauth.ts);
 * only shrinks toward `[]`.
 */
const PENDING_CEILING = 84
/** Exempted evidence-view -> oracle edges at S1b (seal.ts normalizeHttpOrigin); only shrinks toward `[]`. */
const ORACLE_IMPORT_CEILING = 1
const VIEW_DIR = 'src/server/kernel/evidence-view/'
const ORACLES = 'src/server/kernel/oracles'
const BRANDS = 'src/shared/fixture-brands.ts'
const SEAL = 'src/server/kernel/fixture-view/seal.ts'
const PENDING = `${ORACLES}/fixture-pending.ts`
const CLEAN = `${ORACLES}/fixture-clean.ts`
const NEGATIVES = {
  seqRead: `${ORACLES}/fixture-seq-read.ts`,
  seqHelper: `${ORACLES}/fixture-seq-helper.ts`,
  brandSpread: `${ORACLES}/fixture-brand-spread.ts`,
  vetoNegation: `${ORACLES}/fixture-veto-negation.ts`,
  hostWindow: `${ORACLES}/fixture-host-window.ts`,
} as const

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

function put(root: string, rel: string, text: string): void {
  mkdirSync(dirname(join(root, rel)), { recursive: true })
  writeFileSync(join(root, rel), text)
}

const FILES: Record<string, string> = {
  [BRANDS]: [
    'declare const evidenceViewSealTag: unique symbol',
    'declare const attestedExchangeRefTag: unique symbol',
    'declare const attestedTag: unique symbol',
    'declare const claimedTag: unique symbol',
    'export type EvidenceViewSeal = { readonly [evidenceViewSealTag]: true }',
    'export type AttestedExchangeRef = { readonly [attestedExchangeRefTag]: true }',
    'export type Attested<T> = { readonly [attestedTag]: T }',
    'export type Claimed<T> = { readonly [claimedTag]: T }',
    '',
  ].join('\n'),
  [HOST_WINDOW_FILE]: [
    'export interface WindowArm { readonly seq: number }',
    'export function precedes(a: WindowArm, b: WindowArm): boolean { return a.seq < b.seq }',
    '',
  ].join('\n'),
  [SEAL]: [
    "import type { Attested, AttestedExchangeRef, Claimed, EvidenceViewSeal } from '../../../shared/fixture-brands.ts'",
    "import { precedes } from '../support/host-window.ts'",
    'export interface SealInputExchange { readonly seq: number; readonly responseBody: string }',
    'export interface EvidenceView extends EvidenceViewSeal {',
    '  query(x: AttestedExchangeRef): Attested<ReadonlyMap<string, string>>',
    "  order(a: AttestedExchangeRef, b: AttestedExchangeRef): 'before' | 'after'",
    '}',
    'export const ordered = (a: SealInputExchange, b: SealInputExchange): boolean =>',
    '  precedes({ seq: a.seq }, { seq: b.seq }) && a.responseBody !== b.responseBody',
    "export function vetoFromClaim(claimed: Claimed<unknown>): { kind: 'unobserved' } | null {",
    "  return claimed === null ? null : { kind: 'unobserved' }",
    '}',
    '',
  ].join('\n'),
  [PENDING]: [
    'export interface Exchange { readonly seq: number; readonly responseBody: string; readonly query: string }',
    'export const fl = (x: Exchange): number => x.seq',
    '',
  ].join('\n'),
  [NEGATIVES.seqRead]: [
    "import type { Exchange } from './fixture-pending.ts'",
    'export const seqOf = (x: Exchange): number => x.seq',
    "export const bodyOf = (x: Exchange): string => x['responseBody']",
    'export function queryOf(x: Exchange): string {',
    '  const { query } = x',
    '  return query',
    '}',
    '',
  ].join('\n'),
  [NEGATIVES.seqHelper]: [
    "import { fl, type Exchange } from './fixture-pending.ts'",
    'export const before = (a: Exchange, b: Exchange): boolean => fl(a) < fl(b)',
    'export function after(a: Exchange, b: Exchange): boolean {',
    '  const sa = fl(a)',
    '  const sb = fl(b)',
    '  return sa > sb',
    '}',
    '',
  ].join('\n'),
  [NEGATIVES.brandSpread]: [
    "import type { Attested } from '../../../shared/fixture-brands.ts'",
    'export const clone = (att: Attested<number>): object => ({ ...att, value: 1 })',
    'export const copy = (att: Attested<number>): object => Object.assign({}, att)',
    '',
  ].join('\n'),
  [NEGATIVES.vetoNegation]: [
    "import type { Claimed } from '../../../shared/fixture-brands.ts'",
    "import { vetoFromClaim as veto } from '../fixture-view/seal.ts'",
    'export const credited = (c: Claimed<unknown>): boolean => !veto(c)',
    '',
  ].join('\n'),
  [NEGATIVES.hostWindow]: [
    "import { precedes } from '../support/host-window.ts'",
    'export const order = precedes',
    '',
  ].join('\n'),
  [CLEAN]: [
    "import type { AttestedExchangeRef, Claimed } from '../../../shared/fixture-brands.ts'",
    "import { vetoFromClaim, type EvidenceView } from '../fixture-view/seal.ts'",
    'const size = (xs: readonly unknown[]): number => xs.length',
    'export function assess(',
    '  view: EvidenceView,',
    '  a: AttestedExchangeRef,',
    '  b: AttestedExchangeRef,',
    '  claim: Claimed<unknown>,',
    '  payload: Record<string, unknown>,',
    '  gql: { readonly query: string; readonly variables: unknown },',
    '): object {',
    '  const vetoed = vetoFromClaim(claim) !== null',
    '  const decoded = { ...payload }',
    "  const ordered = view.order(a, b) === 'before' && size([payload.query]) < size([gql.query, decoded])",
    '  return { attested: view.query(a), vetoed, ordered }',
    '}',
    '',
  ].join('\n'),
}

function fixtureRepo(
  manifest: readonly string[],
  pending: readonly string[],
  oracleImports: readonly string[] = [],
): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-evfw-'))
  roots.push(root)
  for (const [rel, text] of Object.entries(FILES)) put(root, rel, text)
  put(root, 'scripts/kernel-manifest.json', JSON.stringify({ version: 1, files: manifest }))
  put(
    root,
    'scripts/evidence-view-pending.json',
    JSON.stringify({ version: 1, description: 'fixture', pending, oracleImports }),
  )
  const ownedBySeal = { ownerFile: SEAL }
  const brands = {
    EvidenceViewSeal: ownedBySeal,
    AttestedExchangeRef: ownedBySeal,
    Attested: ownedBySeal,
    Claimed: ownedBySeal,
  }
  put(
    root,
    'scripts/brand-registry.json',
    JSON.stringify({ version: 1, brandsFile: BRANDS, files: [], brands }),
  )
  return root
}

function runCli(args: readonly string[]): { code: number | null; report: FirewallReport } {
  const res = spawnSync(process.execPath, [SCRIPT, '--json', ...args], {
    encoding: 'utf8',
    timeout: 20_000,
  })
  assert.equal(res.error, undefined, String(res.error))
  return { code: res.status, report: JSON.parse(res.stdout) as FirewallReport }
}

describe('C60 EvidenceView TypeChecker firewall (real process, fixture repo)', () => {
  test('rejects all five counterexamples and passes the seal, host-window and clean view code', () => {
    const manifest = [SEAL, HOST_WINDOW_FILE, PENDING, CLEAN, ...Object.values(NEGATIVES)]
    const root = fixtureRepo(manifest, [PENDING])
    const { code, report } = runCli(['--root', root])
    assert.equal(code, 1)
    assert.deepEqual(report.errors, [])
    const byFile = (file: string): string[] =>
      report.violations.filter(v => v.file === file).map(v => v.rule)
    assert.deepEqual(byFile(NEGATIVES.seqRead), [
      'raw-exchange-field',
      'raw-exchange-field',
      'raw-exchange-field',
    ])
    assert.deepEqual(byFile(NEGATIVES.seqHelper), [
      'seq-helper-comparison',
      'seq-helper-comparison',
    ])
    assert.deepEqual(byFile(NEGATIVES.brandSpread), ['brand-spread-clone', 'brand-spread-clone'])
    assert.deepEqual(byFile(NEGATIVES.vetoNegation), ['veto-negation'])
    assert.deepEqual(byFile(NEGATIVES.hostWindow), ['host-window-import'])
    for (const owner of [SEAL, HOST_WINDOW_FILE, CLEAN])
      assert.deepEqual(byFile(owner), [], `false positive in ${owner}`)
    assert.equal(report.violations.length, 9)
    assert.deepEqual(report.pendingDebt, { [PENDING]: 1 })
    assert.equal(report.migratedFiles, manifest.length - 1)
  })

  test('pending ratchet fails on stale entries and --write-pending only shrinks the list', () => {
    const stale = `${ORACLES}/fixture-not-in-manifest.ts`
    const root = fixtureRepo([SEAL, HOST_WINDOW_FILE, PENDING, CLEAN], [CLEAN, stale, PENDING])
    const first = runCli(['--root', root])
    assert.equal(first.code, 1)
    assert.deepEqual(first.report.violations, [])
    assert.deepEqual(first.report.prunablePending, [CLEAN])
    assert.equal(first.report.errors.length, 2)
    assert.ok(
      first.report.errors.some(e => e.includes(stale) && e.includes('not a kernel manifest file')),
    )
    assert.ok(first.report.errors.some(e => e.includes(CLEAN) && e.includes('already clean')))
    const pruned = runCli(['--root', root, '--write-pending'])
    assert.equal(pruned.code, 0)
    const written = JSON.parse(
      readFileSync(join(root, 'scripts/evidence-view-pending.json'), 'utf8'),
    ) as {
      pending: string[]
    }
    assert.deepEqual(written.pending, [PENDING])
    const after = checkKernelEvidenceFirewall({ rootDir: root })
    assert.equal(after.ok, true)
    assert.equal(after.pendingFiles, 1)
  })
})

describe('C60 EvidenceView firewall on the real repo', () => {
  test('is green, every evidence-view manifest file is migrated, and the pending list never grows', () => {
    const report = checkKernelEvidenceFirewall({ rootDir: REPO_ROOT })
    assert.deepEqual(report.violations, [])
    assert.deepEqual(report.errors, [])
    assert.equal(report.ok, true)
    const manifest = (
      JSON.parse(readFileSync(join(REPO_ROOT, 'scripts/kernel-manifest.json'), 'utf8')) as {
        files: string[]
      }
    ).files
    const view = manifest.filter(f => f.startsWith(VIEW_DIR))
    assert.ok(
      view.length >= 3,
      `expected the S1a evidence-view files in the manifest, got ${view.length}`,
    )
    const pending = Object.keys(report.pendingDebt)
    assert.deepEqual(
      pending.filter(f => f.startsWith(VIEW_DIR) || f === HOST_WINDOW_FILE),
      [],
    )
    assert.ok(
      report.pendingFiles <= PENDING_CEILING,
      `pending grew: ${report.pendingFiles} > ${PENDING_CEILING}`,
    )
  })
})

describe('C60 EvidenceView -> kernel oracle fence (rule 6, real process, fixture repo)', () => {
  const ORACLE = `${KERNEL_ORACLES_DIR}fixture-oracle.ts`
  const SUPPORT = 'src/server/kernel/support/fixture-support.ts'
  const VIEW_PENDING = `${EVIDENCE_VIEW_DIR}fixture-pending-view.ts`
  const VIEW_OFF_MANIFEST = `${EVIDENCE_VIEW_DIR}nested/fixture-off-manifest.ts`
  const EDGE_PENDING = `${VIEW_PENDING} -> ${ORACLE}`
  const EDGE_OFF_MANIFEST = `${VIEW_OFF_MANIFEST} -> ${ORACLE}`
  const MANIFEST = [SEAL, HOST_WINDOW_FILE, PENDING, ORACLE, SUPPORT, VIEW_PENDING]
  function fenceRepo(oracleImports: readonly string[]): string {
    const root = fixtureRepo(MANIFEST, [VIEW_PENDING, PENDING], oracleImports)
    put(root, ORACLE, 'export const ORACLE = 1\n')
    put(root, SUPPORT, 'export const SUPPORT = 2\n')
    put(
      root,
      VIEW_PENDING,
      [
        "import { ORACLE } from '../oracles/fixture-oracle.ts'",
        "import { SUPPORT } from '../support/fixture-support.ts'",
        'interface Exchange { readonly seq: number; readonly responseBody: string }',
        'export const s = (x: Exchange): number => x.seq + ORACLE + SUPPORT',
        '',
      ].join('\n'),
    )
    put(
      root,
      VIEW_OFF_MANIFEST,
      "export type Oracle = typeof import('../../oracles/fixture-oracle.ts').ORACLE\n",
    )
    return root
  }

  test('fails every view -> oracle import, pending or off-manifest, and never a view -> support import', () => {
    const { code, report } = runCli(['--root', fenceRepo([])])
    assert.equal(code, 1)
    assert.deepEqual(report.errors, [])
    assert.deepEqual(
      report.violations.map(v => [v.rule, v.file, v.detail]),
      [
        ['kernel-oracle-import', VIEW_PENDING, EDGE_PENDING],
        ['kernel-oracle-import', VIEW_OFF_MANIFEST, EDGE_OFF_MANIFEST],
      ],
    )
    assert.equal(report.pendingDebt[VIEW_PENDING], 1, 'pending debt counts rules 1-5 only')
    assert.deepEqual(report.exemptOracleImports, [])
  })

  test('an exact listed edge exempts it; a stale edge fails until --write-pending prunes it', () => {
    const exempt = runCli(['--root', fenceRepo([EDGE_OFF_MANIFEST, EDGE_PENDING].sort())])
    assert.equal(exempt.code, 0, JSON.stringify(exempt.report.violations))
    assert.deepEqual(exempt.report.exemptOracleImports, [EDGE_OFF_MANIFEST, EDGE_PENDING].sort())
    const stale = `${EVIDENCE_VIEW_DIR}fixture-gone.ts -> ${ORACLE}`
    const root = fenceRepo([EDGE_OFF_MANIFEST, EDGE_PENDING, stale].sort())
    const first = runCli(['--root', root])
    assert.equal(first.code, 1)
    assert.deepEqual(first.report.violations, [])
    assert.deepEqual(first.report.staleOracleImports, [stale])
    assert.ok(first.report.errors.some(e => e.includes(stale) && e.includes('no longer exists')))
    assert.equal(runCli(['--root', root, '--write-pending']).code, 0)
    const written = JSON.parse(
      readFileSync(join(root, 'scripts/evidence-view-pending.json'), 'utf8'),
    ) as { oracleImports: string[] }
    assert.deepEqual(written.oracleImports, [EDGE_OFF_MANIFEST, EDGE_PENDING].sort())
  })

  test('a malformed or non-view / non-oracle exemption is a config error', () => {
    const bad = `${SUPPORT} -> ${ORACLE}`
    const { code, report } = runCli(['--root', fenceRepo([bad, EDGE_PENDING, EDGE_OFF_MANIFEST])])
    assert.equal(code, 1)
    assert.ok(report.errors.some(e => e.includes(bad) && e.includes('must be')))
    assert.ok(report.errors.some(e => e.includes('sorted and unique')))
  })
})

describe('EvidenceView layer placement (scripts/layer-map.json)', () => {
  test('evidence-view and host-window are kernel; there is no separate kernel-view layer', () => {
    const map = loadLayerMap(join(REPO_ROOT, 'scripts/layer-map.json'))
    const resolver = createLayerResolver(map)
    assert.equal(resolver.layerOf(`${VIEW_DIR}fixture-new-view.ts`), 'kernel')
    assert.equal(resolver.layerOf(HOST_WINDOW_FILE), 'kernel')
    assert.equal(resolver.layerOf(`${ORACLES}/fixture-oracle.ts`), 'kernel')
    assert.equal(map.layers['kernel-view'], undefined)
    assert.equal(map.allow['kernel-view'], undefined)
  })

  test('the real repo exempts at most the S1b oracle edges and every one still exists', () => {
    const report = checkKernelEvidenceFirewall({ rootDir: REPO_ROOT })
    assert.deepEqual(report.staleOracleImports, [])
    assert.ok(
      report.exemptOracleImports.length <= ORACLE_IMPORT_CEILING,
      `oracleImports grew: ${report.exemptOracleImports.length} > ${ORACLE_IMPORT_CEILING}`,
    )
    assert.ok(report.exemptOracleImports.every(e => e.startsWith(EVIDENCE_VIEW_DIR)))
  })
})
