/**
 * C60-FINAL-PRE-SEAL-ALLOWLIST: the three pre-seal producers (host fact log, fact-graph builder, oracle fact adapter)
 * are the only files waived from the EvidenceView firewall, each from exactly its listed rules.
 *
 * 1. The allowlist is exactly 3 files with their minimal waivers.
 * 2. Real repo: green; `tenancy-visibility.ts` is neither pending nor allowlisted (0 findings) and no producer is pending.
 * 3. In-process `main`, fixture repo: a raw read in a non-allowlisted file still fails; an allowlisted file still fails every
 *    rule it is not waived from; a waiver its file no longer needs fails until narrowed.
 * 4. Corpus `r305-c60-pre-seal-visibility-adapter-fp` `preSealAdapterPins`: the tenancy oracle reads the victim's
 *    object-body grant (projected by the adapter) as a share/grant, its grant-free clean twin confirms, and the adapter
 *    seam (re-export parity, anon ports, header-key port, repeat dedup / conflict) holds.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'

import {
  checkKernelEvidenceFirewall,
  HOST_WINDOW_FILE,
  main,
  PRE_SEAL_PRODUCER_ALLOWLIST,
  type FirewallReport,
} from '../scripts/check-kernel-evidence-firewall.ts'
import {
  buildOracleFactGraphWith,
  type OracleExchangeLike,
} from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { hasQueryConflict } from '../src/server/kernel/support/canary-object-custody.ts'
import { sameRequestPlane } from '../src/server/kernel/oracles/tenancy-peer-unauth.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { isAnonExchange } from '../src/server/kernel/support/tenant-identity.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-c60-pre-seal-visibility-adapter-fp'
const HOST_FACT_LOG = 'src/server/host-fact-log.ts'
const BUILDER = 'src/server/kernel/fact-graph/builder.ts'
const ADAPTER = 'src/server/kernel/fact-graph/oracle-fact-adapter.ts'
const VISIBILITY = 'src/server/kernel/support/share-grant-visibility.ts'

describe('C60-FINAL pre-seal producer allowlist', () => {
  test('is exactly the 3 pre-seal producers with their minimal waivers', () => {
    assert.equal(PRE_SEAL_PRODUCER_ALLOWLIST.size, 3)
    const waivers = Object.fromEntries(
      [...PRE_SEAL_PRODUCER_ALLOWLIST].map(([f, rules]) => [f, [...rules].sort()]),
    )
    assert.deepEqual(waivers, {
      [HOST_FACT_LOG]: ['raw-exchange-field'],
      [BUILDER]: ['host-window-import', 'raw-exchange-field'],
      [ADAPTER]: ['raw-exchange-field'],
    })
  })

  test('real repo: green, tenancy-visibility has 0 findings, no producer is pending', () => {
    const report = checkKernelEvidenceFirewall({ rootDir: REPO_ROOT })
    assert.equal(report.ok, true, JSON.stringify([report.violations, report.errors]))
    const pending = Object.keys(report.pendingDebt)
    for (const f of [VISIBILITY, HOST_FACT_LOG, BUILDER, ADAPTER])
      assert.ok(!pending.includes(f), `${f} must not be pending`)
    assert.ok(!PRE_SEAL_PRODUCER_ALLOWLIST.has(VISIBILITY))
    assert.deepEqual(
      report.violations.filter(v => v.file === VISIBILITY),
      [],
    )
    assert.deepEqual(
      Object.keys(report.preSealWaived).sort(),
      [HOST_FACT_LOG, ADAPTER, BUILDER].sort(),
    )
    for (const [f, n] of Object.entries(report.preSealWaived))
      assert.ok(n > 0, `${f}: stale waiver`)
  })
})

const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})

describe('C60-FINAL pre-seal allowlist stays fail-closed (in-process main, fixture repo)', () => {
  const BRANDS = 'src/shared/fixture-brands.ts'
  const SEAL = 'src/server/kernel/fixture-view/seal.ts'
  const RAW = 'src/server/kernel/oracles/fixture-raw-read.ts'
  const EXCHANGE =
    'export interface Exchange { readonly seq: number; readonly responseBody: string }'
  const FILES: Record<string, string> = {
    [BRANDS]: [
      'declare const evidenceViewSealTag: unique symbol',
      'declare const claimedTag: unique symbol',
      'export type EvidenceViewSeal = { readonly [evidenceViewSealTag]: true }',
      'export type Claimed<T> = { readonly [claimedTag]: T }',
    ].join('\n'),
    [HOST_WINDOW_FILE]:
      'export const precedes = (a: { seq: number }, b: { seq: number }): boolean => a.seq < b.seq',
    [SEAL]: [
      "import type { Claimed } from '../../../shared/fixture-brands.ts'",
      "export function vetoFromClaim(c: Claimed<unknown>): { kind: 'unobserved' } | null {",
      "  return c === null ? null : { kind: 'unobserved' }",
      '}',
    ].join('\n'),
    [RAW]: [EXCHANGE, 'export const seqOf = (x: Exchange): number => x.seq'].join('\n'),
    [ADAPTER]: [
      "import type { Claimed } from '../../../shared/fixture-brands.ts'",
      "import { vetoFromClaim } from '../fixture-view/seal.ts'",
      EXCHANGE,
      'export const project = (x: Exchange): number => x.seq',
      'export const credited = (c: Claimed<unknown>): boolean => !vetoFromClaim(c)',
    ].join('\n'),
    [BUILDER]: [EXCHANGE, 'export const bodyOf = (x: Exchange): string => x.responseBody'].join(
      '\n',
    ),
  }

  test('non-allowlisted raw reads, unwaived rules and stale waivers all fail', async () => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-c60-preseal-'))
    roots.push(root)
    const put = (rel: string, text: string): void => {
      mkdirSync(dirname(join(root, rel)), { recursive: true })
      writeFileSync(join(root, rel), `${text}\n`)
    }
    for (const [rel, text] of Object.entries(FILES)) put(rel, text)
    put(
      'scripts/kernel-manifest.json',
      JSON.stringify({ version: 1, files: [SEAL, HOST_WINDOW_FILE, RAW, ADAPTER, BUILDER] }),
    )
    put(
      'scripts/evidence-view-pending.json',
      JSON.stringify({ version: 1, description: 'fixture', pending: [], oracleImports: [] }),
    )
    const brands = { EvidenceViewSeal: { ownerFile: SEAL }, Claimed: { ownerFile: SEAL } }
    put(
      'scripts/brand-registry.json',
      JSON.stringify({ version: 1, brandsFile: BRANDS, files: [], brands }),
    )

    const res = await runCliInProcess(main, ['--json', '--root', root])
    assert.equal(res.status, 1, res.stderr)
    const report = JSON.parse(res.stdout) as FirewallReport
    const got = report.violations.map(v => `${v.file}:${v.rule}`).sort()
    assert.deepEqual(got, [`${ADAPTER}:veto-negation`, `${RAW}:raw-exchange-field`].sort())
    assert.deepEqual(report.preSealWaived, { [ADAPTER]: 1, [BUILDER]: 1 })
    assert.deepEqual(report.errors, [
      `PRE_SEAL_PRODUCER_ALLOWLIST: '${BUILDER}' no longer needs its 'host-window-import' waiver (narrow it)`,
    ])
  })
})

interface CorpusExchange {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly responseHeaders: Readonly<Record<string, string>>
  readonly body: string
  readonly requestJson?: unknown
}
interface CorpusCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly personas: readonly {
    readonly handle: string
    readonly role: string
    readonly tenant: string
    readonly headerName: string
    readonly headerValue: string
  }[]
  readonly exchanges: readonly CorpusExchange[]
  readonly preSealAdapterPins: {
    readonly origin: string
    readonly victimCanary: string
    readonly expectedRejectedBy: string
    readonly cleanTwinDrops: string
    readonly anonTenantActors: readonly {
      readonly actorPersona: string
      readonly actorTenant: string
    }[]
    readonly headerCaseRepeat: {
      readonly a: Readonly<Record<string, string>>
      readonly b: Readonly<Record<string, string>>
    }
    readonly conflictingRepeat: {
      readonly exchangeId: string
      readonly seq: number
      readonly statusA: number
      readonly statusB: number
    }
  }
}

describe(`C60-FINAL pre-seal adapter pins (${CASE_ID})`, () => {
  const c = JSON.parse(
    readFileSync(join(REPO_ROOT, 'tests', 'parity', 'corpus', `${CASE_ID}.json`), 'utf8'),
  ) as CorpusCase
  const pins = c.preSealAdapterPins
  const toExchange = (ex: CorpusExchange, seq: number): TenancyCanaryExchange => {
    const p = ex.persona ? c.personas.find(x => x.handle === ex.persona) : undefined
    return {
      exchangeId: ex.id,
      seq,
      origin: pins.origin,
      method: ex.method,
      path: ex.pathAndQuery,
      requestHeaders: p ? { [p.headerName]: p.headerValue } : {},
      ...(ex.requestJson !== undefined ? { requestBody: ex.requestJson } : {}),
      status: ex.status,
      responseHeaders: ex.responseHeaders,
      responseBody: ex.body,
      actorPersona: p?.handle ?? null,
      actorTenant: p?.tenant ?? null,
      actorRole: p?.role ?? null,
    }
  }
  const xs = c.exchanges.map((ex, i) => toExchange(ex, i + 1))
  const by = (id: string): TenancyCanaryExchange => {
    const ex = xs.find(x => x.exchangeId === id)
    assert.ok(ex, `${CASE_ID}: no exchange ${id}`)
    return ex
  }
  const ports = {
    isAnon: isAnonExchange,
    headerKey: (h?: Readonly<Record<string, string>>) => h ?? null,
  }

  test('is a covering FP case for the adapter and the oracle', () => {
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
    assert.ok([ADAPTER, VISIBILITY].every(file => c.covers.files.includes(file)))
  })

  test('the projected object-body grant rejects as a share/grant; the grant-free twin confirms (now an open policy, Tier 2)', () => {
    const run = (transcript: readonly TenancyCanaryExchange[]) =>
      judgeRecordedTenancy({
        mode: 'read',
        victimCanary: pins.victimCanary,
        hostMintLedger: [
          {
            canary: pins.victimCanary,
            ownerPersona: by('seed').actorPersona ?? '',
            ownerTenant: by('seed').actorTenant ?? '',
            purpose: 'victim_seed',
            mintedInExchangeId: 'seed',
          },
        ],
        victimSetupExchange: by('seed'),
        probeExchange: by('prb'),
        anonExchanges: [by('anon')],
        controlExchanges: [],
        transcript,
        priorRunGrants: [],
      })
    const fp = run([by(pins.cleanTwinDrops)])
    assert.equal(fp.confirmed, false)
    assert.equal(fp.rejectedBy, 'effect_policy_open', fp.reason)
    const twin = run([])
    assert.equal(twin.rejectedBy, 'effect_policy_open', twin.reason)
  })

  test('re-export parity, anon port, header-key port and repeat dedup / conflict', () => {
    const viaOracle = buildOracleFactGraph(xs)
    const viaAdapter = buildOracleFactGraphWith(xs, {
      isAnon: isAnonExchange,
      headerKey: h =>
        h
          ? Object.fromEntries(Object.entries(h).map(([k, v]) => [k.trim().toLowerCase(), v]))
          : null,
    })
    assert.deepEqual(viaOracle.exchanges, viaAdapter.exchanges)
    const grant = viaOracle.exchangesById.get(oracleFactId(by(pins.cleanTwinDrops)))
    assert.ok(grant, 'grant fact missing')
    assert.deepEqual(grant.requestJson, by(pins.cleanTwinDrops).requestBody)
    assert.equal(typeof grant.requestBody, 'string')

    for (const actor of pins.anonTenantActors) {
      const g = buildOracleFactGraphWith([{ ...by('prb'), ...actor }], ports)
      assert.equal(g.exchanges[0]?.actorPersona, null)
      assert.equal(g.exchanges[0]?.tenant, null)
    }

    const { exchangeId, seq, statusA, statusB } = pins.conflictingRepeat
    const base: OracleExchangeLike = { ...by('prb'), exchangeId, seq, status: statusA }
    const withHeaders = (h: Readonly<Record<string, string>>): OracleExchangeLike => ({
      ...base,
      responseHeaders: h,
    })
    const { a, b } = pins.headerCaseRepeat
    const folded = buildOracleFactGraph([withHeaders(a), withHeaders(b)])
    assert.equal(folded.exchanges.length, 1, 'oracle header-key port folds case/space repeats')
    assert.deepEqual(folded.integrity.duplicateExchangeIds, [])
    const raw = buildOracleFactGraphWith([withHeaders(a), withHeaders(b)], ports)
    assert.deepEqual(
      raw.integrity.duplicateExchangeIds,
      [`${exchangeId}#${seq}`],
      'adapter adds no folding',
    )

    const conflict = buildOracleFactGraph([base, { ...base, status: statusB }])
    assert.deepEqual(conflict.integrity.duplicateExchangeIds, [`${exchangeId}#${seq}`])
    assert.equal(buildOracleFactGraph([base, { ...base }]).exchanges.length, 1)
  })
})

describe('C60-FINAL pre-seal adapter keeps repeated query keys (cycle d4b5d17c7 n4/n8)', () => {
  const rawPorts = {
    isAnon: () => false,
    headerKey: (h?: Readonly<Record<string, string>>) => h ?? null,
  }
  const ex = (path: string, query?: Readonly<Record<string, string>>): OracleExchangeLike => ({
    exchangeId: 'q1',
    seq: 1,
    origin: 'http://127.0.0.1:1',
    method: 'GET',
    path,
    ...(query ? { query } : {}),
    status: 200,
    actorPersona: 'alice',
    actorTenant: 't1',
  })
  const pathOf = (x: OracleExchangeLike): string | undefined =>
    buildOracleFactGraphWith([x], rawPorts).exchanges[0]?.pathAndQuery

  test('ordered duplicate pairs on the path survive the folded last-wins record', () => {
    assert.equal(pathOf(ex('/items?team=a&team=b', { team: 'b' })), '/items?team=a&team=b')
  })

  test('folded record still fills keys the path does not carry', () => {
    assert.equal(pathOf(ex('/items', { team: 'a', page: '2' })), '/items?team=a&page=2')
    assert.equal(pathOf(ex('/items?x=1&x=2', { x: '2', page: '2' })), '/items?x=1&x=2&page=2')
  })
})

describe('R3-05 r305-c60-fact-adapter-path-record-query-conflict-fp: path/record query disagreement fails closed', () => {
  const id = 'r305-c60-fact-adapter-path-record-query-conflict-fp'
  const c = JSON.parse(
    readFileSync(join(REPO_ROOT, 'tests', 'parity', 'corpus', `${id}.json`), 'utf8'),
  ) as {
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly pathRecordQueryPins: {
      readonly origin: string
      readonly pathname: string
      readonly key: string
      readonly pathValue: string
      readonly recordValue: string
      readonly repeatedPathValues: readonly string[]
      readonly expectedConflictTarget: string
    }
  }
  const p = c.pathRecordQueryPins
  const ex = (path: string, query: Readonly<Record<string, string>>): TenancyCanaryExchange => ({
    exchangeId: 'prb',
    seq: 1,
    origin: p.origin,
    method: 'GET',
    path,
    query,
    requestHeaders: { authorization: 'Bearer parity-flow-mallory-token' },
    status: 200,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"id":"note_a1"}',
    actorPersona: 'mallory',
    actorTenant: 'tenant-b',
    actorRole: 'member',
  })
  const target = (x: TenancyCanaryExchange): string | undefined =>
    buildOracleFactGraph([x]).exchanges[0]?.pathAndQuery
  const onPath = `${p.pathname}?${p.key}=${p.pathValue}`
  const disagree = ex(onPath, { [p.key]: p.recordValue })
  const consistent = ex(onPath, { [p.key]: p.pathValue })

  test('is a rejecting FP case', () => {
    assert.equal(c.side, 'fp')
    assert.equal(c.expected.confirmed, false)
  })

  test('a record value the path contradicts stays visible as a repeated key and vetoes', () => {
    assert.equal(target(disagree), p.expectedConflictTarget)
    assert.equal(hasQueryConflict(disagree), true)
    const f = buildOracleFactGraph([disagree]).exchanges[0]!
    const g = buildOracleFactGraph([consistent]).exchanges[0]!
    assert.equal(sameRequestPlane(disagree, f, consistent, g), false)
  })

  test('clean twin: a consistent record appends nothing and stays conflict-free', () => {
    assert.equal(target(consistent), onPath)
    assert.equal(hasQueryConflict(consistent), false)
    const g = buildOracleFactGraph([consistent]).exchanges[0]!
    assert.equal(sameRequestPlane(consistent, g, consistent, g), true)
    const dup = `${p.pathname}?${p.repeatedPathValues.map(v => `${p.key}=${v}`).join('&')}`
    assert.equal(target(ex(dup, { [p.key]: p.repeatedPathValues.at(-1)! })), dup)
  })
})
