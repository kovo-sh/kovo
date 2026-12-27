/**
 * QA-61AB3307A-DUP-QUERY-AND-RECEIPTS: duplicate-query-key and receipt soundness (n4, n5, n12, n13) plus the
 * `localQueryParser` static ban in `scripts/check-kernel-identity-primitives.ts` (real process). Its two
 * scan modules (`scripts/lib/kernel-identity-sites.ts`, `scripts/lib/kernel-query-reads.ts`) are tested directly too.
 *   - n12 `authBypassRequestDifferential`: a later empty duplicate never hides a non-empty control query value.
 *   - n5 `findCapValue`: a `conserved_balance` cap binds only in the balance field's own object scope.
 *   - n13 `requestPlaneParityGap`: swapped values of a repeated query key are a query-plane gap.
 *   - n4 `verifyBooleanRule`: one sealed exchange cited twice never counts as a second stable round.
 */
import assert from 'node:assert/strict'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import {
  authBypassRequestDifferential,
  findCapValue,
} from '../src/server/kernel/receipts/proof-receipt-2.ts'
import { verifyReceipt } from '../src/server/proof-receipt.ts'
import {
  type ReceiptRuleContext,
  verifyBooleanRule,
} from '../src/server/kernel/receipts/proof-receipt-10.ts'
import { requestPlaneParityGap } from '../src/server/kernel/support/signed-url-exchange.ts'
import type { SignedUrlMintExchange } from '../src/server/kernel/support/signed-url-parse.ts'
import {
  BASELINE_FILE,
  MANIFEST_FILE,
  OUTCOME_FILE,
  PRIMITIVE_FILE,
  main,
} from '../scripts/check-kernel-identity-primitives.ts'
import * as cli from '../scripts/check-kernel-identity-primitives.ts'
import {
  SITE_KINDS,
  findIdentitySites,
  normalizeLabel,
} from '../scripts/lib/kernel-identity-sites.ts'
import { findFirstWinsQueryReads, querySites } from '../scripts/lib/kernel-query-reads.ts'
import { runCliInProcess } from './helpers/run-cli-in-process.ts'

const REPO = resolve(dirname(fileURLToPath(import.meta.url)), '..')

const step = (over: Partial<ImpactStep>): ImpactStep => ({
  id: 's',
  arm: 'control',
  method: 'GET',
  status: 401,
  actor: { handle: null } as ImpactStep['actor'],
  ...over,
})

describe('n12 auth_bypass query differential reads every duplicate value (wire order)', () => {
  it('a later empty duplicate no longer hides the non-empty control value the probe swaps', () => {
    const control = step({ pathAndQuery: '/api/doc?id=victim&id=' })
    const probe = step({ arm: 'probe', pathAndQuery: '/api/doc?id=attacker' })
    assert.equal(authBypassRequestDifferential(control, probe), null)
  })
  it('a changed key the probe repeats is ambiguous and fails closed', () => {
    const control = step({ pathAndQuery: '/api/doc' })
    const probe = step({ arm: 'probe', pathAndQuery: '/api/doc?flag=&flag=1' })
    assert.equal(authBypassRequestDifferential(control, probe), null)
  })
  it('an unreadable (malformed percent) query plane fails closed', () => {
    const control = step({ pathAndQuery: '/api/doc' })
    const probe = step({ arm: 'probe', pathAndQuery: '/api/doc?flag=%zz' })
    assert.equal(authBypassRequestDifferential(control, probe), null)
  })
  it('positive control: a single strictly added non-empty query pair still counts', () => {
    const control = step({ pathAndQuery: '/api/doc?page=1' })
    const probe = step({ arm: 'probe', pathAndQuery: '/api/doc?page=1&flag=1' })
    assert.equal(authBypassRequestDifferential(control, probe), 'query')
  })
  it('R3-05: plus-vs-%20 swap, semicolon override, fragment, empty key, case-key swap and trailing space fail closed', () => {
    const cases: readonly [string, string][] = [
      ['/api/doc?scope=team+alpha', '/api/doc?scope=team%20alpha&flag=1'],
      ['/api/doc?tenant=private', '/api/doc?tenant=private&x=1;tenant=public'],
      ['/api/doc?a=1', '/api/doc?a=1&#flag=1'],
      ['/api/doc?=bad', '/api/doc?flag=1'],
      ['/api/doc?ID=victim', '/api/doc?id=victim&flag=1'],
      ['/api/doc?a=1&A=2', '/api/doc?A=1&a=2&flag=1'],
      ['/api/doc?token=abc ', '/api/doc?token=abc&flag=1'],
      ['/api/doc??id=victim', '/api/doc?id=victim&flag=1'],
    ]
    for (const [ctlPq, prbPq] of cases) {
      assert.equal(
        authBypassRequestDifferential(
          step({ pathAndQuery: ctlPq }),
          step({ arm: 'probe', pathAndQuery: prbPq }),
        ),
        null,
        `${ctlPq} -> ${prbPq}`,
      )
    }
  })
})

describe('n5 conserved_balance cap binds only in the balance field scope', () => {
  it('a cap-named field of an unrelated record is never the balance cap', () => {
    const baseline = step({ json: { wallet: { balance: 2 }, page: { limit: 3 } } })
    const post = step({ json: { wallet: { balance: 4 }, page: { limit: 3 } } })
    assert.equal(findCapValue(baseline, post, 'wallet.balance'), null)
    assert.equal(findCapValue(baseline, post, 'wallet.balance', 'page.limit'), null)
  })
  it('a top-level cap does not bind a nested balance', () => {
    const baseline = step({ json: { max: 3, wallet: { balance: 2 } } })
    assert.equal(findCapValue(baseline, baseline, 'wallet.balance'), null)
  })
  it('positive control: a sibling cap in the same object binds', () => {
    const baseline = step({ json: { wallet: { balance: 2, limit: 3 } } })
    const post = step({ json: { wallet: { balance: 4, limit: 3 } } })
    assert.deepEqual(findCapValue(baseline, post, 'wallet.balance'), {
      field: 'wallet.limit',
      value: 3,
    })
  })
  it('R3-05: a changing remaining-capacity counter or one-sided cap field never binds as an invariant cap', () => {
    const dynamicBase = step({ json: { wallet: { used: 1, capacity_remaining: 4 } } })
    const dynamicPost = step({ json: { wallet: { used: 3, capacity_remaining: 2 } } })
    assert.equal(findCapValue(dynamicBase, dynamicPost, 'wallet.used'), null)
    assert.equal(
      findCapValue(dynamicBase, dynamicPost, 'wallet.used', 'wallet.capacity_remaining'),
      null,
    )
    const postOnlyBase = step({ json: { wallet: { used: 1 } } })
    const postOnlyPost = step({ json: { wallet: { used: 3, limit: 2 } } })
    assert.equal(findCapValue(postOnlyBase, postOnlyPost, 'wallet.used'), null)
    assert.equal(findCapValue(postOnlyPost, postOnlyBase, 'wallet.used'), null)
  })
  it('R3-05: an empty-string parent key cap never binds a top-level balance (same-scope empty-key cap still binds)', () => {
    const crossBase = step({ json: { '': { limit: 2 }, used: 1 } })
    const crossPost = step({ json: { '': { limit: 2 }, used: 3 } })
    assert.equal(findCapValue(crossBase, crossPost, 'used'), null)
    assert.equal(findCapValue(crossBase, crossPost, 'used', '.limit'), null)
    const sameBase = step({ json: { '': { limit: 2, used: 1 } } })
    const samePost = step({ json: { '': { limit: 2, used: 3 } } })
    assert.deepEqual(findCapValue(sameBase, samePost, '.used'), { field: '.limit', value: 2 })
  })
  it('R3-05 end-to-end: conserved_balance rejects dynamic capacity_remaining overshoot and confirms constant-cap twin', () => {
    const run = (baseJson: Record<string, unknown>, postJson: Record<string, unknown>) => {
      const mk = (
        id: string,
        seq: number,
        arm: 'control' | 'probe',
        role: string,
        method: 'GET' | 'POST',
        pq: string,
        status: number,
        startedAt: number,
        endedAt: number,
        json: Record<string, unknown>,
        extra: Record<string, unknown> = {},
      ) => {
        const requestHeaders: Record<string, string> = {
          authorization: 'Bearer tok-n5-e2e',
          ...(method === 'POST' ? { 'content-type': 'application/json' } : {}),
        }
        const requestBody = method === 'POST' ? '{"qty":1}' : undefined
        const carrierText = [
          `${method} ${pq}`,
          JSON.stringify(requestHeaders),
          ...(requestBody ? [requestBody] : []),
        ].join('\n')
        return {
          exchangeId: id,
          seq,
          origin: 'http://app.test',
          startedAt,
          endedAt,
          evidenceRole: role,
          carrierText,
          ...extra,
          step: {
            id,
            arm,
            method,
            pathAndQuery: pq,
            status,
            actor: {
              handle: 'alice',
              role: 'member' as const,
              tenant: 't1',
              auth: 'bearer' as const,
              sameSite: null,
            },
            requestHeaders,
            responseHeaders: { 'content-type': 'application/json' },
            body: JSON.stringify(json),
            json,
            ...(requestBody ? { requestBody, requestJson: { qty: 1 } } : {}),
          },
        }
      }
      const entries = [
        mk('b0', 1, 'control', 'baseline_read', 'GET', '/api/wallet', 200, 100, 110, baseJson),
        mk(
          'r1',
          2,
          'probe',
          'burst_1',
          'POST',
          '/api/wallet/add',
          200,
          200,
          250,
          { ok: true },
          { op: 'race', raceBatchId: 'batch-n5' },
        ),
        mk(
          'r2',
          3,
          'probe',
          'burst_2',
          'POST',
          '/api/wallet/add',
          200,
          210,
          260,
          { ok: true },
          { op: 'race', raceBatchId: 'batch-n5' },
        ),
        mk('p0', 4, 'control', 'post_read', 'GET', '/api/wallet', 200, 300, 310, postJson),
        mk('s1', 5, 'control', 'serial_1', 'POST', '/api/wallet/add', 200, 400, 410, { ok: true }),
        mk('s2', 6, 'control', 'serial_2', 'POST', '/api/wallet/add', 200, 420, 430, { ok: true }),
        mk('s3', 7, 'control', 'serial_3', 'POST', '/api/wallet/add', 409, 500, 510, {
          error: 'conflict',
        }),
      ]
      return verifyReceipt(
        {
          vulnClass: 'conserved_balance',
          claimedDelta: 'overshoot',
          exchangeIds: entries.map(e => e.exchangeId),
          oobEventIds: [],
          browserTraceIds: [],
          target: { origin: 'http://app.test', method: 'POST', pathAndQuery: '/api/wallet/add' },
        },
        { entries },
      )
    }
    const fp = run(
      { wallet: { used: 1, capacity_remaining: 4 } },
      { wallet: { used: 3, capacity_remaining: 2 } },
    )
    assert.equal(fp.confirmed, false)
    assert.equal(fp.failureCode, 'remediation_balance_conserved')
    const tp = run({ wallet: { used: 1, limit: 2 } }, { wallet: { used: 3, limit: 2 } })
    assert.equal(tp.confirmed, true)
  })
})

const ex = (pathAndQuery: string): SignedUrlMintExchange => ({
  origin: 'http://127.0.0.1:1',
  method: 'PUT',
  pathAndQuery,
  status: 401,
  requestHeaders: {},
})

describe('n13 request-plane parity keeps per-key wire value order', () => {
  it('swapped values of a repeated query key are a query gap', () => {
    assert.equal(requestPlaneParityGap(ex('/u?t=a&t=b'), ex('/u?t=b&t=a')), 'query')
  })
  it('an unreadable query plane is never parity', () => {
    assert.equal(requestPlaneParityGap(ex('/u?t=%zz'), ex('/u?t=%zz')), 'query')
  })
  it('positive control: distinct keys reordered with the same values are parity', () => {
    assert.equal(requestPlaneParityGap(ex('/u?a=1&t=a'), ex('/u?t=a&a=1')), null)
  })
  it('a query with a repeated key binds as its raw wire text, so reordering it is a gap', () => {
    assert.equal(requestPlaneParityGap(ex('/u?a=1&t=a&t=b'), ex('/u?t=a&t=b&a=1')), 'query')
  })
})

describe('n4 boolean rounds need distinct sealed exchanges', () => {
  it('one exchange cited twice is rejected before any round is read', () => {
    const receipt = {
      vulnClass: 'sqli',
      claimedDelta: 'differential',
      exchangeIds: ['ctl-1', 'prb-1', 'ctl-1', 'prb-1'],
      target: { origin: 'http://127.0.0.1:1', param: 'q' },
    }
    const ctx = {
      receipt,
      rule: 'boolean_differential',
      oracle: {},
      effectiveRunId: undefined,
      entriesById: new Map(),
    } as unknown as ReceiptRuleContext
    const v = verifyBooleanRule(ctx)
    assert.equal(v.confirmed, false)
    assert.match(v.reason, /must not cite duplicate exchange IDs/)
  })
})

// --- static ban: `localQueryParser` (in-process main) -------------------------------------------------------------
const roots: string[] = []
after(() => {
  for (const r of roots) rmSync(r, { recursive: true, force: true })
})
function fixture(files: Record<string, string>): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-lqp-'))
  roots.push(root)
  for (const rel of [PRIMITIVE_FILE, OUTCOME_FILE]) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    copyFileSync(join(REPO, rel), join(root, rel))
  }
  for (const [rel, src] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), src)
  }
  mkdirSync(join(root, 'scripts'), { recursive: true })
  writeFileSync(
    join(root, MANIFEST_FILE),
    JSON.stringify({ version: 1, files: Object.keys(files) }),
  )
  const pins = { anonLabelTable: {}, anonLabelCompare: {}, tolerantIdentity: {} }
  writeFileSync(
    join(root, BASELINE_FILE),
    JSON.stringify({ version: 1, description: 'fixture', primitive: PRIMITIVE_FILE, pins }),
  )
  return root
}
const run = (...args: string[]) => runCliInProcess(main, args)

describe('localQueryParser static ban (scripts/check-kernel-identity-primitives.ts)', () => {
  it('passes on the live repo: n12/n13 parsers are gone, only exact legacy pins remain', async () => {
    const r = await run('--json')
    assert.equal(r.status, 0, r.stderr)
    const report = JSON.parse(r.stdout) as { localQueryParsers: { file: string }[] }
    const files = report.localQueryParsers.map(x => x.file)
    assert.ok(!files.includes('src/server/kernel/receipts/proof-receipt-2.ts'))
    assert.ok(!files.includes('src/server/kernel/support/signed-url-exchange.ts'))
  })
  it('teeth: retired names, keyed folds and last-wins stores over raw pairs fail with file:line', async () => {
    const src = [
      `export function parseQueryMap(q: string) { return q }`,
      `export const canonicalQueryPairs = (q: string) => q`,
      `export const a = (q: string) => Object.fromEntries(new URLSearchParams(q))`,
      `export const b = (q: string) => new Map(q.split('&').map(s => [s, s] as const))`,
      `export function c(q: string) { const o: Record<string, string> = {}; for (const s of q.split('&')) o[s] = s; return o }`,
      `export function d(u: URL) { const m = new Map(); for (const [k, v] of u.searchParams) m.set(k, v); return m }`,
      `export function e(q: string) { const parts = q.split('&'); const o: Record<string, string> = {}; for (const s of parts) o[s] = s; return o }`,
    ].join('\n')
    const r = await run('--root', fixture({ 'src/server/kernel/k.ts': src }))
    assert.equal(r.status, 1, r.stdout)
    assert.match(r.stderr, /k\.ts: 7 localQueryParser site\(s\) > allowed 0/)
    for (const line of [1, 2, 3, 4, 5, 6, 7]) assert.match(r.stderr, new RegExp(`k\\.ts:${line} `))
  })
  it('accumulating, duplicate-testing and codec-owner parsing pass', async () => {
    const src = [
      `export function a(q: string) { const m = new Map<string, string[]>(); for (const [k, v] of new URLSearchParams(q)) m.set(k, [...(m.get(k) ?? []), v]); return m }`,
      `export function b(q: string) { const m = new Map(); for (const s of q.split('&')) { if (m.has(s)) return null; m.set(s, 1) } return m }`,
      `export const c = (q: string) => [...new URLSearchParams(q)].map(([k, v]) => [k, v])`,
    ].join('\n')
    const owner = `export function p(q: string) { const o: Record<string, string> = {}; for (const s of q.split('&')) o[s] = s; return o }`
    const r = await run(
      '--root',
      fixture({
        'src/server/kernel/k.ts': src,
        'src/server/kernel/support/decoded-request-plane.ts': owner,
      }),
    )
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /localQueryParser=0/)
  })
})

/** One violating row per site shape and query bucket beside its clean twin, straight against the two scan modules. */
describe('identity-site and query-reading scans (scripts/lib/kernel-identity-sites.ts, kernel-query-reads.ts)', () => {
  const FILE = 'src/server/kernel/k.ts'
  const ALIASES: ReadonlySet<string> = new Set(['anonymous', 'anon'])

  /** `<line> <kind>` of every identity site. */
  const sites = (lines: readonly string[]): string[] =>
    findIdentitySites(FILE, lines.join('\n'), ALIASES).map(s => `${s.line} ${s.kind}`)
  /** The 1-based line of every row, tagged with `kind`: "each row is exactly one site". */
  const each = (lines: readonly string[], kind: string): string[] =>
    lines.map((_, i) => `${i + 1} ${kind}`)

  const TABLES = [
    `const t1 = ['anon', 'x']`,
    `const t2 = new Set([' Anonymous '])`,
    `const t3 = /^(?:anon|guest)$/`,
  ]
  const COMPARES = [
    `const c1 = p === 'anon'`,
    `const c2 = 'anonymous' != p`,
    `switch (p) { case 'anon': break }`,
  ]
  const TOLERANT = [
    `const i1 = a.tenantId && b.tenantId && a.tenantId !== b.tenantId`,
    `const i2 = !a.ownerId || !b.ownerId || a.ownerId === b.ownerId`,
    `const i3 = (a.actor ?? '') === b.actor`,
    `const i4 = (a.handle || '') !== (b.handle || '')`,
    `const i5 = Boolean(victimActor) && victimActor !== other`,
    `const i6 = x.handle != null && String(x.handle).trim() !== y`,
    `const i7 = x['ownerId'].length > 0 && x['ownerId'] !== y`,
    `const i8 = x.actor === '' || (x.actor === y)`,
    `const i9 = null == x.actor || x.actor === y`,
  ]

  it('anonLabelTable / anonLabelCompare: every ad-hoc label shape is a site at its line', () => {
    assert.deepEqual(sites(TABLES), each(TABLES, 'anonLabelTable'))
    assert.deepEqual(sites(COMPARES), each(COMPARES, 'anonLabelCompare'))
  })

  it('tolerantIdentity: every blank-tolerant comparison is a site at its line', () => {
    assert.deepEqual(sites(TOLERANT), each(TOLERANT, 'tolerantIdentity'))
  })

  it('identity clean twins: typed tags, other labels and fail-closed comparisons are no site', () => {
    assert.deepEqual(
      sites([
        `const a1 = p.kind === 'anonymous'`,
        `const a2 = ['admin', 'canon']`,
        `const a3 = /^canonical$/`,
        `const b1 = a.tenantId !== b.tenantId`,
        `const b2 = !a.tenantId || a.tenantId !== b.tenantId`,
        `const b3 = a.tenantId && a.tenantId === b.tenantId`,
        `const b4 = (a.tenantId ?? '') !== b.tenantId`,
        `const b5 = a.name && a.name !== b.name`,
        `const b6 = other && a.tenantId !== b.tenantId`,
        `const b7 = a.tenantId.length > 1 && a.tenantId !== b.tenantId`,
      ]),
      [],
    )
    assert.equal(normalizeLabel(' Anon '), 'anon')
  })

  const READS = [
    `const r1 = new URLSearchParams(q).get('id')`,
    `const r2 = u.searchParams['get']('id')`,
    `const r3 = (sp: URLSearchParams) => sp.get('id')`,
  ]
  const MAPS = [
    `for (const [k, v] of new URLSearchParams(q)) o[k.toLowerCase()] = v`,
    `for (const [k, v] of u.searchParams) { const lk = k.toUpperCase(); m.set(lk, v) }`,
  ]
  const PARSERS = [
    `function parseQueryMap() {}`,
    `const p2 = Object.fromEntries(new URLSearchParams(q))`,
    `const p3 = new Map(q.split('&').map(f))`,
    `for (const s of q.split('&')) o[s] = s`,
    `for (const [k, v] of Array.from(u.searchParams)) m.set(k, v)`,
  ]
  const linesOf = (rows: readonly { readonly line: number }[]): number[] => rows.map(r => r.line)

  it('querySites: each bucket takes its own shapes, and a map is never also a parser', () => {
    const s = querySites(FILE, [...READS, ...MAPS, ...PARSERS].join('\n'))
    assert.deepEqual(linesOf(s.reads), [1, 2, 3])
    assert.deepEqual(linesOf(s.maps), [4, 5])
    assert.deepEqual(linesOf(s.parsers), [6, 7, 8, 9, 10])
    assert.deepEqual(linesOf(findFirstWinsQueryReads(FILE, READS.join('\n'))), [1, 2, 3])
  })

  it('querySites clean twins: lossless reads, tested or accumulated keys and the codec owner', () => {
    const clean = [
      `const a = new URLSearchParams(q).getAll('id')`,
      `const b = m.get('id')`,
      `for (const [k, v] of u.searchParams) { const lk = k.toLowerCase(); if (m.has(lk)) break; m.set(lk, v) }`,
      `for (const [k, v] of u.searchParams) m.set(k, [...(m.get(k) ?? []), v])`,
      `for (const [k, v] of u.searchParams) { if (k in o) break; o[k] = v }`,
      `for (const s of q.split(';')) o[s] = s`,
    ].join('\n')
    assert.deepEqual(querySites(FILE, clean), { reads: [], maps: [], parsers: [] })
    const owner = 'src/server/kernel/support/decoded-request-plane.ts'
    assert.deepEqual(querySites(owner, PARSERS.join('\n')).parsers, [])
  })

  it('the check re-exports the moved public symbols', () => {
    assert.equal(cli.SITE_KINDS, SITE_KINDS)
    assert.equal(cli.findIdentitySites, findIdentitySites)
    assert.equal(cli.findFirstWinsQueryReads, findFirstWinsQueryReads)
  })

  it('one tree with every kind and bucket fails naming each planted line', async () => {
    const planted = [...TABLES, ...COMPARES, ...TOLERANT, ...READS, ...MAPS, ...PARSERS]
    const r = await run('--root', fixture({ [FILE]: planted.join('\n') }))
    assert.equal(r.status, 1, r.stdout)
    const reported = [...r.stderr.matchAll(/k\.ts:(\d+) /g)].map(m => Number(m[1]))
    assert.deepEqual(
      reported.sort((x, y) => x - y),
      planted.map((_, i) => i + 1),
    )
    for (const [kind, n] of Object.entries({
      anonLabelTable: TABLES.length,
      anonLabelCompare: COMPARES.length,
      tolerantIdentity: TOLERANT.length,
      firstWinsQueryRead: READS.length,
      lossyQueryMap: MAPS.length,
      localQueryParser: PARSERS.length,
    }))
      assert.match(r.stderr, new RegExp(`k\\.ts: ${n} ${kind} site\\(s\\)`))
  })
})
