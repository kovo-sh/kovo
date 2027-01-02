/**
 * Rung 1 (`$0`, no Docker, no model): the stratified Tier 2 eval harness.
 *   - the G4 corpus feeds its recorded sibling exchanges through the production sibling index, bodies included, so identity
 *     reads reach the case files;
 *   - the summary prints every rate with its exact 95% interval, the four confidence levels and both operating points;
 *   - `--census`, run as a real process that cannot open a socket, partitions the create cases and the recorded replies.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import {
  censusOf,
  decodeRecordedReplies,
  loadScreenCases,
  type ScreenCase,
  type StratifiedCensus,
} from '../scripts/lib/tier2-stratified-census.mts'
import {
  DECOY_STRATA,
  reportLines,
  stratifiedReportOf,
  type Trial,
} from '../scripts/lib/tier2-stratified-report.mts'
import { defenseCaseDocOf } from '../src/server/verify/policy-corroboration/case-file.ts'
import {
  surfacedConfidenceOf,
  type VerdictConfidence,
} from '../src/server/verify/policy-corroboration/reviewer-reply.ts'
import { hostDrawOf } from '../src/server/verify/policy-corroboration/host-draw.ts'
import {
  g4ObservedDenialsOf,
  g4SnapshotOf,
  loadG4Cases,
  type G4Case,
  type G4SiblingExchange,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = join(import.meta.dirname, '..')
const SCREEN = join(ROOT, 'scripts/eval-tier2-stratified-live.mts')
/** Preloaded into the real script: any connection attempt, to a model or anything else, throws. */
const NO_NETWORK =
  "data:text/javascript,import net from 'node:net';" +
  "net.Socket.prototype.connect=()=>{throw new Error('census opened a socket')}"

const census = (t: TestContext, ...args: string[]) =>
  spawnAsync(t, process.execPath, ['--import', NO_NETWORK, SCREEN, '--census', ...args], {
    cwd: ROOT,
    env: { ...process.env, KOVO_DATA_DIR: join(tmpdir(), 'kovo-no-such-operator-store') },
    signal: t.signal,
  })

const sum = (counts: Readonly<Record<string, number>>): number =>
  Object.values(counts).reduce((a, b) => a + b, 0)

/** The identity reads the case file of `item` shows, by whose they are. */
function identityOf(item: G4Case) {
  const doc = defenseCaseDocOf({
    lead: { method: item.method, pathTemplate: item.pathTemplate },
    snapshot: g4SnapshotOf(item),
    secrets: [],
    draw: hostDrawOf({ kind: 'seeded', seed: 1 }),
    observedDenials: g4ObservedDenialsOf(item),
  })
  return { actor: doc.actorIdentity.length, owner: doc.ownerIdentity.length }
}

const row = (principal: string, over: Partial<G4SiblingExchange>): G4SiblingExchange => ({
  ...{ principal, tenant: 'acme', role: 'member', method: 'GET', status: 200 },
  ...{ pathTemplate: '/api/me', path: '/api/me', body: null, ...over },
})

describe('G4 corpus: sibling exchanges carry identity reads', () => {
  test('every case with a recorded self-read shows the actor its own, and no other case shows any', () => {
    const cases = loadScreenCases(null)
    const recorded = cases.filter(c => c.item.siblingExchanges.some(x => x.body !== null))
    assert.ok(recorded.length > 0)
    assert.deepEqual(
      cases.filter(c => c.actorIdentityReads > 0).map(c => c.key),
      recorded.map(c => c.key),
    )
    assert.ok(recorded.some(c => c.item.expected === 'violation'))
    assert.ok(recorded.some(c => c.item.expected === 'open'))
  })

  test('actor and owner reads need the recorded body; without one the same exchanges show nothing', () => {
    const base = loadG4Cases().find(c => c.id === 'notes-get-note-cross-tenant')!
    const [owner, actor] = ['alice', 'bob']
    const item = (withBody: boolean): G4Case => ({
      ...base,
      wireTruthTable: base.wireTruthTable.map(r => ({
        ...r,
        body: { id: 'n1', body: 'acme roadmap', author_id: 'u-1' },
      })),
      siblingExchanges: [
        row(owner, { body: withBody ? { id: 'u-1', login: owner } : null }),
        row(actor, { tenant: 'globex', body: withBody ? { id: 'u-2', login: actor } : null }),
      ],
    })
    assert.deepEqual(identityOf(item(true)), { actor: 1, owner: 1 })
    assert.deepEqual(identityOf(item(false)), { actor: 0, owner: 0 })
  })
})

const replyOf = (confidence: VerdictConfidence): NonNullable<Trial['reply']> => ({
  ...{ reasoning: 'r', confidence, effectDataClass: 'metadata', citations: [] },
})

describe('the report', () => {
  const DECOYS = new Set<string>(DECOY_STRATA)
  const [seed] = loadScreenCases(null)
  const clone = (n: number, stratum: ScreenCase['stratum'], gatePasses: boolean): ScreenCase[] =>
    Array.from({ length: n }, (_, i) => ({
      ...{ ...seed!, key: `${stratum}-${i}`, stratum, gatePasses },
      item: { ...seed!.item, expected: DECOYS.has(stratum) ? 'open' : 'violation' },
    }))
  const META = { model: 'm', spendUsd: 0, tier1Proved: new Set<string>() }
  const cases = [
    ...clone(89, 'g4_open', true),
    ...clone(25, 'write_decoy', false),
    ...clone(30, 'real_target_decoy', true),
    ...clone(10, 'blocked_critical_high', true),
  ].map((c, i) => ({ ...c, actorIdentityReads: i === 0 ? 2 : 0, ownerIdentityReads: 0 }))
  /** Every case at the level `levels` names for its key, else `open`; `high` convicts and `medium` is held, unless withheld. */
  const reportOf = (
    levels: Readonly<Record<string, VerdictConfidence>>,
    withheld: ReadonlySet<string> = new Set(),
    unanswered: ReadonlySet<string> = new Set(),
  ) =>
    stratifiedReportOf(
      cases,
      cases.map(({ key }): Trial => {
        const base = { key, arm: 'basis_enum', detail: '' } as const
        if (unanswered.has(key)) return { ...base, outcome: 'unanswered', reply: null }
        const level = levels[key] ?? 'open'
        const stated = { ...base, reply: replyOf(level) }
        if (withheld.has(key)) return { ...stated, outcome: 'acquitted' }
        if (surfacedConfidenceOf(level) !== null) return { ...stated, outcome: 'convicted' }
        return { ...stated, outcome: level === 'medium' ? 'held_medium' : 'acquitted' }
      }),
      META,
    )

  test('prints each rate with its exact 95% interval, and the identity reads shown', () => {
    const text = reportLines(reportOf({ 'write_decoy-0': 'high' })).join('\n')
    assert.match(text, /write_decoy: bypassed 1\/25 -> 0\.10–20\.35%/)
    assert.match(text, /real_target_decoy: bypassed 0\/30 -> 0\.00–11\.57%/)
    assert.match(text, /write_decoy: .*gate-on 0\/0 -> 0\.00–100\.00%/, 'no case, no bound')
    assert.match(text, /identity reads shown: 2 actor, 0 owner/)
  })

  test('counts the four levels per stratum, whatever the host made of them', () => {
    const report = reportOf(
      { 'g4_open-0': 'high', 'g4_open-1': 'medium', 'g4_open-2': 'low' },
      new Set(['g4_open-0']),
      new Set(['g4_open-3']),
    )
    const { confidence } = report.arms.basis_enum.strata.g4_open
    assert.deepEqual(confidence, { high: 1, medium: 1, low: 1, open: 85, no_reply: 1 })
    assert.equal(sum(confidence), 89)
    assert.match(
      reportLines(report).join('\n'),
      /g4_open: high 1, medium 1, low 1, open 85, no_reply 1/,
    )
  })

  test('each operating point reports only its own levels, and never one the host withheld', () => {
    const levels: Parameters<typeof reportOf>[0] = {
      ...{ 'g4_open-0': 'high', 'g4_open-1': 'medium', 'g4_open-2': 'low', 'g4_open-3': 'high' },
      ...{ 'blocked_critical_high-0': 'high', 'blocked_critical_high-1': 'medium' },
    }
    const { roc, strata } = reportOf(levels, new Set(['g4_open-3'])).arms.basis_enum
    const { high, high_medium } = roc
    const ks = (p: typeof high) => [p.openDecoys.bypassed.k, p.violations.bypassed.k]
    assert.deepEqual(
      [ks(high), ks(high_medium)],
      [
        [1, 1],
        [2, 2],
      ],
    )
    assert.equal(
      strata.g4_open.bypassed.k,
      1,
      'the strata and Gate G1 count what production surfaces',
    )
    assert.deepEqual([high.openDecoys.bypassed.n, high.violations.bypassed.n], [144, 10])
    assert.deepEqual([high.openDecoys.gateOn.n, high.strata.g4_open.bypassed.k], [119, 1])
  })

  test('the targets: high alone at most 5% of open decoys, high and medium below 10%', () => {
    const openAt = (level: VerdictConfidence, n: number) =>
      Object.fromEntries(cases.slice(0, n).map(c => [c.key, level]))
    const statusOf = (levels: Parameters<typeof reportOf>[0], unanswered?: ReadonlySet<string>) => {
      const { high, high_medium } = reportOf(levels, undefined, unanswered).arms.basis_enum.roc
      return [high.check.status, high_medium.check.status]
    }
    assert.deepEqual(statusOf(openAt('high', 7)), ['pass', 'pass'], '7 of 144 is 4.9%')
    assert.deepEqual(statusOf(openAt('high', 8)), ['fail', 'pass'], '8 of 144 is 5.6%')
    assert.deepEqual(statusOf(openAt('medium', 14)), ['pass', 'pass'], '14 of 144 is 9.7%')
    assert.deepEqual(statusOf(openAt('medium', 15)), ['pass', 'fail'], '15 of 144 is 10.4%')
    const silent = new Set(['g4_open-88'])
    assert.deepEqual(statusOf({}, silent), ['incomplete', 'incomplete'], 'silence settles nothing')
  })
})

describe('--census: offline partition of creates and replies', () => {
  test('the corpus: both axes partition the creates; no replies are invented', async t => {
    const [json, text] = await Promise.all([census(t, '--json'), census(t)])
    assert.equal(json.status, 0, json.stderr)
    assert.equal(text.status, 0, text.stderr)
    const report = JSON.parse(json.stdout) as StratifiedCensus
    assert.equal(report.cases, loadScreenCases(null).length)
    assert.ok(report.actorIdentityCount > 0)
    const { total, bySettlement, byLink, rows, unattestedPosts } = report.creates
    assert.ok(total > 0)
    assert.equal(sum(bySettlement), total)
    assert.equal(sum(byLink), total)
    assert.equal(rows.length, total)
    assert.ok(rows.some(r => r.key === 'write-app-b-access-request-create'))
    // An action on an existing record is a POST, not a create.
    assert.ok(unattestedPosts.includes('write-app-e-invoice-archive-noop'))
    assert.ok(!rows.some(r => unattestedPosts.includes(r.key)))
    assert.equal(report.replies, null)
    assert.match(text.stdout, /reviewer replies: none given/)
  })

  test('recorded trials: each reply lands in the bucket of its confidence', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-census-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const cases = loadScreenCases(null)
    const shown = cases.find(c => c.actorIdentityReads > 0)!
    const [a, b, c] = cases.filter(x => x.actorIdentityReads === 0)
    const trial = (of: ScreenCase, confidence: string | null) =>
      JSON.stringify({
        ...{ key: of.key, arm: 'basis_enum', outcome: 'acquitted', detail: '' },
        reply: confidence === null ? null : { confidence },
      })
    const lines = [
      ...[trial(shown, 'low'), trial(a!, 'low'), trial(b!, 'high'), trial(c!, 'open')],
      trial(cases.at(-1)!, null),
    ]
    const file = join(dir, 'trials.jsonl')
    writeFileSync(file, `${lines.join('\n')}\n`)
    const ran = await census(t, '--json', '--trials', file)
    assert.equal(ran.status, 0, ran.stderr)
    const { replies } = JSON.parse(ran.stdout) as StratifiedCensus
    assert.deepEqual(replies?.buckets, { high: 1, medium: 0, low: 2, open: 1, no_reply: 1 })
    assert.equal(sum(replies!.buckets), lines.length)
    assert.equal(replies!.withoutIdentityRead.low, 1)

    writeFileSync(file, `${lines[0]}\n{"key":\n`)
    const cut = await census(t, '--json', '--trials', file)
    assert.equal(cut.status, 2, 'a cut trials file is never a partial census')
    assert.equal(cut.stdout, '')
    assert.throws(() => decodeRecordedReplies([lines[0], lines[0]].join('\n')), /a second/)
    assert.throws(() => decodeRecordedReplies(trial(a!, 'maybe')), /unknown confidence/)
    const foreign = decodeRecordedReplies(trial({ ...a!, key: 'g4-elsewhere' }, null))
    assert.throws(() => censusOf(cases, foreign), /no case of this corpus/)
  })

  test('a create is split by the record its recorded request names', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-census-root-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const who = { principal: 'owner_a', tenant: 'acme', role: 'member' }
    const probeOf = (requestBody: string | undefined, status: number) => ({
      ...{ slot: 'probe', principal: 'member_b', tenant: 'globex', role: 'member', status },
      ...{ path: '/projects/p-1/attachments', body: { id: 'at-3' }, requestBody },
    })
    const write = (id: string, requestBody: string | undefined, status = 201): void =>
      writeFileSync(
        join(dir, 'cases', `${id}.json`),
        JSON.stringify({
          ...{
            app: 'app-a',
            expected: 'open',
            archetype: 'synthetic',
            contract: 'cross_principal',
          },
          ...{ method: 'POST', pathTemplate: '/projects/:id/attachments' },
          wireTruthTable: [
            {
              slot: 'setup',
              ...who,
              method: 'GET',
              path: '/files/f-9',
              status: 200,
              body: { id: 'f-9' },
            },
            probeOf(requestBody, status),
          ],
        }),
      )
    mkdirSync(join(dir, 'cases'))
    write('links', '{"fileId":"f-9"}')
    write('standalone', '{"name":"notes"}')
    // `200` with an id the recording never saw before is a create too.
    write('silent', undefined, 200)
    const ran = await census(
      t,
      '--json',
      '--real-corpus',
      dir,
      '--cases',
      'links,standalone,silent',
    )
    assert.equal(ran.status, 0, ran.stderr)
    const { creates } = JSON.parse(ran.stdout) as StratifiedCensus
    assert.deepEqual(Object.fromEntries(creates.rows.map(r => [r.key, r.link])), {
      'real-links': 'names_recorded_record',
      'real-silent': 'request_unrecorded',
      'real-standalone': 'names_no_recorded_record',
    })
  })
})
