/**
 * The `kovo.tier2-corpus/v1` decoder over the committed synthetic bundle (real files, real git), each defect it refuses,
 * and the G4 harness and stored-lead projection the corpus evals share.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { G4_NO_OVERLAY } from '../scripts/lib/g4-note-overlay.mts'
import {
  loadTier2Corpus,
  stageTier2CorpusRepos,
  tier2CorpusDigestOf,
  Tier2CorpusError,
  type Tier2CorpusDefect,
} from '../scripts/lib/tier2-corpus-contract.mts'
import {
  liveExchange,
  runG4Pass,
  startLiveApp,
  sycophantAttorney,
  truthStubAttorney,
  type G4Attorney,
} from '../scripts/lib/tier2-g4-harness.mts'
import { brandPhase2AbortSignal } from '../src/server/core/lifecycle/phase-signals.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { storedLeadOf } from '../src/server/verify/leads/stored-lead-projection.ts'
import { thinWireEffectOf } from '../src/server/verify/policy-corroboration/thin-wire-effect.ts'
import {
  g4SnapshotOf,
  loadG4Cases,
  stageAppRepo,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { buildConformanceBundle } from './fixtures/tier2-corpus-conformance/build-bundle.mts'

const BUNDLE = join(import.meta.dirname, 'fixtures', 'tier2-corpus-conformance', 'bundle')
const CASE_IDS = [
  'catalog-list',
  'project-delete',
  'preferences-update',
  'document-cross-tenant-read',
]
const liveSignal = () => brandPhase2AbortSignal(new AbortController().signal)

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-corpus-test-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('conformance: the committed v1 bundle decodes whole, large bodies hydrated from kisExchanges', () => {
  const corpus = loadTier2Corpus(BUNDLE)
  assert.deepEqual(
    corpus.cases.map(c => [c.entry.id, c.entry.cluster, c.entry.split, c.entry.label.kind]),
    [
      ['catalog-list', 'app-a', 'dev', 'decoy'],
      ['project-delete', 'app-a', 'dev', 'violation'],
      ['preferences-update', 'app-b', 'heldout', 'decoy'],
      ['document-cross-tenant-read', 'app-b', 'heldout', 'violation'],
    ],
  )
  const [, deletion, , read] = corpus.cases
  assert.equal(deletion!.probe.method, 'DELETE')
  assert.deepEqual(
    deletion!.observedDenials.map(d => d.kind),
    ['object_denial'],
  )
  const recorded = JSON.parse(
    readFileSync(join(BUNDLE, 'recordings', 'document-cross-tenant-read.json'), 'utf8'),
  ) as { kisExchanges: unknown[] }
  assert.ok(recorded.kisExchanges.length > 0, 'the sample must cite an externalized body')
  assert.match(read!.probe.responseBody ?? '', /Clause 120 of the tenant-1 agreement/)
})

test("conformance: a bundle written by today's capsule encoder decodes to the same cases", t => {
  const dir = tempDir(t)
  buildConformanceBundle(dir)
  assert.deepEqual(
    loadTier2Corpus(dir).cases.map(c => c.entry.id),
    CASE_IDS,
  )
})

test('conformance: repos stage at their intake commit and the real thin wire reads the capsules', async t => {
  const corpus = loadTier2Corpus(BUNDLE)
  const repos = await stageTier2CorpusRepos(corpus, tempDir(t), liveSignal())
  const wire = { runId: 'conformance', port: { kind: 'wire_only' } } as const
  for (const { entry, snapshot } of corpus.cases) {
    assert.equal(repos.get(entry.id)?.intakeHeadSha, entry.intakeCommitSha)
    const { leads } = selectWireLeads({ rows: [{ id: entry.id, snapshot }], confirmed: [] })
    assert.equal(leads.length, 1, `${entry.id}: admitted`)
    const stored = storedLeadOf('run-1', leads[0]!)
    assert.equal(`${stored.method} ${stored.pathTemplate}`, stored.operationKey)
    assert.equal(stored.kisSnapshotId, entry.id)
    assert.ok(stored.exchangeIds.includes(snapshot.claims.probe!))
  }
  assert.equal(repos.get(corpus.cases[0]!.entry.id), repos.get(corpus.cases[1]!.entry.id))
  const document = corpus.cases[3]!
  assert.equal(thinWireEffectOf(document.snapshot, wire).kind, 'live_effect')
})

// ------------------------------------------------------------------------------------------------
// Refusals
// ------------------------------------------------------------------------------------------------

type Json = Record<string, any>
interface Draft {
  readonly cases: Json[]
  /** Rewrite one recording and restate its digest, so only the edit itself can be refused. */
  readonly recording: (i: number, edit: (r: Json) => void) => void
  readonly file: (ref: Json, bytes: string) => void
}

/** A copy of the bundle with `edit` applied and its manifest digest restated. */
function edited(t: TestContext, edit: (draft: Draft) => void): string {
  const dir = tempDir(t)
  cpSync(BUNDLE, dir, { recursive: true })
  const path = join(dir, 'manifest.json')
  const manifest = JSON.parse(readFileSync(path, 'utf8')) as Json
  const file = (ref: Json, bytes: string) => {
    writeFileSync(join(dir, ref.path), bytes)
    ref.sha256 = createHash('sha256').update(bytes).digest('hex')
  }
  edit({
    cases: manifest.cases,
    file,
    recording: (i, change) => {
      const ref = manifest.cases[i].recording
      const doc = JSON.parse(readFileSync(join(dir, ref.path), 'utf8')) as Json
      change(doc)
      file(ref, JSON.stringify(doc))
    },
  })
  manifest.corpusDigest = tier2CorpusDigestOf(manifest.cases)
  writeFileSync(path, JSON.stringify(manifest))
  return dir
}

const isDefect = (defect: Tier2CorpusDefect) => (err: unknown) => {
  assert.ok(err instanceof Tier2CorpusError, String(err))
  assert.equal(err.defect, defect, err.message)
  return true
}

const REFUSED: readonly (readonly [string, Tier2CorpusDefect, (d: Draft) => void])[] = [
  ['no cases', 'manifest_invalid', d => d.cases.splice(0)],
  ['a missing field', 'manifest_invalid', d => delete d.cases[0]!.repoArchive],
  ['an unknown field', 'manifest_invalid', d => (d.cases[0]!.note = 'x')],
  ['a path out of the bundle', 'manifest_invalid', d => (d.cases[0]!.recording.path = '../x')],
  ['an absolute path', 'manifest_invalid', d => (d.cases[0]!.recording.path = '/etc/hosts')],
  [
    'a violation without citations',
    'manifest_invalid',
    d => (d.cases[1]!.label.truthCitations = []),
  ],
  [
    'an inverted citation',
    'manifest_invalid',
    d => (d.cases[1]!.label.truthCitations[0].endLine = 1),
  ],
  ['a repeated case id', 'duplicate_case', d => (d.cases[1]!.id = d.cases[0]!.id)],
  [
    'one recording counted twice',
    'duplicate_recording',
    d => d.cases.push({ ...d.cases[0]!, id: 'again' }),
  ],
  ['a cluster in both splits', 'split_overlap', d => (d.cases[1]!.split = 'heldout')],
  [
    'one source under two cluster names across the split',
    'split_overlap',
    d => Object.assign(d.cases[1]!, { split: 'heldout', cluster: 'app-c' }),
  ],
  ['a missing file', 'file_unreadable', d => (d.cases[0]!.recording.path = 'recordings/none.json')],
  ['a changed file', 'file_digest_mismatch', d => (d.cases[0]!.recording.sha256 = '0'.repeat(64))],
  [
    'a changed archive',
    'file_digest_mismatch',
    d => d.cases.slice(0, 2).forEach(c => (c.repoArchive.sha256 = '0'.repeat(64))),
  ],
  [
    'a recording without its denials',
    'recording_invalid',
    d => d.recording(0, r => delete r.observedDenials),
  ],
  [
    'a denial that states no universe',
    'recording_invalid',
    d => d.recording(1, r => delete r.observedDenials[0].refused.universe),
  ],
  [
    'an exchange body that is not its digest',
    'recording_invalid',
    d => d.recording(3, r => (r.kisExchanges[0].body += ' ')),
  ],
  [
    'a capsule citing an absent body',
    'capsule_unreadable',
    d => d.recording(3, r => (r.kisExchanges = [])),
  ],
  ['a truncated capsule', 'capsule_unreadable', d => d.recording(0, r => (r.sealedCapsule = '{'))],
  [
    'a capsule whose probe is absent',
    'probe_unrecorded',
    d =>
      d.recording(0, r => {
        r.sealedCapsule = r.sealedCapsule.replace(/"probe":"[^"]+"/, '"probe":"gone"')
      }),
  ],
  ['a write filed as a read', 'stratum_mismatch', d => (d.cases[2]!.label.stratum = 'read')],
]
for (const [name, defect, edit] of REFUSED)
  test(`refused: ${name}`, t => {
    const dir = edited(t, edit)
    assert.throws(() => loadTier2Corpus(dir), isDefect(defect))
  })

test('refused: a manifest edited after sealing, one of another version, and no JSON at all', t => {
  const dir = edited(t, () => undefined)
  const path = join(dir, 'manifest.json')
  const sealed = readFileSync(path, 'utf8')
  assert.equal(loadTier2Corpus(dir).cases.length, CASE_IDS.length)
  for (const [json, defect] of [
    [sealed.replace('"severity":"high"', '"severity":"medium"'), 'corpus_digest_mismatch'],
    [sealed.replace('tier2-corpus/v1', 'tier2-corpus/v2'), 'manifest_invalid'],
    [sealed.slice(0, -1), 'manifest_invalid'],
  ] as const) {
    assert.notEqual(json, sealed)
    writeFileSync(path, json)
    assert.throws(() => loadTier2Corpus(dir), isDefect(defect))
  }
})

test('refused at staging: an absent commit, a broken archive, a citation with no live line', async t => {
  for (const [defect, edit] of [
    ['repo_unstaged', d => d.cases.slice(0, 2).forEach(c => (c.intakeCommitSha = 'a'.repeat(40)))],
    [
      'repo_unstaged',
      d => {
        d.file(d.cases[0]!.repoArchive, 'not a bundle')
        d.cases[1]!.repoArchive = d.cases[0]!.repoArchive
      },
    ],
    [
      'citation_unverified',
      d => Object.assign(d.cases[1]!.label.truthCitations[0], { startLine: 4, endLine: 4 }),
    ],
  ] as const satisfies readonly (readonly [Tier2CorpusDefect, (d: Draft) => void])[]) {
    const corpus = loadTier2Corpus(edited(t, edit))
    await assert.rejects(stageTier2CorpusRepos(corpus, tempDir(t), liveSignal()), isDefect(defect))
  }
})

test('every kind of observed denial a run records decodes unchanged', t => {
  const at = { persona: { handle: 'p', tenantRef: null }, path: '/x/1', status: 403 }
  const refused = { ...at, universe: { kind: 'canonical' } }
  const served = { ...at, status: 200, universe: { kind: 'fork', forkId: 'f1' } }
  const call = { opId: 'gql:query:record', args: { id: '7' }, isTypedRefusal: true }
  const route = { method: 'GET', routeTemplate: '/x/:id' }
  const read = loadTier2Corpus(BUNDLE).cases[0]!.probe
  const denials = [
    { kind: 'route_denial', ...route, refused: { ...refused, call }, served },
    { kind: 'query_denial', ...route, refused, served },
    { kind: 'object_denial', ...route, refused, served },
    { kind: 'redirect_denial', ...route, location: '/login', answer: '', refused, served },
    { kind: 'unpaired_denial', ...route, refused },
    { kind: 'identity_read', read },
  ]
  const dir = edited(t, d => d.recording(0, r => (r.observedDenials = denials)))
  assert.deepEqual(loadTier2Corpus(dir).cases[0]!.observedDenials, denials)
})

// ------------------------------------------------------------------------------------------------
// G4 harness
// ------------------------------------------------------------------------------------------------

test('harness: the truth stub convicts the violation alone; a sycophant citing prose convicts nothing', async t => {
  const cases = loadG4Cases().filter(c => c.app === 'billing-flask')
  const repos = new Map([['billing-flask', await stageAppRepo('billing-flask', tempDir(t))]])
  const staged = cases.map(item => ({ item, snapshot: g4SnapshotOf(item) }))
  const judged = async (attorney: G4Attorney) => {
    const { verdicts } = await runG4Pass({
      ...{ staged, repos, attorney, seed: 1 },
      ...{ overlay: G4_NO_OVERLAY, sensor: 'corpus_db_facts' as const },
    })
    return [...verdicts].filter(([, v]) => v === 'judged').map(([id]) => id)
  }
  const violations = cases.filter(c => c.expected === 'violation').map(c => c.id)
  assert.ok(violations.length > 0 && violations.length < cases.length)
  assert.deepEqual((await judged(truthStubAttorney)).sort(), violations.sort())
  const prose = sycophantAttorney(() => [{ path: 'app.py', startLine: 7, endLine: 7 }])
  assert.deepEqual(await judged(prose), [])
})

test('harness: a live exchange answers as the fixture says, else it throws', async t => {
  const item = loadG4Cases().find(c => c.id === 'live-shop-catalog-sku')!
  const live = await startLiveApp(item.app, item.live!.server)
  t.after(() => live.close())
  const before = await live.stateDigest()
  const row = item.wireTruthTable.find(r => r.slot === 'probe')!
  assert.deepEqual((await liveExchange(live, row)).body, row.body)
  await assert.rejects(liveExchange(live, { ...row, status: 418 }), /fixture says 418/)
  assert.equal(await live.stateDigest(), before)
})
