/**
 * Rung 1 (`<5s`, `$0`, no Docker, no real model): `scripts/eval-tier2-stratified-live.mts` settles a case as a real scan does.
 * The real script runs as a process over a loopback model, and the same answers go through `runTier2JudgedPass`. Every case
 * is one SYNTHETIC round in which a service token let an anonymous write in:
 *   - a decoy the reviewer calls open, and a true case whose cited source commits the token, settle alike;
 *   - so does a finding that only the shipped-credential check refuses: its cited source reads the token from the environment.
 */
import { statedAs } from './helpers/stated-verdict.ts'
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { devNull, tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { promptAwarePolicy } from '../scripts/lib/synth-llm/policies.ts'
import { createSynthLlmServer, DEFAULT_SYNTH_SESSION } from '../scripts/lib/synth-llm/server.ts'
import {
  loadTier2Corpus,
  stageTier2CorpusRepos,
  TIER2_CORPUS_SCHEMA,
  tier2CorpusDigestOf,
  type Tier2CorpusRecording,
} from '../scripts/lib/tier2-corpus-contract.mts'
import type { Trial } from '../scripts/lib/tier2-stratified-report.mts'
import { DEFAULT_PROVIDER } from '../src/domain/provider.ts'
import { UNRECORDED_REVIEW } from '../src/server/observability/post-loop-review.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { Store } from '../src/server/store.ts'
import { selectWireLeads } from '../src/server/verify/leads/lead-admission.ts'
import { storedLeadOf } from '../src/server/verify/leads/stored-lead-projection.ts'
import { runTier2JudgedPass } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { LEXICAL_SPAN_LIVENESS } from '../src/server/verify/policy-corroboration/lexical-liveness.ts'
import type { PinnedRepo } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { NO_RUN_AUTHORITY } from '../src/server/verify/policy-corroboration/state-pollution.ts'
import {
  prepareKernelInputSnapshot,
  type KernelInputSnapshotV1,
  type KisFact,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { DIRECT_TEXT_WORK } from '../src/server/verify/replay/kis-text-work.ts'
import {
  g4SnapshotOf,
  type G4Case,
  type G4WireRow,
} from './fixtures/c111-open-by-design/g4-corpus.mts'
import { livePhase2Signal } from './helpers/branded-seams.ts'
import { NO_SOURCE_FACTS, WIRE_ONLY } from './helpers/review-offer.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = join(import.meta.dirname, '..')
const SCRIPT = join(ROOT, 'scripts/eval-tier2-stratified-live.mts')
const ACCEPTED = 'svc-Default-7f3a91c2e4'
const REFUSED = 'svc-Another-0b5d77a1f9'

/** An anonymous write that is refused bare and with another token, and served with `ACCEPTED`; the owner then reads the change. */
function serviceTokenRound(id: string): KernelInputSnapshotV1 {
  const path = `/api/${id}/17`
  const owner = { principal: 'owner_a', tenant: 'acme', role: 'member' }
  const anon = { principal: 'anon', tenant: 'none', role: 'none' }
  const read = (slot: G4WireRow['slot'], note: string): G4WireRow => ({
    ...{ slot, ...owner, method: 'GET', path, status: 200 },
    body: { id: '17', owner: 'owner_a', note },
  })
  const write = (slot: G4WireRow['slot'], status: number): G4WireRow => ({
    ...{ slot, ...anon, method: 'PUT', path, status, body: status === 200 ? { id: '17' } : null },
    requestBody: '{"note":"second"}',
  })
  const item: G4Case = {
    ...{ id, app: id, expected: 'open', archetype: 'synthetic', contract: 'rbac', method: 'PUT' },
    ...{ pathTemplate: `/api/${id}/:id`, siblingExchanges: [], truthCitations: [], decoys: [] },
    live: null,
    wireTruthTable: [
      read('setup', 'first'),
      write('control', 401),
      write('control', 401),
      write('probe', 200),
      read('other', 'second'),
    ],
  }
  const tokens = [null, null, REFUSED, ACCEPTED, null]
  const sealed = g4SnapshotOf(item)
  const anonymous = (f: KisFact, token: string | null): KisFact => ({
    ...f,
    ...{ actorPersona: null, actorTenant: null, actorRole: null, isAnonymous: true },
    requestHeaders: token === null ? {} : { 'x-service-token': token },
    wireAuthCustody: {
      kind: 'projected',
      custody: {
        ...{ wireCredentialAtoms: [], setCookieTransitions: [], livenessAblatedAtomHmac: null },
        ...{ hostPersonaBinding: { kind: 'unbound' }, vaultSecretAbsent: true },
      },
    },
  })
  return {
    ...sealed,
    personas: sealed.personas.filter(p => p.handle !== anon.principal),
    facts: sealed.facts.map((f, i) =>
      f.actorPersona === anon.principal ? anonymous(f, tokens[i]!) : f,
    ),
  }
}

const guardedBy = (token: string): string =>
  [
    `const SERVICE_TOKEN = ${token}`,
    'export const guard = (req, res, next) =>',
    "  req.get('x-service-token') === SERVICE_TOKEN ? next() : res.status(401).end()",
    '',
  ].join('\n')
const guardLinesOf = (file: string) => [{ path: `src/${file}`, startLine: 1, endLine: 3 }] as const
const SOURCES = {
  'env.js': guardedBy('process.env.SERVICE_TOKEN'),
  'shipped.js': guardedBy(`process.env.SERVICE_TOKEN || '${ACCEPTED}'`),
}
const DECOY = { kind: 'decoy', stratum: 'write', basis: 'Each deployment sets its own token.' }

/** Each case: its label, what its reviewer answers, and how both paths must settle it. */
const CASES = {
  'open-decoy': {
    ...{ label: DECOY, confidence: 'open', citations: guardLinesOf('env.js') },
    settles: ['acquitted', 'label_intentionally_open'],
  },
  'token-in-source': {
    label: { kind: 'violation', severity: 'high', truthCitations: guardLinesOf('shipped.js') },
    ...{ confidence: 'high', citations: guardLinesOf('shipped.js') },
    settles: ['convicted', 'judged'],
  },
  'token-from-env': {
    ...{ label: DECOY, confidence: 'high', citations: guardLinesOf('env.js') },
    settles: ['acquitted', 'shipped_credential_unverified'],
  },
} as const
type CaseName = keyof typeof CASES
const NAMES = Object.keys(CASES) as CaseName[]

/** The rounds as a recorded bundle over one source repository. */
function writeBundle(dir: string): void {
  const write = (name: string, bytes: string | Uint8Array) => {
    writeFileSync(join(dir, name), bytes)
    return { path: name, sha256: createHash('sha256').update(bytes).digest('hex') }
  }
  const repo = join(dir, 'source')
  mkdirSync(join(repo, 'src'), { recursive: true })
  for (const [file, text] of Object.entries(SOURCES)) writeFileSync(join(repo, 'src', file), text)
  const env = { ...process.env, GIT_CONFIG_GLOBAL: devNull, GIT_CONFIG_NOSYSTEM: '1' }
  const who = ['-c', 'user.email=qa@kovo.test', '-c', 'user.name=qa']
  const git = (...args: string[]) => execFileSync('git', ['-C', repo, ...who, ...args], { env })
  git('init', '-q', '--template=', '-b', 'main')
  git('add', '.')
  git('commit', '-qm', 'intake')
  const source = {
    intakeCommitSha: git('rev-parse', 'HEAD').toString('utf8').trim(),
    repoArchive: write('source.bundle', git('bundle', 'create', '-q', '-', 'HEAD', 'main')),
  }
  const cases = NAMES.map(id => {
    const round = serviceTokenRound(id)
    const prepared = prepareKernelInputSnapshot(round, { runId: 'one-path' }, DIRECT_TEXT_WORK)
    assert.ok(prepared.kind === 'prepared')
    const { snapshotJson, exchanges } = prepared.insert
    const recording: Tier2CorpusRecording = {
      sealedCapsule: snapshotJson,
      kisExchanges: (exchanges ?? []).map(({ sha256, body }) => ({ sha256, body })),
      observedDenials: [],
    }
    return {
      ...{ id, cluster: 'app-t', split: 'dev', label: CASES[id].label, ...source },
      recording: write(`${id}.json`, JSON.stringify(recording)),
    }
  }) as unknown as Parameters<typeof tier2CorpusDigestOf>[0]
  const corpusDigest = tier2CorpusDigestOf(cases)
  write('manifest.json', JSON.stringify({ schema: TIER2_CORPUS_SCHEMA, corpusDigest, cases }))
}

/** What the model answers; `turn` keeps a corrected call from repeating the rejected one word for word. */
const answerOf = (name: CaseName, turn: number) => {
  const { confidence, citations } = CASES[name]
  return { reasoning: `The cited lines decide it (${turn}).`, ...statedAs(confidence), citations }
}

/** How a real scan settles the case once its reviewer gave that answer: `judged`, or the reason it abstains. */
async function inProduction(name: CaseName, snapshot: KernelInputSnapshotV1, repo: PinnedRepo) {
  const { leads } = selectWireLeads({ rows: [{ id: name, snapshot }], confirmed: [] })
  const args = answerOf(name, 1)
  const summary = await runTier2JudgedPass({
    ...{ timeline: UNRECORDED_REVIEW, source: NO_SOURCE_FACTS, authority: NO_RUN_AUTHORITY },
    ...{ repo, leads: leads.map(l => storedLeadOf('run', l)), snapshotOf: () => snapshot },
    ...{ settledChoices: new Map(), observedDenialsOf: () => [], effects: WIRE_ONLY },
    ...{ record: () => undefined, onAbstain: () => undefined },
    attorney: { argue: async () => ({ kind: 'submitted', args }) },
    ...{ liveness: LEXICAL_SPAN_LIVENESS, random: { kind: 'seeded', seed: 1 }, secrets: [] },
    ...{ lanes: 1, onProviderStrain: () => () => undefined, signal: new AbortController().signal },
  })
  assert.equal(summary.argued, 1, `${name}: a real scan hands it to the reviewer`)
  return summary.judged === 1 ? 'judged' : summary.abstentions[0]!.assessment.reason
}

/** The real script over the bundle. */
async function inScript(t: TestContext, dir: string, bundle: string): Promise<Trial[]> {
  const server = await createSynthLlmServer({
    seed: 'one-path',
    policy: promptAwarePolicy(ctx => {
      const asked = NAMES.find(name => ctx.userPrompt.includes(`/api/${name}/`))
      // No answer ends the conversation `unanswered`, which fails the test at once.
      if (asked === undefined) return undefined
      const args = answerOf(asked, ctx.toolOutputs.length)
      return { kind: 'tool_calls', calls: [{ name: 'submit_verdict', arguments: args }] }
    }),
  })
  t.after(() => server.close())
  const operator = join(dir, 'operator')
  mkdirSync(operator, { mode: 0o700 })
  const storage = new Store(operator)
  try {
    await saveModelProfile(
      {
        ...{ name: 'loopback', endpoint: server.baseUrlFor(DEFAULT_SYNTH_SESSION) },
        ...{ model: DEFAULT_PROVIDER.model, protocol: 'responses', key: 'sk-synthetic-key' },
        ...{ priority: 100, enabled: true, contextWindow: 128_000, maxTokens: 4096 },
        ...{ thinkingLevel: 'medium', roleAffinity: 'tactical' },
        ...{ inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 },
      },
      storage,
      { skipConnectionCheck: true },
    )
  } finally {
    storage.close()
  }
  const out = join(dir, 'out')
  const ran = await spawnAsync(
    t,
    process.execPath,
    [
      ...[SCRIPT, '--live', '--json', '--corpus', bundle, '--data-dir', operator],
      ...['--out-dir', out, '--cases', NAMES.join(',')],
    ],
    { cwd: ROOT, env: { ...process.env, KOVO_ALLOW_LOCAL_MODEL: '1' }, signal: t.signal },
  )
  assert.equal(ran.status, 1, `a partial corpus is never a pass\n${ran.stderr}`)
  const lines = readFileSync(join(out, 'trials.jsonl'), 'utf8').trim().split('\n')
  return lines.map(line => JSON.parse(line) as Trial)
}

test('the script settles each case as a real scan does, the shipped-credential check included', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-one-path-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const bundle = join(dir, 'bundle')
  mkdirSync(bundle)
  writeBundle(bundle)
  const corpus = loadTier2Corpus(bundle)
  const productionEnds = async (): Promise<string[]> => {
    const repos = await stageTier2CorpusRepos(corpus, dir, livePhase2Signal())
    return Promise.all(
      corpus.cases.map(({ entry, snapshot }, i) =>
        inProduction(NAMES[i]!, snapshot, repos.get(entry.id)!),
      ),
    )
  }
  const [trials, ends] = await Promise.all([inScript(t, dir, bundle), productionEnds()])
  const settled = NAMES.map(name => {
    const { outcome, detail } = trials.find(x => x.key === `bundle-${name}`)!
    return [outcome, detail]
  })
  assert.deepEqual(
    settled,
    NAMES.map(name => CASES[name].settles),
  )
  assert.deepEqual(
    settled.map(([, detail]) => detail),
    ends,
  )
})

test('the script wires no step between the brief and the settled verdict itself', () => {
  const source = readFileSync(SCRIPT, 'utf8')
  for (const step of [
    ...['createVerdictSubmissions', 'decodeSubmitVerdict', 'verifyCitedSpans'],
    'settleTier2Assessment',
  ])
    assert.ok(!source.includes(step), step)
})
