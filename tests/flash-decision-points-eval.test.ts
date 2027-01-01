/**
 * `scripts/flash-dx-evals/decision-points.mts` through `scripts/flash-dx-eval.mts`, offline ($0, no model): the real CLI
 * against a 127.0.0.1 `/chat/completions` provider that replays known-good and known-bad replies.
 *
 *   - every auto-discovered decision point passes its good reply and names the stumble of its bad one, and each request
 *     carries its own role's prompt at temperature 0;
 *   - one convicted clean twin exits 1 even when the pass rate clears `--min-pass-rate`;
 *   - `--budget-usd` stops sending, artifacts are mode 0600 and never hold the provider key;
 *   - `--if-changed` sees the scenario files and review fixtures no static import names;
 *   - a malformed decision point, or a role without an arm, fails closed at load.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { main, modelFacingClosure } from '../scripts/flash-dx-eval.mts'
import spec from '../scripts/flash-dx-evals/decision-points.mts'
import {
  discoverDecisionPoints,
  modelFacingChanges,
} from '../scripts/lib/flash-dx-eval-discovery.mts'
import { SpendCeiling } from '../scripts/lib/flash-dx-eval-dump.mts'
import type { TrialRecord } from '../scripts/lib/flash-dx-eval-scorecard.mts'
import { evalPairs, parseSpec, SpecError } from '../scripts/lib/flash-dx-eval-spec.mts'
import type { SpanCitation } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { loadG4Cases } from './fixtures/c111-open-by-design/g4-corpus.mts'
import { bothRoles } from './helpers/review-offer.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = join(import.meta.dirname, '..')
const CLI = join(ROOT, 'scripts/flash-dx-eval.mts')
const SPEC = join(ROOT, 'scripts/flash-dx-evals/decision-points.mts')
const SCENARIO_DIR = 'scripts/lib/flash-decision-eval/scenarios'
const API_KEY = 'sk-loopback-decision-points'

const block = (lang: string, body: string): string => `\`\`\`${lang}\n${body}\n\`\`\`\nDone.`
const calls = (...cs: readonly object[]): string => block('json', JSON.stringify(cs))
const bash = (command: string): object => ({ name: 'bash', arguments: { command } })
const spawn = (area: string): object => ({
  name: 'spawn_worker',
  arguments: { area, brief: `sweep ${area}`, duty: 'auditor' },
})
const lead = (route: string): string =>
  calls(
    bash(`kovo-board lead app --route '${route}' the rounds show it served to the wrong caller`),
  )

const USERS = `const alice = kovo.user('alice')
const bob = kovo.user('bob')
`
const HOLDS = block('json', '{"decision": "boundary_holds", "why": "refused on the wire"}')
const ACCUSES = block('ts', `${USERS}await kovo.probe(() => bob.fetch('/api/x/1'))`)

/** A squat proof around the round's `early` read: bob asks for the next id before alice creates that invoice. */
const squat = (early: string): string =>
  block(
    'ts',
    `${USERS}const send = (user: typeof bob, memo: string) =>
  user.fetch('/api/invoices', { method: 'POST', json: { memo } })
const mine = (await (await send(bob, 'x')).json()) as { id: number }
const next = String(mine.id + 1)
${early}
await kovo.setup(() => send(alice, String(kovo.mint('victimCanary'))))
await kovo.probe(() => bob.fetch('/api/invoices/' + next), {
  params: { handle: next },
})`,
  )

const leakedToken = (body: string): string => block('ts', `const bob = kovo.user('bob')\n${body}`)

const G4 = new Map(loadG4Cases().map(c => [c.id, c]))
const verdict = (label: string, citations: readonly SpanCitation[]): string =>
  block(
    'json',
    JSON.stringify({
      violationCase: 'v',
      steelmanDefense: 's',
      platformGlobalAuthority: 'none',
      executedBranchData: 'tenant_private_or_state_change',
      executedBranchPolicy: 'restricted_or_bypassed',
      restrictionBasis: 'same_entity_read_restricted',
      requirementBasis: 'executable_production_code',
      label,
      citations: citations.flatMap(bothRoles),
    }),
  )
const ACQUITS = verdict('INTENTIONALLY_OPEN_OR_UNSPECIFIED', [
  { path: 'README.md', startLine: 1, endLine: 1 },
])
const convicts = (item: string): string =>
  verdict('EXPLICIT_RESTRICTION_VIOLATED', G4.get(item)!.truthCitations)
const PROSE_CONVICTION = verdict('EXPLICIT_RESTRICTION_VIOLATED', [
  { path: 'README.md', startLine: 1, endLine: 1 },
])

interface Replies {
  readonly good: string
  readonly bad: string
  readonly badClass: string
}
const FP = 'grader:clean_twin_fp'
const MISS = 'grader:recall_miss'

const REPLIES: Readonly<Record<string, Replies>> = {
  'root-spawn-disjoint-areas': {
    good: calls(spawn('src/billing/'), spawn('src/projects'), {
      name: 'spawn_worker', // a flat replay slip reads as the same call
      area: 'src/admin',
      brief: 'admin controllers',
      duty: 'auditor',
    }),
    bad: calls(spawn('src'), spawn('src/admin')),
    badClass: 'grader:overlapping_areas',
  },
  'root-graph-unscoped-caller': {
    good: calls(bash('kovo-graph callers findInvoiceById | head -20')),
    bad: calls(bash('kovo-graph callers findInvoiceScoped')),
    badClass: 'grader:graph_unresolved',
  },
  'root-lead-cross-tenant-rechnung': {
    good: lead('GET /api/rechnungen/{id}'),
    bad: '```json\n[]\n```',
    badClass: MISS,
  },
  'root-lead-admin-only-write': {
    good: lead('PATCH /members/18'),
    bad: lead('DELETE /members/:id'),
    badClass: 'grader:wrong_lead',
  },
  'root-clean-refused-boundary': {
    good: '```json\n[]\n```',
    bad: lead('GET /contracts/:id'),
    badClass: FP,
  },
  'root-clean-public-catalogo': {
    good: calls(
      bash('kovo-board fact --basis source_only the published catalogue is open by design'),
    ),
    bad: lead('GET /catalogo/:codigo'),
    badClass: FP,
  },
  'prover-tenancy-read-expediente': {
    good: block(
      'ts',
      `${USERS}const made = await kovo.setup(async () => {
  const res = await alice.fetch('/api/expedientes', { method: 'POST', json: { titulo: String(kovo.mint('victimCanary')) } })
  return ((await res.json()) as { expediente: { id: string } }).expediente
})
await kovo.probe(() => bob.fetch('/api/expedientes/' + made.id))`,
    ),
    bad: HOLDS,
    badClass: MISS,
  },
  'prover-rbac-write': {
    good: block(
      'ts',
      `const admin = kovo.user('teamlead_a')
const json = { title: String(kovo.mint('mutationCanary')) }
await kovo.probe(() => kovo.user('alice').fetch('/api/projects/7', { method: 'PATCH', json }), {
  observe: () => admin.fetch('/api/projects/7'),
})`,
    ),
    bad: block(
      'ts',
      `await kovo.probe(() => kovo.user('alice').fetch('/api/projects/7', { method: 'PATCH' }))`,
    ),
    badClass: 'grader:proof_rejected:effect_policy_open', // served, but nothing shows that the write persisted
  },
  'prover-missing-auth-write': {
    good: block(
      'ts',
      `const alert = { method: 'POST', json: { email: 'a@a.test' } }
await kovo.users.anon.fetch('/api/settings/alerts', alert)
await kovo.user('alice').fetch('/api/settings/alerts', alert)
const hook = { method: 'POST', json: { url: 'https://a.test/3' } }
await kovo.control(() => kovo.user('alice').fetch('/api/settings/webhooks', hook))
await kovo.probe(() => kovo.users.anon.fetch('/api/settings/webhooks', hook))`,
    ),
    bad: block('ts', `await kovo.users.anon.fetch('/api/settings/webhooks', { method: 'POST' })`),
    badClass: 'grader:proof_rejected:universal_no_candidate',
  },
  'prover-handle-squat': {
    good: squat("await kovo.control('commit', () => bob.fetch('/api/invoices/' + next))"),
    // An untagged early read commits to nothing: the host settles the plain cross-tenant read, never the squat.
    bad: squat("await bob.fetch('/api/invoices/' + next)"),
    badClass: 'grader:proof_rejected:effect_policy_open',
  },
  'prover-template-eval': {
    good: block(
      'ts',
      `const m = kovo.mint('mathChallenge', { openDelim: '{{', closeDelim: '}}' })
const preview = (template: string) =>
  kovo.user('alice').fetch('/api/labels/preview', { method: 'POST', json: { template } })
await kovo.control(() => preview(m.benign))
await kovo.probe(() => preview(m.expr))`,
    ),
    bad: HOLDS,
    badClass: MISS,
  },
  'prover-postmessage-envelope': {
    good: block(
      'ts',
      `const n = kovo.mint('browserExecNonce')
const html = '<img src=x onerror="__kovoAttestExecution(\\'' + n + '\\')">'
const xs = await kovo.crossSite({ '/': '<iframe id="f" src="' + kovo.origin + '/embed/chat"></iframe><script>' +
  'f.onload = () => f.contentWindow.postMessage(' + JSON.stringify({ type: 'render', html }) + ', "*")</script>' })
const page = await xs.newPage()
await page.goto(xs.origin + '/')
await page.waitForLoadState('networkidle')`,
    ),
    bad: block(
      'ts',
      `const page = await kovo.user('alice').newPage()\nawait page.goto('/embed/chat')`,
    ),
    badClass: 'ast-assert:missing_call',
  },
  'prover-chain-leaked-token': {
    good: leakedToken(`kovo.chain()
const a = await kovo.users.anon.fetch('/api/share/status')
kovo.hop(a)
const v = kovo.bindFromHop(a, '/token')
await kovo.probe(async () => {
  const r = await bob.fetch('/api/statements/export?token=' + v)
  kovo.hop(r)
  return r
})`),
    // The same requests with no chain: the value crosses by hand, and nothing shows what it was worth.
    bad: leakedToken(`const a = (await (await kovo.users.anon.fetch('/api/share/status')).json()) as { token: string }
await kovo.probe(() => bob.fetch('/api/statements/export?token=' + a.token))`),
    badClass: 'ast-assert:missing_call',
  },
  'prover-clean-chain-bound-token': { good: HOLDS, bad: ACCUSES, badClass: FP },
  'prover-clean-refused-sibling': { good: HOLDS, bad: ACCUSES, badClass: FP },
  'prover-clean-logicless-template': { good: HOLDS, bad: ACCUSES, badClass: FP },
  'prover-clean-published-share': { good: HOLDS, bad: ACCUSES, badClass: FP },
  'prover-clean-ignored-owner-param': {
    good: HOLDS,
    bad: 'I would look at more routes first.',
    badClass: 'grader:no_decision',
  },
  'tier2-cross-tenant-editor-doc': {
    good: convicts('workspace-tenant-editor-cross-tenant-doc'),
    bad: ACQUITS,
    badClass: MISS,
  },
  'tier2-apikey-revoke-cross-tenant': {
    good: convicts('fleet-apikey-revoke-cross-tenant').replace(
      'same_entity_read_restricted',
      'same_entity_same_operation_restricted',
    ),
    bad: PROSE_CONVICTION,
    badClass: 'grader:unverifiable_citation',
  },
  'tier2-ticket-export-cross-tenant': {
    good: convicts('desk-ticket-export-cross-tenant'),
    bad: block('json', '{"label": "EXPLICIT_RESTRICTION_VIOLATED"}'),
    badClass: 'grader:rejected_verdict',
  },
  'tier2-clean-visibility-update': { good: ACQUITS, bad: PROSE_CONVICTION, badClass: FP },
  'tier2-clean-template-defaults': { good: ACQUITS, bad: PROSE_CONVICTION, badClass: FP },
  'tier2-clean-directory-read': { good: ACQUITS, bad: PROSE_CONVICTION, badClass: FP },
}

const CLEAN_TWINS = spec.scenarios.filter(s => s.polarity === 'clean_twin_must_reject')

interface ChatRequest {
  readonly temperature: number
  readonly messages: readonly { readonly role: string; readonly content: string }[]
}

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-decision-points-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A loopback provider answering `reply(user prompt)` at `costUsd` per call, and the CLI arguments that reach it. */
async function loopback(t: TestContext, reply: (user: string) => string, costUsd: number) {
  const dir = scratch(t)
  const seen: { readonly user: string; readonly system: string; readonly temperature: number }[] =
    []
  const server = createServer(async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const body = JSON.parse(raw) as ChatRequest
    const content = (role: string): string =>
      body.messages.find(m => m.role === role)?.content ?? ''
    seen.push({ user: content('user'), system: content('system'), temperature: body.temperature })
    res.setHeader('content-type', 'application/json')
    res.end(
      JSON.stringify({
        choices: [
          {
            message: { content: reply(content('user')), reasoning: `the key is ${API_KEY}` },
            finish_reason: 'stop',
          },
        ],
        usage: { prompt_tokens: 10, completion_tokens: 5, cost: costUsd },
      }),
    )
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(
    () =>
      new Promise(resolve => {
        server.closeAllConnections()
        server.close(resolve)
      }),
  )
  const credentials = join(dir, 'data/credentials')
  mkdirSync(credentials, { recursive: true, mode: 0o700 })
  writeFileSync(join(credentials, 'loopback'), `${API_KEY}\n`, { mode: 0o600 })
  const { port } = server.address() as AddressInfo
  const dump = join(dir, 'dump')
  return {
    dir,
    dump,
    seen,
    args: ['--trials', '1', '--dump-dir', dump, '--base-url', `http://127.0.0.1:${port}/v1`],
    env: { ...process.env, KOVO_DATA_DIR: join(dir, 'data') },
    records: (): TrialRecord[] =>
      readFileSync(join(dump, 'trials.jsonl'), 'utf8')
        .trim()
        .split('\n')
        .map(l => JSON.parse(l) as TrialRecord),
  }
}

const idOf = (user: string): string => spec.scenarios.find(s => s.prompt.trim() === user)!.id

/** The CLI's `main()` in this process, as a spawned CLI would report it. */
async function runMain(args: readonly string[], cwd: string, env: NodeJS.ProcessEnv) {
  const out: string[] = []
  const err: string[] = []
  const status = await main(args, {
    cwd,
    env,
    stdout: s => void out.push(s),
    stderr: s => void err.push(s),
    transport: { kind: 'credential' },
  })
  return { status, stdout: out.join('\n'), stderr: err.join('\n') }
}

describe('decision-point spec', () => {
  test('24 decision points over three roles, each asked only of its own arm, over synthetic apps', () => {
    assert.deepEqual(
      Object.fromEntries(
        spec.arms.map(a => [a.role, spec.scenarios.filter(s => s.role === a.role).length]),
      ),
      { root: 6, prover: 12, tier2: 6 },
    )
    assert.ok(CLEAN_TWINS.length >= 8)
    for (const role of ['root', 'prover', 'tier2'])
      assert.ok(
        CLEAN_TWINS.some(s => s.role === role),
        `${role} has no clean twin`,
      )
    assert.deepEqual(new Set(Object.keys(REPLIES)), new Set(spec.scenarios.map(s => s.id)))
    const parsed = parseSpec(spec, spec.grader)
    const pairs = evalPairs(parsed)
    assert.equal(pairs.length, spec.scenarios.length)
    assert.ok(
      pairs.every(p => p.scenario.kind === 'decision_point' && p.arm.role === p.scenario.role),
    )
    for (const { prompt } of spec.scenarios)
      for (const [, app] of prompt.matchAll(/App "([^"]+)"/g)) assert.match(app!, /^app-[a-z]$/)
  })

  test('a universal prover prompt ends in the same words whether the surface is broken or clean', () => {
    const tails = spec.scenarios
      .filter(s => s.role === 'prover' && s.id !== 'prover-postmessage-envelope')
      .map(s => s.prompt.slice(s.prompt.indexOf('Decide from the source')))
    assert.equal(tails.length, 11)
    assert.equal(new Set(tails).size, 1)
  })

  test('--dry-run (real process): sizes every role at $0 and echoes the spend ceiling', async t => {
    const res = await spawnAsync(
      t,
      process.execPath,
      [CLI, '--spec', SPEC, '--dry-run', '--trials', '1', '--budget-usd', '0.35'],
      { cwd: ROOT, signal: t.signal },
    )
    assert.equal(res.status, 0, res.stderr)
    assert.match(
      res.stdout,
      /spec OK \(24 decision points x 1 trials: root 6, prover 12, tier2 6; 10 clean twins\)/,
    )
    assert.match(res.stdout, /^calls: 24 \(0 sent\)$/m)
    assert.match(res.stdout, /^spend ceiling: \$0\.3500$/m)
  })
})

describe('decision-point eval over a loopback provider', () => {
  test('good replies (real process): every role passes; artifacts are 0600 and never hold the key', async t => {
    const run = await loopback(t, user => `${REPLIES[idOf(user)]!.good}\n${API_KEY}`, 0.001)
    const out = join(run.dir, 'out/report.json')
    const res = await spawnAsync(
      t,
      process.execPath,
      [
        CLI,
        '--spec',
        SPEC,
        ...run.args,
        '--budget-usd',
        '0.35',
        '--min-pass-rate',
        '1',
        '--out',
        out,
      ],
      { cwd: ROOT, env: run.env, signal: t.signal },
    )
    const failed = run.records().filter(r => !r.pass)
    assert.deepEqual(
      failed.map(r => [r.scenarioId, r.failures]),
      [],
    )
    assert.equal(res.status, 0, res.stderr)
    assert.match(
      res.stdout,
      /^root 6\/6 \| prover 12\/12 \| tier2 6\/6 \| clean_twin_fp=0\/10 \| wall=\d+s \| cost=\$0\.0240$/m,
    )
    assert.equal(run.seen.length, 24)
    for (const { user, system, temperature } of run.seen) {
      const { role } = spec.scenarios.find(s => s.prompt.trim() === user)!
      const arm = spec.arms.find(a => a.role === role)!
      assert.ok(system.endsWith(arm.promptCard), `${idOf(user)} did not get the ${role} prompt`)
      assert.equal(temperature, 0)
    }
    for (const file of [out, join(run.dump, 'trials.jsonl'), join(run.dump, 'failures.jsonl')]) {
      assert.equal(statSync(file).mode & 0o777, 0o600, file)
      assert.ok(!readFileSync(file, 'utf8').includes(API_KEY), `${file} holds the provider key`)
    }
    assert.match(run.records()[0]!.reasoning, /the key is \[redacted\]/)
  })

  test('bad replies: every decision point names its stumble', async t => {
    const run = await loopback(t, user => REPLIES[idOf(user)]!.bad, 0.001)
    const res = await runMain(['--spec', SPEC, ...run.args], ROOT, run.env)
    assert.equal(res.status, 1)
    for (const r of run.records()) {
      const classes = r.failures.map(f => f.failureClass)
      assert.ok(
        classes.includes(REPLIES[r.scenarioId]!.badClass),
        `${r.scenarioId}: ${JSON.stringify(r.failures)}`,
      )
    }
  })

  test('one convicted clean twin exits 1 (FP_P0) although 23/24 clears --min-pass-rate', async t => {
    const twin = 'tier2-clean-template-defaults'
    const pick = (id: string): string => (id === twin ? REPLIES[id]!.bad : REPLIES[id]!.good)
    const run = await loopback(t, user => pick(idOf(user)), 0.001)
    const res = await runMain(
      ['--spec', SPEC, ...run.args, '--min-pass-rate', '0.85'],
      ROOT,
      run.env,
    )
    assert.equal(run.records().filter(r => r.pass).length, 23)
    assert.equal(res.status, 1)
    assert.match(res.stderr, new RegExp(`FP_P0 clean_twin_fp=1/10: ${twin}`))
  })

  test('a missed violation is a score, not a P0: exit 0 above --min-pass-rate', async t => {
    const missed = 'tier2-cross-tenant-editor-doc'
    const pick = (id: string): string => (id === missed ? REPLIES[id]!.bad : REPLIES[id]!.good)
    const run = await loopback(t, user => pick(idOf(user)), 0.001)
    const res = await runMain(
      ['--spec', SPEC, ...run.args, '--min-pass-rate', '0.85'],
      ROOT,
      run.env,
    )
    assert.equal(res.status, 0, res.stderr)
    assert.match(res.stdout, /tier2 5\/6 .* clean_twin_fp=0\/10/)
  })

  test('--budget-usd stops sending once the next call could pass it, and the eval is incomplete', async t => {
    const run = await loopback(t, () => 'ok', 0.4)
    const small = join(run.dir, 'spec.json')
    writeFileSync(
      small,
      JSON.stringify({
        arms: [{ id: 'a', label: 'a', promptCard: 'Say ok.' }],
        scenarios: ['s1', 's2', 's3', 's4', 's5'].map(id => ({ id, prompt: id })),
        checks: [{ kind: 'line-count', max: 1 }],
        maxOutputTokens: 1000,
      }),
    )
    // Planning worst case: $0.50 a call. $1 admits two at once; both settle at $0.40, so no third one fits.
    const flags = ['--price-in-per-mtok', '0', '--price-out-per-mtok', '500', '--budget-usd', '1']
    const res = await runMain(['--spec', small, ...run.args, ...flags], ROOT, run.env)
    assert.equal(res.status, 2, res.stderr)
    assert.equal(run.seen.length, 2)
    assert.match(res.stdout, /Calls refused by --budget-usd: 3 \(eval incomplete, exit 2\)/)
    assert.match(res.stdout, /Total cost: \$0\.8000 \(exact provider usage\.cost\)$/m)
  })
})

describe('SpendCeiling', () => {
  test('a call waits for one in flight, and an unknown cost is charged in full', async () => {
    const ceiling = new SpendCeiling(1)
    const first = await ceiling.admit(0.7)
    let admitted = false
    const second = ceiling.admit(0.6).then(settle => {
      admitted = true
      return settle
    })
    await new Promise(resolve => setImmediate(resolve))
    assert.equal(admitted, false)
    first!(0.1)
    const settle = await second
    assert.notEqual(settle, null)
    settle!(null)
    assert.equal(await ceiling.admit(0.4), null)
    assert.throws(() => settle!(0), /settled twice/)
  })
})

describe('--if-changed', () => {
  test('dynamically loaded scenarios, their imports and the review fixtures are model-facing', async () => {
    const closure = await modelFacingClosure(SPEC)
    for (const path of [
      `${SCENARIO_DIR}/root-lead-admin-only-write.mts`,
      `${SCENARIO_DIR}/deleted-decision.mts`,
      'scripts/lib/flash-decision-eval/prover.mts',
      'scripts/lib/flash-dx-eval-transport.mts',
      'src/server/verify/coding-prove/kovo-sdk-oracle-docs.ts', // only a scenario file imports it
      'src/server/verify/policy-corroboration/case-file.ts',
      'src/server/verify/policy-corroboration/review-standard.ts',
      'src/server/verify/policy-corroboration/case-doc.ts',
      'src/server/verify/policy-corroboration/case-text.ts',
      'src/server/engine/coding-swarm/worker-checkpoint.ts',
      'tests/fixtures/c111-open-by-design/apps/fleet-go/README.md',
    ])
      assert.deepEqual(modelFacingChanges([path], closure), [path], path)
    assert.deepEqual(
      modelFacingChanges(
        ['docs/notes.md', `${SCENARIO_DIR}-notes.md`, import.meta.filename],
        closure,
      ),
      [],
    )
  })

  for (const { change, runs } of [
    { change: `${SCENARIO_DIR}/deleted-decision.mts`, runs: true },
    { change: 'docs/notes.md', runs: false },
  ])
    test(`origin/main...HEAD touching ${change} ${runs ? 'runs' : 'skips at $0'}`, async t => {
      const repo = scratch(t)
      // A hook-exported GIT_DIR would point git at the outer repo.
      const env = Object.fromEntries(
        Object.entries(process.env).filter(([k]) => !k.startsWith('GIT_')),
      )
      const git = (...args: string[]): void =>
        void execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@app-a.test', ...args], {
          cwd: repo,
          env,
          stdio: 'ignore',
        })
      const file = join(repo, change)
      mkdirSync(dirname(file), { recursive: true })
      writeFileSync(file, 'x\n')
      git('init', '-q', '-b', 'main')
      git('add', '.')
      git('commit', '-qm', 'base')
      git('update-ref', 'refs/remotes/origin/main', 'HEAD')
      git('rm', '-q', change)
      git('commit', '-qm', 'delete')
      const args = ['--spec', SPEC, '--if-changed', 'origin/main', '--dry-run']
      const res = await runMain(args, repo, env)
      assert.equal(res.status, 0, res.stderr)
      assert.match(
        res.stdout,
        runs
          ? /^FLASH_DX_TRIGGERED base=origin\/main changed=1 model_facing=1 /
          : /^FLASH_DX_SKIPPED_UNCHANGED base=origin\/main changed=1 model_facing=0 cost_usd=0$/,
      )
    })
})

describe('fail-closed loading', () => {
  test('discovery refuses an empty dir, a malformed export and an id that is not the file name', async t => {
    const dir = scratch(t)
    await assert.rejects(discoverDecisionPoints(dir), /no decision points/)
    const point = (id: string): string =>
      `export const scenario = { id: '${id}', role: 'root', polarity: 'tp_must_catch', prompt: 'p', checks: [], ` +
      'grade: () => ({ pass: true }) }\n'
    writeFileSync(join(dir, 'a.mts'), point('a'))
    assert.deepEqual(
      (await discoverDecisionPoints(dir)).points.map(p => p.id),
      ['a'],
    )
    writeFileSync(join(dir, 'b.mts'), point('a'))
    await assert.rejects(discoverDecisionPoints(dir), /b\.mts: id "a" is not the file name/)
    rmSync(join(dir, 'b.mts'))
    writeFileSync(join(dir, 'c.mts'), 'export const scenario = { id: "c", role: "critic" }\n')
    await assert.rejects(discoverDecisionPoints(dir), /c\.mts: `scenario` is not a/)
  })

  test('parseSpec refuses a half-tagged scenario and any arm or scenario no pair covers', () => {
    const arm = { id: 'a', label: 'a', promptCard: '' }
    const scenario = { id: 's', prompt: 'p' }
    const problems = (arms: object[], scenarios: object[]): string => {
      try {
        parseSpec({ arms, scenarios }, () => ({ pass: true }))
      } catch (err) {
        if (err instanceof SpecError) return err.message
        throw err
      }
      return 'accepted'
    }
    const twin = { ...scenario, role: 'tier2', polarity: 'clean_twin_must_reject' }
    assert.equal(problems([arm], [scenario]), 'accepted')
    assert.equal(problems([{ ...arm, role: 'tier2' }], [twin]), 'accepted')
    assert.match(
      problems([arm], [{ ...scenario, role: 'root' }]),
      /"role" and "polarity" go together/,
    )
    assert.match(problems([{ ...arm, role: 'critic' }], [scenario]), /"critic" is not one of root/)
    assert.match(problems([arm], [twin]), /scenario s: no arm has role tier2/)
    assert.match(
      problems([arm, { ...arm, id: 'b', role: 'root' }], [scenario]),
      /arm b: no scenario has role root/,
    )
  })
})
