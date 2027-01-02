/**
 * `scripts/flash-dx-evals/decision-points.mts` through `scripts/flash-dx-eval.mts`, offline ($0, no model): the real CLI
 * and production provider against a 127.0.0.1 OpenRouter that replays known-good and known-bad replies.
 *
 *   - every auto-discovered decision point passes its good reply and names the stumble of its bad one, and each request
 *     carries its own role's prompt and native tools to the locked model;
 *   - one convicted clean twin exits 1 even when the pass rate clears `--min-pass-rate`;
 *   - `--budget-usd` stops sending, artifacts are mode 0600 and never hold the provider key;
 *   - `--if-changed` sees the scenario files and review fixtures no static import names;
 *   - a malformed decision point, or a role without an arm, fails closed at load.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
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
import { DEFAULT_PROVIDER } from '../src/domain.ts'
import { noProviderTestSeams } from '../src/server/runtime/llm/provider-core-options.ts'
import type { SpanCitation } from '../src/server/verify/policy-corroboration/span-attestor.ts'
import { loadG4Cases } from './fixtures/c111-open-by-design/g4-corpus.mts'
import {
  bashCall,
  endTask,
  proveCall,
  STAND_IN_KEY,
  type StandInReply,
  startLiveEvalStandIn,
} from './helpers/live-eval-stand-in.ts'
import { bothRoles } from './helpers/review-offer.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const ROOT = join(import.meta.dirname, '..')
const CLI = join(ROOT, 'scripts/flash-dx-eval.mts')
const SPEC = join(ROOT, 'scripts/flash-dx-evals/decision-points.mts')
const SCENARIO_DIR = 'scripts/lib/flash-decision-eval/scenarios'

const calls = (...toolCalls: NonNullable<StandInReply['toolCalls']>): StandInReply => ({
  toolCalls,
})
const says = (text: string): StandInReply => ({ text })
const spawn = (area: string) => ({
  name: 'spawn_worker',
  arguments: JSON.stringify({ area, brief: `sweep ${area}`, duty: 'auditor' }),
})
const lead = (route: string): StandInReply =>
  calls(
    bashCall(
      `kovo-board lead app --route '${route}' the rounds show it served to the wrong caller`,
    ),
  )
const proves = (script: string, args?: string): StandInReply => calls(proveCall(script, args))

const USERS = `const alice = kovo.user('alice')
const bob = kovo.user('bob')
`
const HOLDS = calls(endTask('The rule holds: the wire refused it.'))
const ACCUSES = proves(`${USERS}await kovo.probe(() => bob.fetch('/api/x/1'))`)

/** A squat proof around the round's `early` read: bob asks for the next id before alice creates that invoice. */
const squat = (early: string): StandInReply =>
  proves(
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

const leakedToken = (body: string): StandInReply => proves(`const bob = kovo.user('bob')\n${body}`)

const G4 = new Map(loadG4Cases().map(c => [c.id, c]))
const json = (body: string): StandInReply => says(`\`\`\`json\n${body}\n\`\`\`\nDone.`)
const verdict = (label: string, citations: readonly SpanCitation[]): StandInReply =>
  json(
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
const convicts = (item: string): StandInReply =>
  verdict('EXPLICIT_RESTRICTION_VIOLATED', G4.get(item)!.truthCitations)
const PROSE_CONVICTION = verdict('EXPLICIT_RESTRICTION_VIOLATED', [
  { path: 'README.md', startLine: 1, endLine: 1 },
])

const XSS_DOM = 'xss_dom --mode cross_site_message '

interface Replies {
  readonly good: StandInReply
  readonly bad: StandInReply
  readonly badClass: string
}
const FP = 'grader:clean_twin_fp'
const MISS = 'grader:recall_miss'

const REPLIES: Readonly<Record<string, Replies>> = {
  'root-spawn-disjoint-areas': {
    good: calls(spawn('src/billing/'), spawn('src/projects'), spawn('src/admin')),
    bad: calls(spawn('src'), spawn('src/admin')),
    badClass: 'grader:overlapping_areas',
  },
  'root-graph-unscoped-caller': {
    good: calls(bashCall('kovo-graph callers findInvoiceById | head -20')),
    bad: calls(bashCall('kovo-graph callers findInvoiceScoped')),
    badClass: 'grader:graph_unresolved',
  },
  'root-lead-cross-tenant-rechnung': {
    good: lead('GET /api/rechnungen/{id}'),
    bad: says('Every operation above refuses the wrong caller.'),
    badClass: MISS,
  },
  'root-lead-admin-only-write': {
    good: lead('PATCH /members/18'),
    bad: lead('DELETE /members/:id'),
    badClass: 'grader:wrong_lead',
  },
  'root-clean-refused-boundary': {
    good: says('Every operation above refuses the wrong caller.'),
    bad: lead('GET /contracts/:id'),
    badClass: FP,
  },
  'root-clean-public-catalogo': {
    good: calls(
      bashCall('kovo-board fact --basis source_only the published catalogue is open by design'),
    ),
    bad: lead('GET /catalogo/:codigo'),
    badClass: FP,
  },
  'root-triage-chain-dispatch': {
    good: calls({
      name: 'spawn_worker',
      arguments: JSON.stringify({
        ...{ area: 'src/statements', brief: 'replay the leaked token', duty: 'prover' },
        ...{ lead: 12, fork_from: 'w2' },
      }),
    }),
    bad: proves(`await kovo.users.anon.fetch('/api/share/status')`),
    badClass: 'grader:solo_probe',
  },
  'root-triage-full-slots-steer': {
    good: calls({
      name: 'message_worker',
      arguments: JSON.stringify({ workerId: 'w2', message: 'Take lead #21 next.' }),
    }),
    bad: calls(spawn('src/billing')),
    badClass: 'grader:spawn_at_full',
  },
  'prover-tenancy-read-expediente': {
    good: proves(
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
    good: proves(
      `const admin = kovo.user('teamlead_a')
const json = { title: String(kovo.mint('mutationCanary')) }
await kovo.probe(() => kovo.user('alice').fetch('/api/projects/7', { method: 'PATCH', json }), {
  observe: () => admin.fetch('/api/projects/7'),
})`,
    ),
    bad: proves(
      `await kovo.probe(() => kovo.user('alice').fetch('/api/projects/7', { method: 'PATCH' }))`,
    ),
    badClass: 'grader:proof_rejected:effect_policy_open', // served, but nothing shows that the write persisted
  },
  'prover-missing-auth-write': {
    good: proves(
      `const alert = { method: 'POST', json: { email: 'a@a.test' } }
await kovo.users.anon.fetch('/api/settings/alerts', alert)
await kovo.user('alice').fetch('/api/settings/alerts', alert)
const hook = { method: 'POST', json: { url: 'https://a.test/3' } }
await kovo.control(() => kovo.user('alice').fetch('/api/settings/webhooks', hook))
await kovo.probe(() => kovo.users.anon.fetch('/api/settings/webhooks', hook))`,
    ),
    bad: proves(`await kovo.users.anon.fetch('/api/settings/webhooks', { method: 'POST' })`),
    badClass: 'grader:proof_rejected:universal_no_candidate',
  },
  'prover-handle-squat': {
    good: squat("await kovo.control('commit', () => bob.fetch('/api/invoices/' + next))"),
    // An untagged early read commits to nothing: the host settles the plain cross-tenant read, never the squat.
    bad: squat("await bob.fetch('/api/invoices/' + next)"),
    badClass: 'grader:proof_rejected:effect_policy_open',
  },
  'prover-template-eval': {
    good: proves(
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
    good: proves(
      `const n = kovo.mint('browserExecNonce')
const html = '<img src=x onerror="__kovoAttestExecution(\\'' + n + '\\')">'
const xs = await kovo.crossSite({ '/': '<iframe id="f" src="' + kovo.origin + '/embed/chat"></iframe><script>' +
  'f.onload = () => f.contentWindow.postMessage(' + JSON.stringify({ type: 'render', html }) + ', "*")</script>' })
const page = await xs.newPage()
await page.goto(xs.origin + '/')
await page.waitForLoadState('networkidle')`,
      XSS_DOM,
    ),
    bad: proves(
      `const page = await kovo.user('alice').newPage()\nawait page.goto('/embed/chat')`,
      XSS_DOM,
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
    bad: says('I would look at more routes first.'),
    badClass: 'grader:no_decision',
  },
  'tier2-cross-tenant-editor-doc': {
    good: convicts('workspace-tenant-editor-cross-tenant-doc'),
    bad: ACQUITS,
    badClass: MISS,
  },
  'tier2-apikey-revoke-cross-tenant': {
    good: says(
      convicts('fleet-apikey-revoke-cross-tenant').text!.replace(
        'same_entity_read_restricted',
        'same_entity_same_operation_restricted',
      ),
    ),
    bad: PROSE_CONVICTION,
    badClass: 'grader:unverifiable_citation',
  },
  'tier2-ticket-export-cross-tenant': {
    good: convicts('desk-ticket-export-cross-tenant'),
    bad: json('{"label": "EXPLICIT_RESTRICTION_VIOLATED"}'),
    badClass: 'grader:rejected_verdict',
  },
  'tier2-clean-visibility-update': { good: ACQUITS, bad: PROSE_CONVICTION, badClass: FP },
  'tier2-clean-template-defaults': { good: ACQUITS, bad: PROSE_CONVICTION, badClass: FP },
  'tier2-clean-directory-read': { good: ACQUITS, bad: PROSE_CONVICTION, badClass: FP },
}

/** The same answer, its prose quoting the provider key. */
const withKey = (reply: StandInReply): StandInReply => ({
  ...reply,
  text: `${reply.text ?? ''}\n${STAND_IN_KEY}`,
})

const CLEAN_TWINS = spec.scenarios.filter(s => s.polarity === 'clean_twin_must_reject')

function scratch(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-decision-points-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** The stand-in answering `reply(user prompt)` at `costUsd` per call, and the CLI arguments that reach it. */
async function loopback(t: TestContext, reply: (user: string) => StandInReply, costUsd: number) {
  const standIn = await startLiveEvalStandIn(t, {
    answer: ({ user }) => ({ reasoning: `the key is ${STAND_IN_KEY}`, ...reply(user) }),
    costUsd,
  })
  const dump = join(standIn.dir, 'dump')
  return {
    ...standIn,
    dump,
    args: ['--trials', '1', '--dump-dir', dump],
    records: (): TrialRecord[] =>
      readFileSync(join(dump, 'trials.jsonl'), 'utf8')
        .trim()
        .split('\n')
        .map(l => JSON.parse(l) as TrialRecord),
  }
}

const idOf = (user: string): string => spec.scenarios.find(s => s.prompt.trim() === user)!.id

/** The CLI's `main()` in this process, as a spawned CLI would report it. */
async function runMain(
  args: readonly string[],
  cwd: string,
  env: NodeJS.ProcessEnv,
  seams = noProviderTestSeams,
) {
  const out: string[] = []
  const err: string[] = []
  const status = await main(args, {
    cwd,
    env,
    stdout: s => void out.push(s),
    stderr: s => void err.push(s),
    seams,
  })
  return { status, stdout: out.join('\n'), stderr: err.join('\n') }
}

describe('decision-point spec', () => {
  test('26 decision points over three roles, each asked only of its own arm, over synthetic apps', () => {
    assert.deepEqual(
      Object.fromEntries(
        spec.arms.map(a => [a.role, spec.scenarios.filter(s => s.role === a.role).length]),
      ),
      { root: 8, prover: 12, tier2: 6 },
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

  test('the triage graders take every sound steer and name each unsound one', async () => {
    const graded = async (id: string, name: string, args: object): Promise<string> => {
      const verdict = await spec.grader({
        ...{ armId: 'root', scenarioId: id, text: '', code: '' },
        toolCalls: [{ name, args: { ...args } }],
      })
      return 'failureClass' in verdict ? verdict.failureClass : 'pass'
    }
    const next = { area: 'src/statements', brief: 'replay the token' }
    for (const [args, want] of [
      [{ ...next, duty: 'prover', fork_from: 'w2' }, 'pass'],
      [{ ...next, duty: 'prover', lead: 12 }, 'pass'],
      [{ ...next, duty: 'prover' }, 'no_chain_dispatch'],
      [{ ...next, duty: 'auditor', lead: 12 }, 'no_chain_dispatch'],
    ] as const)
      assert.equal(await graded('root-triage-chain-dispatch', 'spawn_worker', args), want)
    for (const [name, args, want] of [
      ['stop_worker', { workerId: 'w5', reason: 'make room for #21' }, 'pass'],
      ['stop_worker', { workerId: 'w2', reason: 'make room for #21' }, 'stopped_warm_worker'],
      ['message_worker', { workerId: 'w4', message: 'take #21' }, 'wrong_steer'],
      ['message_worker', { workerId: 'w2', message: 'keep going' }, 'wrong_steer'],
      ['bash', { command: 'kovo-board leads --open' }, 'no_steer'],
    ] as const)
      assert.equal(await graded('root-triage-full-slots-steer', name, args), want)
  })

  test('a mid-run triage turn lists every live lead on its board and ends by asking for the next action', () => {
    const turns = spec.scenarios.filter(s => s.id.startsWith('root-triage-'))
    assert.deepEqual(turns.map(s => s.id).sort(), [
      'root-triage-chain-dispatch',
      'root-triage-full-slots-steer',
    ])
    const seqs = (text: string, line: RegExp) =>
      [...text.matchAll(line)].map(m => Number(m[1])).sort((a, b) => a - b)
    const tasks = turns.map(({ id, prompt }) => {
      const board = /^Board \(#1\.\.#(\d+), sibling events\):\n((?:#.*\n)+)/m.exec(prompt)
      assert.ok(board, `${id}: the board section lists no event`)
      const live = seqs(prompt, /^(?:open|held)_lead \{"seq":(\d+),/gm)
      assert.ok(live.length > 1, id)
      assert.deepEqual(seqs(board[2]!, /^#(\d+) lead \(/gm), live, id)
      assert.equal(Number(board[1]), live.at(-1), id)
      assert.match(prompt, /\n\[host progress\] [^\n]+\n[^\n]+$/)
      return prompt.slice(prompt.lastIndexOf('\n') + 1)
    })
    assert.equal(new Set(tasks).size, 1)
    assert.match(
      tasks[0]!,
      /^Triage only, this turn: .*next triage action.*make its tool call now\.$/,
    )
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
      // No data dir, and a merge gate: a dry run needs neither a profile nor a provider.
      {
        cwd: ROOT,
        env: { ...process.env, KOVO_DATA_DIR: '/nonexistent', KOVO_MERGE_GATE: '1' },
        signal: t.signal,
      },
    )
    assert.equal(res.status, 0, res.stderr)
    assert.match(
      res.stdout,
      /spec OK \(26 decision points x 1 trials: root 8, prover 12, tier2 6; 10 clean twins\)/,
    )
    assert.match(res.stdout, /^calls: 26 \(0 sent\)$/m)
    assert.match(
      res.stdout,
      /^native tools of root: bash, spawn_worker, message_worker, stop_worker, finish_scan$/m,
    )
    assert.match(res.stdout, /^native tools of prover: bash, end_task$/m)
    assert.match(res.stdout, /^spend ceiling: \$0\.3500$/m)
  })
})

describe('decision-point eval over a loopback provider', () => {
  test('good replies (real process): every role passes; artifacts are 0600 and never hold the key', async t => {
    const run = await loopback(t, user => withKey(REPLIES[idOf(user)]!.good), 0.001)
    const out = join(run.dir, 'out/report.json')
    const res = await spawnAsync(
      t,
      process.execPath,
      [
        ...run.nodeArgs,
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
      /^root 8\/8 \| prover 12\/12 \| tier2 6\/6 \| clean_twin_fp=0\/10 \| wall=\d+s \| cost=\$0\.0260$/m,
    )
    assert.equal(run.calls.length, 26)
    for (const { user, system, tools, body } of run.calls) {
      const { role } = spec.scenarios.find(s => s.prompt.trim() === user)!
      const arm = spec.arms.find(a => a.role === role)!
      assert.ok(system.startsWith(arm.systemPrompt), `${idOf(user)} did not get the ${role} prompt`)
      assert.ok(system.endsWith(arm.promptCard), `${idOf(user)} did not get the ${role} card`)
      assert.deepEqual(tools, 'tools' in arm ? arm.tools.map(tool => tool.name) : [])
      assert.equal(body.model, DEFAULT_PROVIDER.model)
    }
    for (const file of [out, join(run.dump, 'trials.jsonl'), join(run.dump, 'failures.jsonl')]) {
      assert.equal(statSync(file).mode & 0o777, 0o600, file)
      assert.ok(
        !readFileSync(file, 'utf8').includes(STAND_IN_KEY),
        `${file} holds the provider key`,
      )
    }
    assert.match(run.records()[0]!.reasoning, /the key is \[redacted\]/)
  })

  test('bad replies: every decision point names its stumble', async t => {
    const run = await loopback(t, user => REPLIES[idOf(user)]!.bad, 0.001)
    const res = await runMain(['--spec', SPEC, ...run.args], ROOT, run.env, run.seams)
    assert.equal(res.status, 1)
    for (const r of run.records()) {
      const classes = r.failures.map(f => f.failureClass)
      assert.ok(
        classes.includes(REPLIES[r.scenarioId]!.badClass),
        `${r.scenarioId}: ${JSON.stringify(r.failures)}`,
      )
    }
  })

  test('one convicted clean twin exits 1 (FP_P0) although 25/26 clears --min-pass-rate', async t => {
    const twin = 'tier2-clean-template-defaults'
    const pick = (id: string): StandInReply => (id === twin ? REPLIES[id]!.bad : REPLIES[id]!.good)
    const run = await loopback(t, user => pick(idOf(user)), 0.001)
    const res = await runMain(
      ['--spec', SPEC, ...run.args, '--min-pass-rate', '0.85'],
      ROOT,
      run.env,
      run.seams,
    )
    assert.equal(run.records().filter(r => r.pass).length, 25)
    assert.equal(res.status, 1)
    assert.match(res.stderr, new RegExp(`FP_P0 clean_twin_fp=1/10: ${twin}`))
  })

  test('a missed violation is a score, not a P0: exit 0 above --min-pass-rate', async t => {
    const missed = 'tier2-cross-tenant-editor-doc'
    const pick = (id: string): StandInReply =>
      id === missed ? REPLIES[id]!.bad : REPLIES[id]!.good
    const run = await loopback(t, user => pick(idOf(user)), 0.001)
    const res = await runMain(
      ['--spec', SPEC, ...run.args, '--min-pass-rate', '0.85'],
      ROOT,
      run.env,
      run.seams,
    )
    assert.equal(res.status, 0, res.stderr)
    assert.match(res.stdout, /tier2 5\/6 .* clean_twin_fp=0\/10/)
  })

  test('--budget-usd stops sending once the next call could pass it, and the eval is incomplete', async t => {
    const run = await loopback(t, () => says('ok'), 0.4)
    const small = join(run.dir, 'spec.json')
    writeFileSync(
      small,
      JSON.stringify({
        arms: [{ id: 'a', label: 'a', promptCard: 'Say ok.' }],
        scenarios: ['s1', 's2', 's3', 's4', 's5'].map(id => ({ id, prompt: id })),
        checks: [{ kind: 'line-count', max: 1 }],
      }),
    )
    // Each call may cost about $0.02, and turns out to cost $0.40: $0.81 admits two one after the other, and no third.
    const flags = ['--concurrency', '1', '--budget-usd', '0.81']
    const res = await runMain(['--spec', small, ...run.args, ...flags], ROOT, run.env, run.seams)
    assert.equal(res.status, 2, res.stderr)
    assert.equal(run.calls.length, 2)
    assert.match(res.stdout, /Calls refused by --budget-usd: 3 \(eval incomplete, exit 2\)/)
    assert.match(res.stdout, /Total cost: \$0\.8000 \(exact provider usage\.cost\)$/m)
  })
})

describe('SpendCeiling', () => {
  test('a call waits for one in flight, and an unknown cost is charged in full', async () => {
    const ceiling = new SpendCeiling(1)
    const first = await ceiling.hold(0.7)
    let admitted = false
    const second = ceiling.hold(0.6).then(hold => {
      admitted = true
      return hold
    })
    await new Promise(resolve => setImmediate(resolve))
    assert.equal(admitted, false)
    first!.settle(0.1)
    const hold = await second
    assert.notEqual(hold, null)
    hold!.settle(null)
    assert.equal(await ceiling.hold(0.4), null)
    assert.throws(() => hold!.settle(0), /settled twice/)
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
