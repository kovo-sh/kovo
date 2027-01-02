/**
 * Area-worker doctrine (rung 1, hermetic, `$0`, well under 5s). The one brief asks for leads and, for each at once, a
 * triage of the full call path in source (Step A) that orders a live proof (Step B). Source
 * triage never rules a lead out: only an observed live control-vs-variant differential does, and every `kovo-board`
 * verb a prompt names is one the host accepts (pmr-16e0d28901de / pmr-b542c2d98798). Neither the briefs
 * nor the head name a framework or a bug pattern, and the role text never enters the KV-shared head.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import {
  focusedWorkerBrief,
  parseSpawnFocus,
} from '../src/server/engine/coding-swarm/root-spawn-focus.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  buildWorkerSystemPrompt,
  SESSION_OPENING_TAIL,
  WORKER_WORKFLOW_LINE,
  type SwarmSessionKind,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { KOVO_BOARD_USAGE } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { workerDutyLine } from '../src/server/engine/coding-swarm/worker-mode.ts'

const PROVER_LINE = workerDutyLine('prover')

const WIRE_ONLY_SENTENCE =
  'Source reading orders the work; a suspect check is ruled out only on the wire: send a cheap control-vs-variant ' +
  'differential before ruling it out.'

const rt: WorkerPromptRuntime = {
  allowedOrigins: ['http://127.0.0.1:9'],
  personas: [],
  kernel: { listOracles: () => ['cross_tenant_read'] },
  telemetry: { recordCounter: () => {} },
}
const prompt = (kind: SwarmSessionKind): string =>
  buildWorkerSystemPrompt(rt, 'http://127.0.0.1:9/', kind)
const staticHead = (text: string): string => text.slice(0, text.indexOf('\nRun facts:\n'))
const [rootBrief, soloRootBrief] = ([4, 0] as const).map(maxChildren =>
  renderRootBrief({
    target: 'http://127.0.0.1:9/',
    maxChildren,
    wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
  }),
) as [string, string]

/** The brief a `spawn_worker` call really opens on. */
const spawnedBrief = (args: Readonly<Record<string, unknown>>, board: SwarmBoard): string => {
  const focus = parseSpawnFocus({ duty: 'prover', ...args }, board, () => null)
  return typeof focus === 'string' ? assert.fail(focus) : focusedWorkerBrief(focus, null, 'B')
}

test('the anti-source-triage doctrine is gone from every prompt surface', () => {
  const surfaces = [
    prompt('root'),
    prompt('root_solo'),
    prompt('child_prover'),
    ...Object.values(SESSION_OPENING_TAIL),
    PROVER_LINE,
    rootBrief,
    soloRootBrief,
  ]
  for (const text of surfaces) {
    assert.doesNotMatch(text, /scores zero|unverified until the live wire/)
    assert.doesNotMatch(text, /never to dismiss from reading|never a source inference/)
    assert.doesNotMatch(text, /before reading transitive helpers|post-scan source review/)
    assert.doesNotMatch(text, /a prover per kovo-board lead|one focused hypothesis/)
  }
})

test('a plain spawn opens on the prover brief: settle a lead, or post the flaw it describes, then prove it here', () => {
  const brief = spawnedBrief({}, new SwarmBoard())
  assert.equal(brief, `${PROVER_LINE}\nB`)
  assert.match(
    PROVER_LINE,
    /^\[prover\] Settle the lead this brief names; without one, take the gravest/,
  )
  assert.match(PROVER_LINE, /or post the flaw your brief describes/)
  assert.match(PROVER_LINE, /post it with `kovo-board lead`, claim it and prove it here too/)
  assert.doesNotMatch(PROVER_LINE, /you owe no proof|\[finder\]|\[source auditor\]/)
})

test('a spawn on a lead opens on the same brief, then the lead: source triage, then a live proof', () => {
  const board = new SwarmBoard()
  const { seq } = board.postLead('w9', 'src/items', 'owner check skipped', {
    kind: 'model_authored',
  }).event
  assert.ok(spawnedBrief({ lead: seq }, board).startsWith(`${PROVER_LINE}\n[lead] #${seq} lead`))
  const [stepA, stepB] = [PROVER_LINE.indexOf('Step A,'), PROVER_LINE.indexOf('Step B,')]
  assert.ok(stepA > 0 && stepB > stepA, 'Step A precedes Step B')
  const triage = PROVER_LINE.slice(stepA, stepB)
  assert.match(triage, /before any live request, read the full call path/)
  assert.match(triage, /make the strongest case that it is safe/)
  assert.match(triage, /covers this route and oracle settles nothing yet/)
  assert.match(
    PROVER_LINE.slice(stepB),
    /real HTTP verb, run it with `kovo-run`.*`await kovo\.setup\(fn\)`, `await kovo\.control\(fn\)` and `await kovo\.probe\(fn\)`/,
  )
})

test('a lead is ruled out only by an observed live differential, never by a guard read in source', () => {
  assert.match(
    PROVER_LINE,
    /Only an observed live differential rules a lead out; a guard read in source never does/,
  )
  assert.doesNotMatch(PROVER_LINE, /acquit|host refuses/)
  assert.match(
    PROVER_LINE,
    /Board posts are team coordination notes only: only sealed prove rounds enter Tier 1 confirmation or Tier 2 policy review\./,
  )
  assert.doesNotMatch(PROVER_LINE, /blind review/)
  assert.ok(WORKER_WORKFLOW_LINE.includes(WIRE_ONLY_SENTENCE))
  const head = staticHead(prompt('child_prover'))
  assert.ok(head.includes(WIRE_ONLY_SENTENCE))
  assert.ok(head.includes('ruled out (only by an observed live differential)'))
  assert.doesNotMatch(head, /guard line you read|Source settles/)
  for (const kind of ['root', 'root_solo'] as const)
    assert.equal(prompt(kind).includes(WIRE_ONLY_SENTENCE), false, kind)
})

test('a shared fact names its basis: recorded exchanges, or an untested hypothesis that closes no work', () => {
  for (const kind of ['child_auditor', 'child_prover'] as const) {
    const head = staticHead(prompt(kind))
    assert.match(head, /--basis wire cites exchanges/, kind)
    assert.match(head, /source_only is an untested hypothesis that closes no work/, kind)
    assert.doesNotMatch(head, /kovo-board note/, kind)
  }
  assert.match(KOVO_BOARD_USAGE, /--basis \(wire --exchange <id> \| source_only\) <text>/)
})

test('every kovo-board verb a prompt names is one the host accepts', () => {
  const accepted = new Set([...KOVO_BOARD_USAGE.matchAll(/kovo-board (\w+)/g)].map(m => m[1]))
  const surfaces = [
    prompt('root'),
    prompt('root_solo'),
    prompt('child_prover'),
    PROVER_LINE,
    rootBrief,
    soloRootBrief,
    WORKER_WORKFLOW_LINE,
  ]
  for (const text of [...surfaces, ...Object.values(SESSION_OPENING_TAIL)])
    for (const [, verb] of text.matchAll(/`kovo-board (\w+)/g))
      assert.ok(accepted.has(verb), `kovo-board ${verb} is not a host verb`)
})

test('role steps stay out of the KV-shared child head', () => {
  const head = staticHead(prompt('child_prover'))
  for (const roleText of [PROVER_LINE, 'Step A', 'Step B'])
    assert.equal(head.includes(roleText), false, roleText.slice(0, 40))
})

test('role doctrine carries no framework or bug-pattern hint', () => {
  const banned = [
    'role',
    'title',
    'project',
    'tag',
    'tenant',
    'admin',
    'owner',
    'member',
    'voter',
    'voters',
    'controller',
    'controllers',
    'decorator',
    'express',
    'django',
    'rails',
    'laravel',
    'spring',
    'graphql',
    'trpc',
  ]
  // The one approved exception (DJ-SSA-INTENT-FRAMING, pick a), word for word: everything around it stays banned.
  const approved =
    'Choose personas from `/kovo-shared/personas.json` that actually cross an unintended boundary (peer-to-peer across ' +
    'tenants, teams, or owners, or a lower-privilege actor invoking a higher-privilege action); proving an intended ' +
    'feature for an authorized role is never a finding. '
  const around = PROVER_LINE.split(approved)
  assert.equal(around.length, 2)
  for (const text of [...around, WIRE_ONLY_SENTENCE]) {
    const words = new Set(text.toLowerCase().split(/[^a-z]+/))
    for (const term of banned) assert.equal(words.has(term), false, term)
  }
})

test('every static head keeps kernel-only scoring; whoever claims a lead settles it', () => {
  for (const kind of ['root', 'root_solo', 'child_prover'] as const) {
    const head = staticHead(prompt(kind))
    assert.ok(
      head.includes('only a host-confirmed kernel verdict of a `kovo.probe` script confirms a'),
    )
    assert.ok(head.includes("handler's real HTTP verb (GET / POST / PATCH / DELETE)"), kind)
    // The deadline framing is the Root's: it alone stops workers and ends the scan.
    const isRoot = kind !== 'child_prover'
    assert.equal(head.includes('The host enforces the hard wall deadline'), isRoot, kind)
  }
  for (const kind of ['root', 'root_solo', 'child_prover'] as const)
    assert.match(
      staticHead(prompt(kind)),
      /whoever claims a lead settles it; the host starts no worker on a lead/,
    )
  assert.match(
    rootBrief,
    /an auditor reads one disjoint area of \/repos and posts kovo-board leads; a prover settles a lead/,
  )
  assert.match(rootBrief, /The host starts no worker on a lead/)
})
