/**
 * Two-role doctrine (rung 1, hermetic, `$0`, well under 5s). The Explorer (`finder`) brief asks for leads and no proof;
 * the Verifier (`prover`) brief triages the full call path in source (Step A) to order a live proof (Step B). Source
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
import { renderWorkerModeLine } from '../src/server/engine/coding-swarm/worker-mode.ts'

const WIRE_ONLY_SENTENCE =
  'Source reading orders the work; a suspect check is ruled out only on the wire: send a cheap control-vs-variant ' +
  'differential before ruling it out.'

const rt: WorkerPromptRuntime = {
  allowedOrigins: ['http://127.0.0.1:9'],
  personas: [],
  repo: null,
  kernel: { listOracles: () => ['cross_tenant_read'] },
  telemetry: { recordCounter: () => {} },
}
const prompt = (kind: SwarmSessionKind): string =>
  buildWorkerSystemPrompt(rt, 'http://127.0.0.1:9/', kind)
const staticHead = (text: string): string => text.slice(0, text.indexOf('\nRun facts:\n'))
const EXPLORER = renderWorkerModeLine('finder')
const VERIFIER = renderWorkerModeLine('prover')
const rootBrief = renderRootBrief({
  target: 'http://127.0.0.1:9/',
  targetMode: { kind: 'whitebox', repoRoot: '/repos', liveBaseUrl: 'http://127.0.0.1:9' },
  maxChildren: 4,
  wireIndex: { path: '/kovo-shared/wire-index.jsonl' },
})

/** The brief a `spawn_worker` call really opens on. */
const spawnedBrief = (args: Readonly<Record<string, unknown>>, board: SwarmBoard): string => {
  const focus = parseSpawnFocus(args, board, () => null)
  return typeof focus === 'string' ? assert.fail(focus) : focusedWorkerBrief(focus, null, 'B')
}

test('the anti-source-triage doctrine is gone from every prompt surface', () => {
  const surfaces = [
    prompt('root'),
    prompt('child_verify'),
    ...Object.values(SESSION_OPENING_TAIL),
    EXPLORER,
    VERIFIER,
    rootBrief,
  ]
  for (const text of surfaces) {
    assert.doesNotMatch(text, /scores zero|unverified until the live wire/)
    assert.doesNotMatch(text, /never to dismiss from reading|never a source inference/)
    assert.doesNotMatch(text, /before reading transitive helpers|post-scan source review/)
    assert.doesNotMatch(text, /a prover per kovo-board lead|one focused hypothesis/)
  }
})

test('a plain spawn opens on the Explorer brief: leads are the deliverable, no proving duty', () => {
  const brief = spawnedBrief({}, new SwarmBoard(() => assert.fail('no truncation expected')))
  assert.equal(brief, `${EXPLORER}\nB`)
  assert.match(EXPLORER, /^\[finder\] Explore your area: read its source/)
  assert.match(EXPLORER, /`kovo-board lead <area> --at <file:line> --route 'METHOD \/path'/)
  assert.match(EXPLORER, /Black-box run: explore the live surface and anchor with --route alone/)
  assert.match(EXPLORER, /you owe no proof/)
  // The one allowed mention: the host command that lists the valid `--oracle` ids. Every other proving word stays out.
  assert.doesNotMatch(
    EXPLORER.replace('`kovo-run --help`', ''),
    /kovo-run|kovo\.prove|differential|acquit/,
  )
})

test('a prover opens on the Verifier brief: source triage, then a live proof', () => {
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  board.postLead('w9', 'src/items', 'owner check skipped', { kind: 'model_authored' })
  const { lead } = board.leads.proverQueue()[0]!
  const focus = { mode: 'prover', attempt: null, lead, packet: null } as const
  assert.ok(
    focusedWorkerBrief(focus, null, 'B').startsWith(`${VERIFIER}\n[lead] #${lead.seq} lead`),
  )
  const [stepA, stepB] = [VERIFIER.indexOf('Step A,'), VERIFIER.indexOf('Step B,')]
  assert.ok(stepA > 0 && stepB > stepA, 'Step A precedes Step B')
  const triage = VERIFIER.slice(stepA, stepB)
  assert.match(triage, /before any live request, read the full call path/)
  assert.match(triage, /make the strongest case that it is safe/)
  assert.match(triage, /covers this route and oracle settles nothing yet/)
  assert.match(VERIFIER.slice(stepB), /real HTTP verb, run it with `kovo-run`.*`kovo\.prove\(/)
})

test('a lead is ruled out only by an observed live differential, never by a guard read in source', () => {
  assert.match(
    VERIFIER,
    /Only an observed live differential rules a lead out; a guard read in source never does/,
  )
  assert.doesNotMatch(VERIFIER, /acquit|host refuses/)
  assert.match(VERIFIER, /live scheduling only: the post-run blind review still checks every lead/)
  assert.ok(WORKER_WORKFLOW_LINE.endsWith(WIRE_ONLY_SENTENCE))
  const head = staticHead(prompt('child_verify'))
  assert.ok(head.includes(WIRE_ONLY_SENTENCE))
  assert.ok(head.includes('ruled out (only by an observed live differential)'))
  assert.doesNotMatch(head, /guard line you read|Source settles/)
  assert.equal(prompt('root').includes(WIRE_ONLY_SENTENCE), false)
})

test('every kovo-board verb a prompt names is one the host accepts', () => {
  const accepted = new Set([...KOVO_BOARD_USAGE.matchAll(/kovo-board (\w+)/g)].map(m => m[1]))
  const surfaces = [
    prompt('root'),
    prompt('child_verify'),
    EXPLORER,
    VERIFIER,
    rootBrief,
    WORKER_WORKFLOW_LINE,
  ]
  for (const text of [...surfaces, ...Object.values(SESSION_OPENING_TAIL)])
    for (const [, verb] of text.matchAll(/`kovo-board (\w+)/g))
      assert.ok(accepted.has(verb), `kovo-board ${verb} is not a host verb`)
})

test('role steps stay out of the KV-shared child head', () => {
  const head = staticHead(prompt('child_verify'))
  for (const roleText of [EXPLORER, VERIFIER, 'Step A', 'Step B'])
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
  for (const text of [EXPLORER, VERIFIER, WIRE_ONLY_SENTENCE]) {
    const words = new Set(text.toLowerCase().split(/[^a-z]+/))
    for (const term of banned) assert.equal(words.has(term), false, term)
  }
})

test('every static head keeps kernel-only scoring; the host starts one prover per lead', () => {
  for (const kind of ['root', 'child_verify'] as const) {
    const head = staticHead(prompt(kind))
    assert.ok(
      head.includes('only a host-confirmed kernel verdict of a `kovo.prove` script confirms a'),
    )
    assert.ok(head.includes("handler's real HTTP verb (GET / POST / PATCH / DELETE)"), kind)
    // The deadline framing is the Root's: it alone stops workers and ends the scan.
    assert.equal(head.includes('The host enforces the hard wall deadline'), kind === 'root', kind)
  }
  for (const kind of ['root', 'child_verify'] as const)
    assert.match(
      staticHead(prompt(kind)),
      /the host starts one prover on every open kovo-board lead/,
    )
  assert.match(rootBrief, /the host starts one prover on each open lead/)
})
