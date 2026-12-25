/**
 * Two-role doctrine (rung 1, hermetic, `$0`, well under 5s). The Explorer (`finder`) brief asks for leads and no proof;
 * the Verifier (`prover`) brief triages the full call path in source (Step A) before a live proof (Step B). A guard that
 * source cannot settle (black-box, indirect or run-time, contradicted by the wire) still needs a live control-vs-variant
 * differential: that rule rides both the shared static `child_verify` head and the Verifier brief. Neither the briefs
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
import { renderWorkerModeLine } from '../src/server/engine/coding-swarm/worker-mode.ts'

const WIRE_ONLY_SENTENCE =
  'An indirect or run-time guard, a live response that disagrees with the code, or a run without source ' +
  'is settled on the wire: send a cheap control-vs-variant differential before ruling it out.'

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
  assert.doesNotMatch(EXPLORER, /kovo-run|kovo\.prove|differential|acquit/)
})

test('a lead spawn opens on the Verifier brief: source triage, then a live proof for survivors', () => {
  const board = new SwarmBoard(() => assert.fail('no truncation expected'))
  const { seq: lead } = board.postLead('w9', 'src/items', 'owner check skipped').event
  assert.ok(spawnedBrief({ lead }, board).startsWith(`${VERIFIER}\n[lead] #${lead} lead`))
  const [stepA, stepB] = [VERIFIER.indexOf('Step A,'), VERIFIER.indexOf('Step B,')]
  assert.ok(stepA > 0 && stepB > stepA, 'Step A precedes Step B')
  const triage = VERIFIER.slice(stepA, stepB)
  assert.match(triage, /before any live request, read the full call path/)
  assert.match(triage, /make the strongest case that it is safe/)
  assert.match(triage, /covers this route and oracle/)
  assert.match(triage, /`kovo-board acquit <lead #> --basis source --at <file:line> /)
  assert.match(VERIFIER.slice(stepB), /real HTTP verb, run it with `kovo-run`.*`kovo\.prove\(/)
})

test('dynamic, black-box and wire-anomaly suspects are ruled out only by a live differential', () => {
  assert.match(
    VERIFIER,
    /Never acquit from source on a black-box run, when the guard is indirect, resolved at run time or not seen mounted/,
  )
  assert.match(
    VERIFIER,
    /when a live response disagrees with the code: only a live differential rules those out/,
  )
  assert.match(VERIFIER, /If the host refuses an acquit, go to Step B/)
  assert.ok(WORKER_WORKFLOW_LINE.endsWith(WIRE_ONLY_SENTENCE))
  assert.ok(staticHead(prompt('child_verify')).includes(WIRE_ONLY_SENTENCE))
  assert.equal(prompt('root').includes(WIRE_ONLY_SENTENCE), false)
})

test('role steps stay out of the KV-shared child head', () => {
  const head = staticHead(prompt('child_verify'))
  for (const roleText of [EXPLORER, VERIFIER, 'Step A', 'Step B', 'kovo-board acquit'])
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

test('every static head keeps kernel-only scoring; the Root may hand one prover several leads', () => {
  for (const kind of ['root', 'child_verify'] as const) {
    const head = staticHead(prompt(kind))
    assert.ok(
      head.includes('only a host-confirmed kernel verdict of a `kovo.prove` script confirms a'),
    )
    assert.ok(head.includes("handler's real HTTP verb (GET / POST / PATCH / DELETE)"), kind)
    // The deadline framing is the Root's: it alone stops workers and ends the scan.
    assert.equal(head.includes('The host enforces the hard wall deadline'), kind === 'root', kind)
  }
  assert.match(staticHead(prompt('root')), /one prover can settle several/)
  assert.match(rootBrief, /a prover gets one or more leads or hypotheses/)
})
