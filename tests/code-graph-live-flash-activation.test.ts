/**
 * Live Flash `kovo-graph` activation: the overview's fan-in prefers resolved edges (rank <= import, fallback
 * name-unique), its `subclasses` example names the base whose subclasses declare the most methods (0-method bases
 * skipped), an ambiguous callee adds a `symbols` example; child opening turns inline the compact `code-graph.md`
 * (the Root keeps the one-line pointer); the bash tool and the run facts name `kovo-graph` without moving the static
 * head.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import { renderOverview } from '../src/server/discovery/code-graph/overview.ts'
import { CODE_GRAPH_SCHEMA_SQL } from '../src/server/discovery/code-graph/schema.ts'
import { codeGraphOpeningLine } from '../src/server/engine/coding-swarm/code-graph-plane.ts'
import { CODE_GRAPH_SUMMARY_FILE } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import {
  buildWorkerSystemPrompt,
  type WorkerPromptRuntime,
} from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { CODING_SWARM_TOOLS } from '../src/server/engine/coding-swarm/tool-surface.ts'
import { renderOpeningTurn } from '../src/server/engine/coding-swarm/worker-checkpoint.ts'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

/** One in-memory graph: `defs` rows are `[id, parentId, name, callable]`, edges `[callerId, targetId, rank]`. */
function graph(opts: {
  defs: ReadonlyArray<readonly [number, number | null, string, 0 | 1]>
  heritage?: ReadonlyArray<readonly [number, string]>
  edges?: ReadonlyArray<readonly [number, number, number]>
  ambiguous?: string
}): DatabaseSync {
  const db = new DatabaseSync(':memory:')
  db.exec(CODE_GRAPH_SCHEMA_SQL)
  db.prepare(
    "INSERT INTO files (id, path, grammar, lines, sha1, parse_errors) VALUES (1, 'app/m.py', 'python', 10, 'x', 0)",
  ).run()
  const def = db.prepare(
    `INSERT INTO defs (id, file_id, parent_id, path, name, name_via, qualname, owner, is_local, kind, callable,
       start_line, line, end_line) VALUES (?, 1, ?, 'app/m.py', ?, 'name', ?, NULL, 0, 'function', ?, 1, 1, 2)`,
  )
  for (const [id, parent, name, callable] of opts.defs) def.run(id, parent, name, name, callable)
  const href = db.prepare(
    "INSERT INTO header_refs (def_id, role, head, via, line) VALUES (?, 'heritage', ?, 'name', 1)",
  )
  for (const [defId, head] of opts.heritage ?? []) href.run(defId, head)
  const call = db.prepare(
    "INSERT INTO calls (id, file_id, caller_id, line, callee, receiver_kind, node_type) VALUES (?, 1, ?, 1, ?, 'none', 'call')",
  )
  const edge = db.prepare(
    "INSERT INTO call_edges (caller_id, call_id, target_id, tier, rank, n) VALUES (?, ?, ?, 't', ?, 1)",
  )
  let callId = 1
  for (const [caller, target, rank] of opts.edges ?? []) {
    call.run(callId, caller, `c${callId}`)
    edge.run(caller, callId, target, rank)
    callId++
  }
  if (opts.ambiguous !== undefined) {
    call.run(callId, null, opts.ambiguous)
    db.prepare('INSERT INTO name_counts (name, owned, target_id, cnt) VALUES (?, 0, 1, 2)').run(
      opts.ambiguous,
    )
  }
  return db
}

const lineOf = (text: string, head: string): string =>
  text.split('\n').find(l => l.startsWith(head)) ?? ''

describe('kovo-graph overview ranking', () => {
  const callers: Array<readonly [number, null, string, 1]> = [
    [10, null, 'c1', 1],
    [11, null, 'c2', 1],
    [12, null, 'c3', 1],
  ]

  it('fan-in counts resolved edges (rank <= 4) and ignores name-unique guesses when any exist', () => {
    const db = graph({
      defs: [[1, null, 'guessed', 1], [2, null, 'resolved', 1], ...callers],
      edges: [
        [10, 1, 5],
        [11, 1, 5],
        [12, 1, 5],
        [10, 2, 4],
      ],
    })
    const fanIn = lineOf(renderOverview(db), 'fan-in')
    assert.equal(fanIn, 'fan-in      resolved (1)')
    assert.match(renderOverview(db), /kovo-graph callers resolved --depth 3/)
  })

  it('fan-in falls back to rank <= 5 when no resolved edge exists', () => {
    const db = graph({
      defs: [[1, null, 'guessed', 1], ...callers],
      edges: [
        [10, 1, 5],
        [11, 1, 5],
      ],
    })
    assert.equal(lineOf(renderOverview(db), 'fan-in'), 'fan-in      guessed (2)')
  })

  it('the subclasses example picks the base by total subclass method count, skipping 0-method bases', () => {
    const db = graph({
      defs: [
        // Three empty subclasses of `Migration` (most frequent base, 0 methods).
        [20, null, 'M1', 0],
        [21, null, 'M2', 0],
        [22, null, 'M3', 0],
        // One `View` subclass with two methods, one `Form` subclass with one.
        [30, null, 'AdminView', 0],
        [31, 30, 'get', 1],
        [32, 30, 'post', 1],
        [40, null, 'LoginForm', 0],
        [41, 40, 'clean', 1],
      ],
      heritage: [
        [20, 'Migration'],
        [21, 'Migration'],
        [22, 'Migration'],
        [30, 'View'],
        [40, 'Form'],
      ],
    })
    const text = renderOverview(db)
    assert.match(lineOf(text, 'bases'), /^bases {7}Migration 3/)
    assert.match(lineOf(text, 'examples'), /kovo-graph subclasses View(?: |$)/)
    assert.doesNotMatch(text, /subclasses Migration/)
  })

  it('no subclasses example when every base has only 0-method subclasses', () => {
    const db = graph({ defs: [[20, null, 'M1', 0]], heritage: [[20, 'Migration']] })
    assert.doesNotMatch(renderOverview(db), /kovo-graph subclasses/)
  })

  it('an ambiguous callee adds a `kovo-graph symbols <top-ambig>` example', () => {
    const db = graph({ defs: [[1, null, 'save', 1]], ambiguous: 'save' })
    const text = renderOverview(db)
    assert.match(lineOf(text, 'ambiguous'), /^ambiguous {3}save 1->2defs/)
    assert.match(lineOf(text, 'examples'), /kovo-graph symbols save/)
    const plain = renderOverview(graph({ defs: [[1, null, 'save', 1]] }))
    assert.doesNotMatch(plain, /kovo-graph symbols/)
  })
})

describe('opening turn: children see the code graph inline, the Root keeps the pointer', () => {
  const planeDir = mkdtempSync(join(tmpdir(), 'kovo-cg-g2-'))
  dirs.push(planeDir)
  const summary =
    '# code graph · 3 files · 9 defs · 0 parse-error files\nexamples    kovo-graph subclasses View\n'
  writeFileSync(join(planeDir, CODE_GRAPH_SUMMARY_FILE), summary)
  const plane = { hostDir: planeDir, mountedAt: '/kovo-shared' }
  const turn = (kind: 'root' | 'child_audit' | 'child_verify'): string =>
    renderOpeningTurn(
      {
        area: 'a',
        workerId: 'w',
        checkpointHeader: '',
        sharedPlaneFacts: codeGraphOpeningLine(plane, kind),
        surface: '',
        kind,
        brief: '',
      },
      [],
    )

  it('child_audit / child_verify open with the turn-1 kovo-graph imperative above the inline code-graph.md', () => {
    for (const kind of ['child_audit', 'child_verify'] as const) {
      const text = turn(kind)
      const header =
        'Code graph READY (inline below — do NOT cat code-graph.md). Start THIS turn by running 1-2 `kovo-graph` ' +
        'queries in bash (e.g. `kovo-graph subclasses <Base>`, `kovo-graph symbols <fn>`, ' +
        '`kovo-graph decorated <Dec> --without <Guard>`, `kovo-graph callers <sym> --depth 3`) to map your area ' +
        'before `ls`/`rg`:'
      const line = codeGraphOpeningLine(plane, kind)
      assert.equal(line, `${header}\n${summary.trimEnd()}`, kind)
      assert.ok(text.includes(line), kind)
      assert.doesNotMatch(text, /^Code graph: kovo-graph overview/m, kind)
    }
  })

  it('the Root keeps the one-line pointer (its orientation card carries the summary)', () => {
    const line = codeGraphOpeningLine(plane, 'root')
    assert.equal(line.split('\n').length, 1)
    assert.match(line, /^Code graph: kovo-graph overview .*\/kovo-shared\/code-graph\.md$/)
    assert.ok(!line.includes('Code graph READY'))
    assert.ok(!turn('root').includes('# code graph ·'))
  })
})

describe('tool surface and run facts name kovo-graph', () => {
  it('the bash tool lists subclasses / --without and kovo-graph as a relay shim', () => {
    const bash = CODING_SWARM_TOOLS.find(t => t.function.name === 'bash')
    assert.ok(bash)
    const d = bash.function.description
    assert.match(
      d,
      /kovo-graph overview\|symbols\|callers\|callees\|subclasses\|decorated \[--without\]/,
    )
    assert.match(d.replace(/\n/g, ' '), /kovo-run \/ kovo-board \/ kovo-graph are relay shims/)
  })

  it('renderRunFacts carries the kovo-graph twin cue; the static head stays repo-independent', () => {
    const runtime = (repo: boolean): WorkerPromptRuntime => ({
      allowedOrigins: ['http://127.0.0.1:9'],
      personas: [],
      repo: (repo ? {} : undefined) as WorkerPromptRuntime['repo'],
      kernel: { listOracles: () => [] },
      telemetry: { recordCounter: () => {} },
    })
    for (const kind of ['root', 'child_audit', 'child_verify'] as const) {
      const wb = buildWorkerSystemPrompt(runtime(true), 'http://127.0.0.1:9', kind)
      const bb = buildWorkerSystemPrompt(runtime(false), 'http://127.0.0.1:9', kind)
      const [head, facts = ''] = wb.split('Run facts:')
      assert.equal(
        head,
        bb.split('Run facts:')[0],
        `${kind}: static head unchanged by the twin line`,
      )
      assert.ok(
        facts.includes(
          'query kovo-graph (subclasses / decorated --without / callers / symbols) or rg /repos for its unscoped twins',
        ),
        kind,
      )
    }
  })
})
