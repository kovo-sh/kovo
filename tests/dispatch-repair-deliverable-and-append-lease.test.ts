// Two dispatch bounce classes:
//  1. an auto-repair re-dispatch brief dropped the original `## Deliverable Check`, so a green cutover-shaped
//     (`*-delete-*`) branch failed DELIVERABLE_SCHEMA_INVALID and settled handoff_override (deliverable-check-carry.mts);
//  2. a lease-less DAG node (an `--append` entry without "lease") that won a lease-widened retry gained `lease` with no
//     `leaseOrigin`, and nodeTicketFacts crashed mid-dispatch (kovo-dispatch-lease-widen.mts).

import { describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  carryDeliverableCheck,
  deliverableCheckSection,
} from '../scripts/lib/deliverable-check-carry.mts'
import { type LeaseWidenRerun, retryLeaseWiden } from '../scripts/lib/kovo-dispatch-lease-widen.mts'
import { noCommitsResult } from '../scripts/lib/no-commits-outcome.mts'
import type { LeaseOrigin } from '../scripts/lib/merge-train-lease-source.mts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const NODE = process.execPath
const { nodeTicketFacts } = (await import(
  '../scripts/lib/kovo-dispatch-dag-lease.mjs' as string
)) as {
  nodeTicketFacts: (job: Record<string, unknown>) => { lease?: { kind: string; globs: string[] } }
}

function scratch(t: TestContext): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kd-repair-deliverable-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

const ORIGINAL_BRIEF = [
  '# Delete legacy paths',
  '',
  'Remove the old module.',
  '',
  '## Deliverable Check',
  '```json',
  '{ "must_exist": [{ "kind": "file", "path": "keep.ts" }], "must_not_exist": [{ "kind": "file", "path": "old.ts" }] }',
  '```',
  '',
  '## Verification',
  'Run the tests.',
  '',
].join('\n')
const REPAIR_PROMPT = '# Auto-repair attempt 1/2\n\nThe merge gate failed: fix the failing test.\n'

/** Real `check-cutover-manifest.mts` process: the same CLI worker-self-check runs on the dispatched brief. */
function checkManifest(brief: string, stream: string, repo: string) {
  const r = spawnSync(
    NODE,
    [
      join(ROOT, 'scripts/check-cutover-manifest.mts'),
      '--brief',
      brief,
      '--repo',
      repo,
      '--stream',
      stream,
    ],
    {
      cwd: ROOT,
      encoding: 'utf8',
      env: { ...process.env, NODE_TEST_CONTEXT: undefined },
    },
  )
  return { status: r.status, out: `${r.stdout}${r.stderr}` }
}

describe('auto-repair brief carries the original Deliverable Check', () => {
  it('copies the section verbatim (heading .. next h2) and leaves other sections behind', () => {
    const section = deliverableCheckSection(ORIGINAL_BRIEF)
    assert.ok(section?.startsWith('## Deliverable Check\n```json'))
    assert.ok(!section?.includes('## Verification'))
    const c = carryDeliverableCheck(REPAIR_PROMPT, '/briefs/ob.md', () => ORIGINAL_BRIEF)
    assert.equal(c.kind, 'carried')
    assert.ok(c.kind === 'carried' && c.prompt.startsWith(REPAIR_PROMPT.trimEnd()))
    assert.ok(c.kind === 'carried' && c.prompt.trimEnd().endsWith(section!))
    assert.match(
      c.kind === 'carried' ? c.prompt : '',
      /copied verbatim from the original brief \(ob\.md\)/,
    )
  })

  it('is a no-op when the original has none or the repair brief already carries one; unreadable is surfaced', () => {
    assert.deepEqual(
      carryDeliverableCheck(REPAIR_PROMPT, '/b.md', () => '# Plain brief\n'),
      {
        kind: 'none',
        prompt: REPAIR_PROMPT,
      },
    )
    const already = `${REPAIR_PROMPT}\n${deliverableCheckSection(ORIGINAL_BRIEF)}\n`
    assert.equal(carryDeliverableCheck(already, '/b.md', () => ORIGINAL_BRIEF).kind, 'none')
    const missing = carryDeliverableCheck(REPAIR_PROMPT, '/nonexistent/kd-brief.md')
    assert.deepEqual(missing, { kind: 'unreadable', error: 'ENOENT' })
  })

  it('a green cutover-shaped branch passes the real manifest check only with the carried section', t => {
    const dir = scratch(t)
    writeFileSync(join(dir, 'keep.ts'), 'export {}\n')
    const original = join(dir, 'original.md')
    writeFileSync(original, ORIGINAL_BRIEF)
    const stream = 'ob-r5-delete-legacy-paths-r2'
    const bare = join(dir, 'repair-bare.md')
    writeFileSync(bare, REPAIR_PROMPT)
    const before = checkManifest(bare, stream, dir)
    assert.equal(before.status, 1, before.out)
    assert.match(before.out, /DELIVERABLE_SCHEMA_INVALID .*cutover-shaped stream/)
    const c = carryDeliverableCheck(REPAIR_PROMPT, original)
    assert.equal(c.kind, 'carried')
    const repaired = join(dir, 'repair-1.md')
    writeFileSync(repaired, c.kind === 'carried' ? c.prompt : '')
    const after = checkManifest(repaired, stream, dir)
    assert.equal(after.status, 0, after.out)
    assert.match(after.out, /OK 2 deliverable rule\(s\) hold/)
    // The original rules stay enforced against the repaired tree: a resurrected deleted file fails closed.
    writeFileSync(join(dir, 'old.ts'), 'export {}\n')
    const regressed = checkManifest(repaired, stream, dir)
    assert.equal(regressed.status, 1, regressed.out)
    assert.match(regressed.out, /DELIVERABLE_NOT_DELETED/)
  })

  it('a genuinely broken original section is carried broken and still fails closed', t => {
    const dir = scratch(t)
    const original = join(dir, 'broken.md')
    writeFileSync(original, '# Brief\n\n## Deliverable Check\n```json\n{ "must_exist": [ }\n```\n')
    const c = carryDeliverableCheck(REPAIR_PROMPT, original)
    assert.equal(c.kind, 'carried')
    const repaired = join(dir, 'repair-1.md')
    writeFileSync(repaired, c.kind === 'carried' ? c.prompt : '')
    const r = checkManifest(repaired, 'feat-normal-brief', dir)
    assert.equal(r.status, 1, r.out)
    assert.match(r.out, /DELIVERABLE_SCHEMA_INVALID .*malformed JSON/)
  })
})

type Job = { stream: string; promptFile: string; mode: string }
type Node = { id: string; kind: 'job'; job?: Job; lease?: string[]; leaseOrigin?: LeaseOrigin }
type Opts = { jobs: Job[]; dag?: Node[] | null; noLeaseWidenRetry?: boolean }
type Row = { stream: string; mode: string; exit: number; detail: string | null; log: string | null }

async function widenOnce(t: TestContext, node: Omit<Node, 'job'>) {
  const dir = scratch(t)
  mkdirSync(join(dir, 'repo', 'scripts', 'lib'), { recursive: true })
  const promptFile = join(dir, 'brief.md')
  writeFileSync(promptFile, 'Appended brief.\n')
  const job: Job = { stream: node.id, promptFile, mode: 'implement' }
  const produced = noCommitsResult({ kind: 'blocked_lease', requestedPaths: ['scripts/lib/b.mts'] })
  const row: Row = {
    stream: node.id,
    mode: 'implement',
    exit: produced.exit,
    detail: produced.detail,
    log: '/l',
  }
  const reruns: Opts[] = []
  await retryLeaseWiden([row], { jobs: [job], dag: [{ ...node, job }] } as Opts, {
    repo: join(dir, 'repo'),
    briefDir: join(dir, 'briefs'),
    readResult: () => ({ kind: 'result' as const, text: 'LEASE_WIDEN: scripts/lib/b.mts\n' }),
    inLease: (f: string, lease: readonly string[]) => lease.includes(f),
    readPrompt: (f: string) => readFileSync(f, 'utf8'),
    lintBrief: () => true,
    say: () => {},
    rerun: async (o: Opts): Promise<LeaseWidenRerun<Row>> => {
      reruns.push(o)
      return { kind: 'row', row: { ...row, exit: 0, detail: null } }
    },
  })
  assert.equal(reruns.length, 1)
  return reruns[0]!.dag![0]!
}

describe('lease-widened retry of a lease-less (appended) DAG node', () => {
  it('gains the owner leaseOrigin with its first lease, so nodeTicketFacts never crashes', async t => {
    const retried = await widenOnce(t, { id: 'appended-no-lease', kind: 'job' })
    assert.deepEqual(retried.lease, ['scripts/lib/b.mts'])
    assert.deepEqual(retried.leaseOrigin, { kind: 'owner' })
    // The plan job buildDispatchPlan builds from this node (lease + leaseOrigin) -> the merge-train ticket.
    const facts = nodeTicketFacts({
      stream: retried.id,
      lease: retried.lease,
      leaseOrigin: retried.leaseOrigin,
    })
    assert.equal(facts.lease?.kind, 'owner')
    assert.deepEqual(facts.lease?.globs, ['scripts/lib/b.mts'])
    assert.throws(
      () => nodeTicketFacts({ stream: retried.id, lease: retried.lease }),
      /carries no leaseOrigin/,
      'the invariant stays fail-closed for a lease without an origin',
    )
  })

  it('a leased node keeps its own (derived) origin', async t => {
    const derived: LeaseOrigin = { kind: 'derived', fromSha: 'a'.repeat(40) }
    const retried = await widenOnce(t, {
      id: 'orphan-repair',
      kind: 'job',
      lease: ['scripts/lib/a.mts'],
      leaseOrigin: derived,
    })
    assert.deepEqual(retried.lease, ['scripts/lib/a.mts', 'scripts/lib/b.mts'])
    assert.deepEqual(retried.leaseOrigin, derived)
  })
})
