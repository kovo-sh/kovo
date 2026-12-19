/**
 * runDagDispatch exit (qa bughunt P1): a handoff_override node exits 0 but never lands, so its strict `dependsOn`
 * dependents are skipped (exit null). Each job maps to a typed outcome; a skipped / never-run job is never filtered
 * out, so such a DAG reports non-zero and never re-enqueues its integration targets. An all-ok DAG still exits 0.
 * Hermetic: a throwaway repo dir, stubbed plan / execute, zero LLM / network (<5s).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { HANDOFF_OVERRIDE_DETAIL } from '../scripts/lib/gate-override.mts'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = async (rel: string) => (await import(pathToFileURL(join(REPO_ROOT, rel)).href)) as Rec
const dag = await load('scripts/lib/kovo-dispatch-dag.mjs')
const cli = await load('scripts/kovo-dispatch.mjs')

const roots: string[] = []
after(() => roots.forEach(r => rmSync(r, { recursive: true, force: true })))
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-dag-handoff-skip-'))
  roots.push(d)
  return d
}
/** A plain repo root (never read as git here) and a fixed plan base. */
const baseRepo = () => ({ repo: tmp(), sha: 'a'.repeat(40) })

/** Runs a 2-node DAG (`down` dependsOn `up`) whose `up` job settles with `upDetail`; returns exit + stderr. */
async function runPair(
  upDetail: string | null,
  downDeps: { dependsOn?: string[] } = { dependsOn: ['up'] },
) {
  const { repo, sha } = baseRepo()
  const nodes = dag.parseDagManifest(
    [
      { stream: 'up', promptFile: 'u.md' },
      { stream: 'down', promptFile: 'd.md', ...downDeps },
    ],
    { baseDir: tmp(), normalizeJob: cli.normalizeJob },
  )
  const executed: string[] = []
  let err = ''
  let out = ''
  const code = await dag.runDagDispatch(
    { dag: nodes, jobs: nodes.map((n: Rec) => n.job), autoMerge: false },
    {
      planFor: (o: Rec) => ({
        repoRoot: repo,
        baseSha: sha,
        jobs: [{ branch: `agents/${o.jobs[0].stream}` }],
      }),
      executePlan: async (_p: Rec, o: Rec) => {
        const stream = o.jobs[0].stream
        executed.push(stream)
        const detail = stream === 'up' ? upDetail : null
        return { exitCode: 0, rows: [{ stream, branch: `agents/${stream}`, exit: 0, detail }] }
      },
      leaseTouchedFiles: () => [],
      poolOk: () => true,
      env: {},
      stdout: { write: (c: string) => ((out += c), true) },
      stderr: { write: (c: string) => ((err += c), true) },
      signalTarget: {},
    },
  )
  return { code, err, out, executed }
}

describe('runDagDispatch: skipped dependents of a handoff_override node never report success', () => {
  it('handoff_override upstream + skipped strict dependent -> non-zero exit, no target requeue', async () => {
    const r = await runPair(HANDOFF_OVERRIDE_DETAIL)
    assert.deepEqual(r.executed, ['up'], 'the strict dependent never launches')
    assert.match(r.err, /DAG_SKIP id=down/)
    assert.notEqual(r.code, 0, r.out)
    assert.match(r.out, /DAG_DONE exit=[1-9]\d* jobs=2 ok=0 handoff_override=1 failed=0 skipped=1/)
  })

  it('a lone handoff_override node (no skipped work) keeps exit 0 but withholds the target requeue', async () => {
    const r = await runPair(HANDOFF_OVERRIDE_DETAIL, {})
    assert.deepEqual(r.executed.sort(), ['down', 'up'])
    assert.equal(r.code, 0, r.out)
    assert.match(r.err, /DAG_TARGET_REQUEUE_WITHHELD unlanded=up/)
  })

  it('an honest all-ok DAG still exits 0 and is not withheld', async () => {
    const r = await runPair(null)
    assert.deepEqual(r.executed, ['up', 'down'])
    assert.equal(r.code, 0, r.out)
    assert.doesNotMatch(r.err, /DAG_TARGET_REQUEUE_WITHHELD/)
  })
})
