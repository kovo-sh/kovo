/**
 * pmr-bcd275a079db: `readDispatchManifest`'s `allowDeepDagReason` must reach the live-append path too, and
 * `--append <run> ...` must run the same fail-closed `DAG_PARALLELISM_VIOLATION` gate as a `--dag` launch over the
 * live DAG plus the appended nodes. One real-process spawn of `kovo-dispatch.mjs --append`; the rest run its
 * exported `main` in process against a loopback live-run descriptor (`$KOVO_STATE_DIR/dag-runs/<id>/meta.json`).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, describe, it } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { runKovoDispatchCli } from './helpers/dispatch-cli.ts'

const REPO = resolve(fileURLToPath(new URL('..', import.meta.url)))
const DISPATCH = join(REPO, 'scripts', 'kovo-dispatch.mjs')
const { resolveRepoContext } = (await import(pathToFileURL(DISPATCH).href)) as {
  resolveRepoContext(cwd: string): { mainRepo: string }
}

const dir = mkdtempSync(join(tmpdir(), 'dag-append-gate-'))
after(() => rmSync(dir, { recursive: true, force: true }))
const stateDir = join(dir, 'state')
const RUN = 'run-append-gate'
const liveNode = (id: string, dependsOn: string[]) => ({
  id,
  stream: `append-gate-${id}`,
  status: id === 'a' ? 'active' : 'pending',
  lease: null,
  exclusive: false,
  mode: 'implement',
  dependsOn,
  leaseWait: [],
  afterBranches: [],
})
mkdirSync(join(stateDir, 'dag-runs', RUN, 'inbox'), { recursive: true })
writeFileSync(
  join(stateDir, 'dag-runs', RUN, 'meta.json'),
  JSON.stringify({
    version: 1,
    runId: RUN,
    pid: process.pid,
    startTs: Date.now(),
    repo: resolveRepoContext(REPO).mainRepo,
    ownerRoom: null,
    baseRef: 'main',
    waveTitle: '',
    appendDeadlineTs: Date.now() + 3_600_000,
    closed: false,
    closedTs: null,
    nodes: [liveNode('a', []), liveNode('b', ['a']), liveNode('c', ['b'])], // a gated 3-hop run
  }),
)

function manifest(name: string, dependsOn: string, extra: Record<string, unknown> | null): string {
  const id = name.replace(/\.json$/, '')
  writeFileSync(join(dir, `${id}.md`), `# Task ${id}\n\nAdd a small helper and one focused test.\n`)
  const jobs = [{ id, stream: `append-gate-${id}`, promptFile: `${id}.md`, dependsOn: [dependsOn] }]
  const path = join(dir, name)
  writeFileSync(path, JSON.stringify(extra ? { ...extra, jobs } : jobs))
  return path
}
const DEEP = manifest('deep.json', 'c', null) // a -> b -> c -> deep: 4 hops
const DEEP_OVERRIDE = manifest('deepok.json', 'c', {
  allowDeepDagReason: 'a, b, c, deepok: justified serial cutover',
})
const SHALLOW_BAD_REASON = manifest('shallow.json', 'a', { allowDeepDagReason: 'x' })
const SHALLOW = manifest('wide.json', 'a', null)

const env = {
  PATH: process.env.PATH ?? '',
  HOME: dir,
  KOVO_STATE_DIR: stateDir,
  KOVO_POOL_OFF: '1',
}
const append = (file: string, ...more: string[]) =>
  runKovoDispatchCli(['--append', RUN, '--dag', file, '--dry-run', ...more], { cwd: REPO, env })

describe('--append runs the dag-parallelism gate over live + appended nodes', () => {
  it('real process: an append that deepens a live 3-hop run past the ceiling exits 2', () => {
    const r = spawnSync(process.execPath, [DISPATCH, '--append', RUN, '--dag', DEEP, '--dry-run'], {
      cwd: REPO,
      env,
      encoding: 'utf8',
    })
    assert.equal(r.status, 2, r.stderr)
    assert.match(r.stderr, /DAG_PARALLELISM_VIOLATION/)
    assert.match(r.stderr, /CRITICAL_PATH_TOO_DEEP \[a, b, c, deep\]/)
  })

  it('the manifest allowDeepDagReason (dropped before the fix) admits it with an audited override line', async () => {
    const r = await append(DEEP_OVERRIDE)
    assert.equal(r.code, 0, r.stderr)
    assert.match(
      r.stderr,
      /DAG_PARALLELISM_OVERRIDE codes=CRITICAL_PATH_TOO_DEEP reason="a, b, c, deepok: justified serial cutover"/,
    )
    assert.match(r.stdout, /APPEND_DRY_RUN run_id=run-append-gate jobs=deepok/)
  })

  it('--allow-deep-dag on the append CLI is the same audited override', async () => {
    const r = await append(DEEP, '--allow-deep-dag', 'a, b, c, deep: cli serial cutover')
    assert.equal(r.code, 0, r.stderr)
    assert.match(
      r.stderr,
      /DAG_PARALLELISM_OVERRIDE codes=CRITICAL_PATH_TOO_DEEP reason="a, b, c, deep: cli serial cutover"/,
    )
  })

  it('a malformed manifest reason is judged even on a clean append; a clean append passes', async () => {
    const bad = await append(SHALLOW_BAD_REASON)
    assert.equal(bad.code, 2)
    assert.match(
      bad.stderr,
      /DAG_PARALLELISM_VIOLATION: --allow-deep-dag \/ "allowDeepDagReason" needs a reason/,
    )
    const ok = await append(SHALLOW)
    assert.equal(ok.code, 0, ok.stderr)
    assert.doesNotMatch(ok.stderr, /DAG_PARALLELISM_(OVERRIDE|VIOLATION)/)
  })
})
