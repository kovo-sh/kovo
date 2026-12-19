/**
 * Fleet split phase 2a: per-node `codexAttested` routing for codex jobs, with no sync of `~/.codex/auth.json`.
 *
 * - Backward compatibility: when no node declares `codexAttested`, only `local` is eligible, so codex stays local.
 * - Remote routing: from an unattested control plane (`local` declares `codexAttested: false`), a codex job routes to
 *   the attested remote node as its own node-restricted `remote` batch.
 * - Fail closed: with no attested node, dispatch refuses with CODEX_AUTH_MISSING before any spawn.
 * - The pool sync refuses `~/.codex/**` everywhere (local guard, payload builder, remote program, real CLI), even when
 *   the target node is attested.
 * Zero live LLM / ssh / network.
 */
import { after, describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnAsync } from './helpers/spawn-async.ts'
import { isCodexAttested, codexEligibleNodes } from '../scripts/lib/pool-capabilities.mts'
import { loadPoolConfig, PoolConfigError } from '../scripts/lib/pool-registry.mts'
import {
  AGY_AUTH_REFUSED,
  CODEX_AUTH_REFUSED,
  REMOTE_CREDS_PROGRAM,
  assertNotAgyAuthPath,
  buildCredsPayload,
  parseCredsResult,
  readLocalProfiles,
} from '../scripts/lib/pool-sync-creds.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const KOVO_DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const POOL_SYNC = join(REPO_ROOT, 'scripts', 'kovo-pool-sync.mjs')
const codex = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'dispatch-codex.mjs')).href
)) as Record<string, any>
const kd = (await import(pathToFileURL(KOVO_DISPATCH).href)) as Record<string, any>
const { splitLocalCliPlan } = await import('../scripts/lib/dispatch-agy.mts')

const ROOT = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-codex-attested-')))
after(() => rmSync(ROOT, { recursive: true, force: true }))
let seq = 0
const fresh = (name: string) => {
  const d = join(ROOT, `${name}-${++seq}`)
  mkdirSync(d, { recursive: true })
  return d
}
// Hermetic state for every child: never ~/.config/kovo (pool events, leases, agy registry).
process.env.KOVO_STATE_DIR = fresh('state')

const poolOf = (nodes: unknown[]) =>
  loadPoolConfig({ env: { KOVO_COMPUTE_POOL: JSON.stringify(nodes) } })
const AZURE_POOL = [
  { name: 'local', codexAttested: false },
  { name: 'omarchy', codexAttested: true },
  { name: 'kw-1' },
]

const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()

function makeRepo() {
  const root = fresh('repo-root')
  const repo = join(root, 'repo')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  git(repo, 'init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'README.md'), 'x\n')
  writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
  git(repo, 'add', '-A')
  git(repo, 'commit', '-q', '-m', 'init')
  const brief = join(root, 'brief.md')
  writeFileSync(brief, 'Summarize the pool node uptime table.\n')
  return { repo, brief }
}

async function dispatch(t: TestContext, nodes: unknown[], extra: string[] = []) {
  const { repo, brief } = makeRepo()
  const args = ['--stream', 'cx', '--prompt-file', brief, '--model', 'sol', '--mode', 'research']
  const r = await spawnAsync(
    t,
    process.execPath,
    [KOVO_DISPATCH, ...args, '--out', 'o.md', ...extra],
    {
      cwd: repo,
      env: { ...process.env, KOVO_POOL_OFF: '', CI: '', KOVO_COMPUTE_POOL: JSON.stringify(nodes) },
      signal: t.signal,
    },
  )
  return { code: r.status, stdout: r.stdout, stderr: r.stderr }
}
const planOf = (stdout: string) => JSON.parse(stdout).jobs as Record<string, any>[]

describe('codexAttested registry + eligibility', () => {
  it('unset codexAttested: only local is eligible (backward compatible); declared values win', () => {
    const legacy = poolOf(['local', 'kw-1', { name: 'kw-2' }])
    assert.deepEqual(
      codexEligibleNodes(legacy).map(n => n.name),
      ['local'],
    )
    assert.equal(
      legacy.some(n => 'codexAttested' in n),
      false,
      'registry shape unchanged when unset',
    )
    const azure = poolOf(AZURE_POOL)
    assert.deepEqual(
      codexEligibleNodes(azure).map(n => n.name),
      ['omarchy'],
    )
    assert.equal(isCodexAttested({ name: 'local', local: true }), true)
    assert.equal(isCodexAttested({ name: 'kw-1', local: false }), false)
    assert.throws(
      () => poolOf([{ name: 'omarchy', codexAttested: 'yes' }]),
      (e: Error) =>
        e instanceof PoolConfigError && /codexAttested must be a boolean/.test(e.message),
    )
  })

  it('placeCodexJob: attested local > attested remote > CODEX_AUTH_MISSING', () => {
    const env = (nodes: unknown[]) => ({ KOVO_COMPUTE_POOL: JSON.stringify(nodes) })
    const place = (nodes: unknown[], pool = 'auto', extra: Record<string, string> = {}) =>
      codex.placeCodexJob('sol', {
        pool,
        registry: () => poolOf(nodes),
        env: { ...env(nodes), ...extra },
      })
    assert.equal(codex.placeCodexJob('opus', { pool: 'auto', registry: () => [], env: {} }), null)
    for (const pool of ['auto', 'remote', 'local']) {
      const p = place(['local', { name: 'omarchy', codexAttested: true }], pool)
      assert.equal(p.kind, 'local', `attested local always wins (pool=${pool})`)
      assert.equal(p.reason, codex.CODEX_LOCAL_ONLY_REASON)
    }
    assert.equal(
      place(['kw-1', 'kw-2'], 'auto', { KOVO_POOL_OFF: '1' }).kind,
      'local',
      'pool off: the implicit local machine',
    )
    assert.equal(
      place(['kw-1', 'kw-2']).code,
      codex.CODEX_LOCAL_DISABLED_NO_ATTESTED_REMOTE,
      'no local entry parks local: never the implicit local machine',
    )
    assert.deepEqual(place(AZURE_POOL), {
      kind: 'remote',
      nodes: ['omarchy'],
      reason: 'local node is not codexAttested: attested remote node(s) only',
    })
    const none = place([{ name: 'local', codexAttested: false }, 'kw-1'])
    assert.equal(none.kind, 'refused')
    assert.equal(none.code, codex.CODEX_AUTH_MISSING)
    const explicitLocal = place(AZURE_POOL, 'local')
    assert.equal(explicitLocal.kind, 'refused', '--pool local never silently leaves the host')
    assert.match(explicitLocal.reason, /^CODEX_AUTH_MISSING: --pool local/)
  })

  it('a remote codex job runs alone on its attested node(s); a vanished attestation fails closed (null)', () => {
    const remote = {
      stream: 'r',
      backend: 'codex',
      placement: { pool: 'remote', codex: { kind: 'remote', nodes: ['omarchy'] } },
    }
    const plan = { pool: 'remote', jobs: [{ stream: 'c', backend: 'claude' }, remote] }
    const parts = codex.splitCodexRemotePlan(plan, splitLocalCliPlan)
    assert.deepEqual(
      parts.map((p: any) => [p.pool, p.jobs.map((j: any) => j.stream)]),
      [
        ['remote', ['c']],
        ['remote', ['r']],
      ],
    )
    assert.deepEqual(
      codex.splitCodexRemotePlan(parts[1], splitLocalCliPlan),
      [parts[1]],
      'idempotent',
    )
    const registry = () => poolOf(AZURE_POOL)
    assert.deepEqual(
      codex.codexBatchPoolNodes([remote], undefined, registry).map((n: any) => n.name),
      ['omarchy'],
    )
    const kept = [{ name: 'kw-1' }]
    assert.equal(codex.codexBatchPoolNodes([{ stream: 'c' }], kept, registry), kept)
    const revoked = () => poolOf([{ name: 'local', codexAttested: false }, 'omarchy'])
    assert.equal(codex.codexBatchPoolNodes([remote], undefined, revoked), null)
  })
})

describe('kovo-dispatch codex placement (real process)', { concurrency: true }, () => {
  it('legacy registry: codex stays local under --pool remote', async t => {
    const r = await dispatch(t, ['local', 'kw-1'], ['--pool', 'remote', '--dry-run'])
    assert.equal(r.code, 0, r.stderr)
    const [j] = planOf(r.stdout)
    assert.equal(j.backend, 'codex')
    assert.equal(j.placement.pool, 'local')
    assert.equal(j.placement.pinnedLocal, codex.CODEX_LOCAL_ONLY_REASON)
    assert.equal(j.placement.codex, undefined)
    assert.equal(j.remote, null)
  })

  it('unattested control plane: codex routes to the attested remote node (standard tier kept)', async t => {
    const r = await dispatch(t, AZURE_POOL, ['--dry-run'])
    assert.equal(r.code, 0, r.stderr)
    const [j] = planOf(r.stdout)
    assert.equal(j.backend, 'codex')
    assert.equal(j.placement.pool, 'remote')
    assert.equal(j.placement.pinnedLocal, null)
    assert.deepEqual(j.placement.codex.nodes, ['omarchy'])
    assert.ok(j.remote, 'shipped to the remote node')
    assert.equal(j.serviceTier, null, 'standard (non-fast) tier by default')
    assert.equal(
      j.codexArgv.some((a: string) => a.startsWith('service_tier=')),
      false,
    )
  })

  it('no attested node: dispatch refuses with CODEX_AUTH_MISSING (exit 2, nothing planned)', async t => {
    const r = await dispatch(t, [{ name: 'local', codexAttested: false }, 'kw-1'], ['--dry-run'])
    assert.equal(r.code, 2, `${r.stdout}\n${r.stderr}`)
    assert.match(r.stderr, /cx: CODEX_AUTH_MISSING: .*no remote pool node is codexAttested/)
    assert.equal(r.stdout, '')
  })

  it('executePlan hands run-batch a remote batch whose codex job is scoped to the attested node (spill: kw-1)', async () => {
    const { repo, brief } = makeRepo()
    const env = {
      ...process.env,
      KOVO_POOL_OFF: '',
      CI: '',
      KOVO_COMPUTE_POOL: JSON.stringify(AZURE_POOL),
    }
    type Seen = {
      pool: string
      nodes: string[]
      jobs: string[]
      scope: unknown[]
      spill: unknown[]
    }
    const seen: Seen[] = []
    const err: string[] = []
    const argv = [
      '--stream',
      'cx',
      '--prompt-file',
      brief,
      '--model',
      'sol',
      '--mode',
      'research',
      '--out',
      'o.md',
    ]
    await kd.runKovoDispatch(argv, {
      cwd: repo,
      env,
      stdout: { write: () => true },
      stderr: { write: (s: string) => err.push(s) },
      runBatch: async (opts: any, batchDeps: any) => {
        seen.push({
          pool: opts.pool,
          nodes: (batchDeps.poolNodes ?? []).map((n: { name: string }) => n.name),
          jobs: opts.jobs.map((j: { name: string }) => j.name),
          scope: opts.jobs.map((j: { nodes?: string[] }) => j.nodes),
          spill: opts.jobs.map(
            (j: { spill?: { nodes: string[]; from: string; to: string; kind: string } }) =>
              j.spill ? [j.spill.nodes, j.spill.from, j.spill.to, j.spill.kind] : null,
          ),
        })
        return { jobs: [] }
      },
    })
    const spill = [['kw-1'], 'sol', 'opus-medium', 'coding-worker']
    const want = [
      {
        pool: 'remote',
        nodes: ['omarchy', 'kw-1'],
        jobs: ['cx'],
        scope: [['omarchy']],
        spill: [spill],
      },
    ]
    assert.deepEqual(seen, want, err.join(''))
    assert.match(
      err.join(''),
      /CODEX_ATTESTED_REMOTE job=cx model=sol requested_pool=auto nodes=omarchy/,
    )
  })
})

/** Minimal local store: a `model_profiles` row + an owner-only credential file. */
function localData(dataDir: string, credentialId = 'model-0b1c') {
  mkdirSync(join(dataDir, 'credentials'), { recursive: true, mode: 0o700 })
  const db = new DatabaseSync(join(dataDir, 'kovo.sqlite'))
  try {
    db.exec(`CREATE TABLE model_profiles (id TEXT, name TEXT, endpoint TEXT, model TEXT, protocol TEXT,
      credential_id TEXT, priority INTEGER, enabled INTEGER, context_window INTEGER, max_tokens INTEGER,
      thinking_level TEXT, role_affinity TEXT, input_cost_per_mtok REAL, cached_input_cost_per_mtok REAL,
      output_cost_per_mtok REAL, health_state TEXT, cooldown_until INTEGER)`)
    db.prepare(
      `INSERT INTO model_profiles (id, name, endpoint, model, protocol, credential_id, priority, enabled)
       VALUES ('p1', 'Router', 'https://openrouter.ai/api/v1', 'm', 'responses', ?, 250, 1)`,
    ).run(credentialId)
  } finally {
    db.close()
  }
  const credPath = join(dataDir, 'credentials', credentialId)
  writeFileSync(credPath, 'sk-placeholder', { mode: 0o600 })
  return credPath
}

/** Fake HOME with a signed-in Codex layout (inert placeholder bytes). */
function codexHome() {
  const home = fresh('home')
  const auth = join(home, '.codex', 'auth.json')
  mkdirSync(dirname(auth), { recursive: true })
  writeFileSync(auth, '{"placeholder":true}', { mode: 0o600 })
  return { home, auth }
}

describe('pool-sync-creds: ~/.codex/** never leaves its node', () => {
  const refused = (fn: () => unknown) =>
    assert.throws(fn, (err: { code?: string }) => err?.code === CODEX_AUTH_REFUSED)

  it('every spelling of ~/.codex/auth.json (and links into it) fails closed; agy keeps its own code', () => {
    const { home, auth } = codexHome()
    for (const p of [
      auth,
      '~/.codex/auth.json',
      '$HOME/.codex/auth.json',
      '${HOME}/.codex',
      join(home, 'x', '..', '.codex'),
    ])
      refused(() => assertNotAgyAuthPath(p, { home }))
    const allowed = fresh('allowed')
    symlinkSync(auth, join(allowed, 'auth-link'))
    symlinkSync(join(home, '.codex'), join(allowed, 'dir-link'))
    refused(() => assertNotAgyAuthPath(join(allowed, 'auth-link'), { home }))
    refused(() => assertNotAgyAuthPath(join(allowed, 'dir-link', 'auth.json'), { home }))
    assert.throws(
      () => assertNotAgyAuthPath('~/.gemini/oauth_creds.json', { home }),
      (err: { code?: string }) => err?.code === AGY_AUTH_REFUSED,
    )
    assert.equal(assertNotAgyAuthPath('~/.codexx/a', { home }), join(home, '.codexx', 'a'))
  })

  it('a data dir, a credential, or an explicit payload path in ~/.codex is refused before any key read', () => {
    const { home, auth } = codexHome()
    const inCodex = join(home, '.codex', 'kovo-data')
    localData(inCodex)
    refused(() => readLocalProfiles(inCodex, { home }))
    const dataDir = fresh('data')
    localData(dataDir)
    rmSync(join(dataDir, 'credentials', 'model-0b1c'))
    symlinkSync(auth, join(dataDir, 'credentials', 'model-0b1c'))
    refused(() => readLocalProfiles(dataDir, { home }))
    // buildCredsPayload guards against the process home: the real ~/.codex/auth.json path, refused before any read.
    const credPath = join(homedir(), '.codex', 'auth.json')
    const explicit = {
      profiles: [{ row: { id: 'x', name: 'x', credentialId: 'model-x' }, credPath, sha256: '0' }],
    }
    refused(() => buildCredsPayload(explicit as never, new Set(['x'])))
    refused(() => buildCredsPayload(explicit as never, null))
  })

  it('the remote program refuses a data dir inside the (attested) remote node own ~/.codex', () => {
    const remoteHome = fresh('remote-home')
    const out = execFileSync(
      process.execPath,
      ['--input-type=module', '-e', REMOTE_CREDS_PROGRAM, join(remoteHome, '.codex'), 'apply'],
      { cwd: ROOT, env: { PATH: process.env.PATH, HOME: remoteHome }, input: '{"profiles":[]}' },
    ).toString()
    assert.deepEqual(parseCredsResult(out), { error: CODEX_AUTH_REFUSED })
  })

  it('kovo-pool-sync --with-creds (check and apply) exits 2 for a ~/.codex data dir, attested target or not', () => {
    const { home } = codexHome()
    const repo = fresh('sync-repo')
    const gitEnv = {
      PATH: process.env.PATH,
      HOME: home,
      GIT_AUTHOR_NAME: 't',
      GIT_AUTHOR_EMAIL: 't@example.invalid',
      GIT_COMMITTER_NAME: 't',
      GIT_COMMITTER_EMAIL: 't@example.invalid',
    }
    const g = (...args: string[]) => execFileSync('git', ['-C', repo, ...args], { env: gitEnv })
    g('init', '-q', '-b', 'main')
    mkdirSync(join(repo, 'worker'))
    writeFileSync(join(repo, 'worker', 'index.ts'), 'v1\n')
    g('add', '-A')
    g('commit', '-q', '-m', 'init')
    const dataDir = join(home, '.codex')
    localData(dataDir)
    const pool = JSON.stringify([
      { name: 'local', codexAttested: false },
      { name: 'w1', repoDir: '/r', codexAttested: true },
    ])
    const env = {
      ...gitEnv,
      KOVO_STATE_DIR: fresh('sync-state'),
      KOVO_COMPUTE_POOL: pool,
      KOVO_SYNC_REPO: repo,
      KOVO_FOUNDRY_DIR: repo,
      KOVO_SSH_BIN: 'false',
      KOVO_SCP_BIN: 'false',
    }
    for (const mode of [['--check'], []]) {
      const argv = [POOL_SYNC, ...mode, '--with-creds', '--json', '--data-dir', dataDir]
      const r = spawnSync(process.execPath, argv, { env, encoding: 'utf8' })
      assert.equal(r.status, 2, r.stderr)
      assert.match(r.stderr, new RegExp(`${CODEX_AUTH_REFUSED}: .*Codex sign-in path`))
      assert.equal(r.stdout, '')
    }
  })
})
