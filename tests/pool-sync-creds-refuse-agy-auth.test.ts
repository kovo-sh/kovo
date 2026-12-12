/**
 * pool-sync-creds: per-node Google/Antigravity (`agy`) sign-in files are local-only. Every node signs into its own
 * Google account, so `~/.gemini/**` and `~/.config/antigravity/**` must never be mirrored between nodes: explicit
 * paths, `~`/`$HOME` spellings, `..` traversal, and symlinks into those roots all fail closed with
 * `AGY_AUTH_LOCAL_ONLY_REFUSED`, while the default credential set keeps syncing ordinary profile keys.
 * Hermetic: a fake HOME in a temp dir, a minimal `model_profiles` table, and a real spawn of kovo-pool-sync.mjs.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, join, relative, resolve } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { fileURLToPath } from 'node:url'
import {
  AGY_AUTH_REFUSED,
  REMOTE_CREDS_PROGRAM,
  assertNotAgyAuthPath,
  buildCredsPayload,
  parseCredsResult,
  readLocalProfiles,
} from '../scripts/lib/pool-sync-creds.mts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'kovo-pool-sync.mjs')
const ROOT = mkdtempSync(join(tmpdir(), 'kovo-agy-auth-'))
after(() => rmSync(ROOT, { recursive: true, force: true }))
let seq = 0
const fresh = (name: string) => {
  const d = join(ROOT, `${name}-${++seq}`)
  mkdirSync(d, { recursive: true })
  return d
}
const refused = (fn: () => unknown) =>
  assert.throws(fn, (err: { code?: string }) => err?.code === AGY_AUTH_REFUSED)

const TOKEN_REL = ['.gemini', 'antigravity-cli', 'antigravity-oauth-token']

/** Fake HOME with a signed-in agy layout (file bytes are inert placeholders). */
function fakeHome() {
  const home = fresh('home')
  const token = join(home, ...TOKEN_REL)
  mkdirSync(dirname(token), { recursive: true })
  writeFileSync(token, 'agy-token-placeholder', { mode: 0o600 })
  writeFileSync(join(home, '.gemini', 'oauth_creds.json'), '{}', { mode: 0o600 })
  writeFileSync(join(home, '.gemini', 'settings.json'), '{}', { mode: 0o600 })
  mkdirSync(join(home, '.config', 'antigravity'), { recursive: true })
  writeFileSync(join(home, '.config', 'antigravity', 'session.json'), '{}', { mode: 0o600 })
  return { home, token }
}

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

describe('pool-sync-creds: agy sign-in paths are local-only', () => {
  it('explicit ~/.gemini/** and ~/.config/antigravity/** paths fail closed in every spelling', () => {
    const { home, token } = fakeHome()
    for (const p of [
      token,
      '~/.gemini/antigravity-cli/antigravity-oauth-token',
      '$HOME/.gemini/oauth_creds.json',
      '${HOME}/.gemini/settings.json',
      '~/.gemini',
      '~/.gemini/',
      join(home, '.gemini', 'never', 'created', 'file'),
      join(home, 'guardian-data', '..', '.gemini', 'oauth_creds.json'),
      relative(process.cwd(), token),
      '~/.config/antigravity/session.json',
      '~/.config/antigravity',
      `${home}/.config/antigravity/nested/deeper/`,
    ])
      refused(() => assertNotAgyAuthPath(p, { home }))
    for (const p of [
      join(home, 'guardian-data', 'credentials', 'model-0b1c'),
      '~/.gemini-backup/settings.json',
      '~/.config/antigravity-other/x',
      '~/.config',
    ])
      assert.equal(assertNotAgyAuthPath(p, { home }), resolve(p.replace(/^~/, home)))
  })

  it('symlinks (file, directory, dangling) into the agy roots fail closed', () => {
    const { home, token } = fakeHome()
    const allowed = fresh('allowed')
    symlinkSync(token, join(allowed, 'token-link'))
    symlinkSync(join(home, '.config', 'antigravity'), join(allowed, 'dir-link'))
    symlinkSync(join(home, '.gemini', 'not-yet-written'), join(allowed, 'dangling-link'))
    refused(() => assertNotAgyAuthPath(join(allowed, 'token-link'), { home }))
    refused(() => assertNotAgyAuthPath(join(allowed, 'dir-link', 'session.json'), { home }))
    refused(() => assertNotAgyAuthPath(join(allowed, 'dangling-link'), { home }))
  })

  it('the default credential set syncs ordinary keys and never includes agy sign-in paths', () => {
    const { home, token } = fakeHome()
    const dataDir = join(home, 'guardian-data')
    const credPath = localData(dataDir)
    const local = readLocalProfiles(dataDir, { home })
    assert.deepEqual(
      local.profiles.map(p => [p.row.name, p.credPath]),
      [['Router', credPath]],
    )
    assert.deepEqual(local.skipped, [])
    assert.ok(JSON.parse(buildCredsPayload(local, new Set(['p1']))).profiles[0].keyB64)

    // A credential file swapped for a symlink to the agy token aborts the whole read, not a silent skip.
    rmSync(credPath)
    symlinkSync(token, credPath)
    refused(() => readLocalProfiles(dataDir, { home }))

    // A data dir inside (or symlinked into) ~/.gemini is refused before any store read.
    const inside = join(home, '.gemini', 'kovo-data')
    localData(inside)
    refused(() => readLocalProfiles(inside, { home }))
    const viaLink = join(fresh('link-parent'), 'data')
    symlinkSync(inside, viaLink)
    refused(() => readLocalProfiles(viaLink, { home }))

    // An explicitly requested profile pointing at the process home's agy token never reads key bytes.
    const explicit = {
      profiles: [
        {
          row: { id: 'x', name: 'x', credentialId: 'model-x' },
          credPath: join(homedir(), ...TOKEN_REL),
          sha256: '0',
        },
      ],
    }
    refused(() => buildCredsPayload(explicit, new Set(['x'])))
    refused(() => buildCredsPayload(explicit, null))
  })

  it('the remote program refuses a data dir inside the remote node own ~/.gemini', () => {
    const remoteHome = fresh('remote-home')
    const out = execFileSync(
      process.execPath,
      [
        '--input-type=module',
        '-e',
        REMOTE_CREDS_PROGRAM,
        join(remoteHome, '.gemini', 'kovo-data'),
        'apply',
      ],
      { cwd: ROOT, env: { PATH: process.env.PATH, HOME: remoteHome }, input: '{"profiles":[]}' },
    ).toString()
    assert.deepEqual(parseCredsResult(out), { error: AGY_AUTH_REFUSED })
  })

  it('kovo-pool-sync --with-creds exits 2 with the typed refusal for a data dir under ~/.gemini', () => {
    const { home } = fakeHome()
    const repo = fresh('repo')
    const gitEnv = {
      PATH: process.env.PATH,
      HOME: home,
      GIT_AUTHOR_NAME: 't',
      GIT_AUTHOR_EMAIL: 't@example.invalid',
      GIT_COMMITTER_NAME: 't',
      GIT_COMMITTER_EMAIL: 't@example.invalid',
    }
    const git = (...args: string[]) => execFileSync('git', ['-C', repo, ...args], { env: gitEnv })
    git('init', '-q', '-b', 'main')
    mkdirSync(join(repo, 'worker'))
    writeFileSync(join(repo, 'worker', 'index.ts'), 'v1\n')
    git('add', '-A')
    git('commit', '-q', '-m', 'init')
    const poolFile = join(repo, '..', `pool-${seq}.json`)
    writeFileSync(poolFile, JSON.stringify({ nodes: ['local', { name: 'w1', repoDir: '/r' }] }))
    const dataDir = join(home, '.gemini', 'kovo-data')
    localData(dataDir)
    const env = {
      ...gitEnv,
      KOVO_STATE_DIR: fresh('state'),
      KOVO_POOL_CONFIG: poolFile,
      KOVO_SYNC_REPO: repo,
      KOVO_FOUNDRY_DIR: repo,
      KOVO_SSH_BIN: 'false',
      KOVO_SCP_BIN: 'false',
    }
    const argv = [SCRIPT, '--check', '--with-creds', '--json', '--data-dir', dataDir]
    const r = spawnSync(process.execPath, argv, { env, encoding: 'utf8' })
    assert.equal(r.status, 2, r.stderr)
    assert.match(r.stderr, new RegExp(`${AGY_AUTH_REFUSED}: .*sign-in path`))
    assert.equal(r.stdout, '')
  })
})
