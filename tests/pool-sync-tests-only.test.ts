/**
 * `testsOnly` nodes (Mac test machines) in `scripts/kovo-pool-sync.mjs`: the guardian checkout and its deps arrive,
 * nothing secret ever does, and every other node is synced as before.
 *
 * Real processes over a loopback boundary: `ssh` / `scp` shims log every command and file, then run them under a fake
 * remote `$HOME`. The fake Mac's node and npm are only on the PATH its `.bash_profile` sets, as on the real ones. An
 * ordinary node answers with fixed probe lines. No network, no Docker.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { saveModelProvider } from '../src/server/runtime/llm/model-providers.ts'
import { Store } from '../src/server/store.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const POOL_SYNC = join(REPO_ROOT, 'scripts', 'kovo-pool-sync.mjs')
const DRIFT_CRON = join(REPO_ROOT, 'scripts', 'pool-drift-sync-cron.mts')
const KEY = 'sk-test-tests-only-key-7777'
const MAC = { name: 'mac-a', host: 'mac-a-ssh', testsOnly: true, os: 'darwin', arch: 'arm64' }
const LINUX = { name: 'worker-a' }
const FLAGS = ['--with-creds', '--with-image']
/** Nothing that reaches a test machine may name one of these. */
const SECRET =
  /credential|guardian-data|kovo\.sqlite|\.config\/kovo|compute-pool|anthropic|frozen-blind|oss-corpus|docker|kovo-worker:|sk-test/i

/** One file per command: parallel ssh calls appending to a shared log would tear each other's records. */
const SSH_SHIM = `#!/usr/bin/env bash
WIRE_DIR='@WIRE_DIR@'; REMOTE_HOME='@REMOTE_HOME@'
while [[ $# -gt 0 && "$1" != "--" ]]; do shift; done
shift; host="$1"; shift
[[ $# -eq 0 ]] && exit 0 # ControlMaster -O exit
env | cut -d= -f1 >>"$WIRE_DIR.env-$([[ "$host" == mac-* ]] && echo mac || echo other)"
printf '%s\\t%s' "$host" "$*" >"$(mktemp "$WIRE_DIR/XXXXXXXXXX")"
if [[ "$host" != mac-* ]]; then
  cat >/dev/null
  printf 'GUARDIAN_REPO=ok\\nGUARDIAN_HEAD=%s\\nGUARDIAN_REF=%s\\nGUARDIAN_ATTACHED=refs/heads/main\\n' "$SHA" "$SHA"
  printf 'GUARDIAN_WORKER_DEPS=ok\\nIMAGE=missing\\n'
  exit 0
fi
exec env -i HOME="$REMOTE_HOME" PATH=/usr/bin:/bin sh -c "$*"
`
const SCP_SHIM = `#!/usr/bin/env bash
WIRE_DIR='@WIRE_DIR@'
while [[ $# -gt 0 && "$1" != "--" ]]; do shift; done
printf '%s\\t%s' "\${3%%:*}" "scp $(head -c 15 "$2") \${3#*:}" >"$(mktemp "$WIRE_DIR/XXXXXXXXXX")"
cp "$2" "\${3#*:}"
`
/** The Mac's npm: installs what the fixture lockfiles need and records how it was called. */
const NPM_STUB = `#!/usr/bin/env bash
echo "$PWD $*" >>"$HOME/npm.log"
[[ " $* " == *" --ignore-scripts "* ]] || exit 9
dir=.; [[ " $* " == *" --prefix worker "* ]] && dir=worker
if [[ "$dir" = worker || "$PWD" == */worker ]]; then mkdir -p "$dir/node_modules/just-bash"; exit 0; fi
mkdir -p node_modules/playwright-core
echo '{}' >node_modules/playwright-core/package.json
cat >node_modules/playwright-core/cli.js <<'JS'
if (process.argv.slice(2).join(' ') !== 'install --dry-run chromium') process.exit(1)
const at = d => console.log('  Install location:    ' + process.env.HOME + '/Library/Caches/ms-playwright/' + d + '\\n')
for (const d of ['chromium-77', 'ffmpeg-9', 'chromium_headless_shell-77']) at(d)
JS
`

function fixture(t: TestContext, nodes: object[]) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-tests-only-'))
  t.after(() => rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }))
  const [bin, macBin, mac, local] = ['bin', 'mac-bin', 'mac-home', 'local'].map(d =>
    join(root, d),
  ) as [string, string, string, string]
  for (const d of [bin, macBin, mac, join(local, 'worker')]) mkdirSync(d, { recursive: true })
  const exe = (p: string, text: string) => writeFileSync(p, text, { mode: 0o755 })
  const wireDir = join(root, 'wire')
  mkdirSync(wireDir)
  // Written into the shims: ssh to a test machine starts without the coordinator's variables.
  const placed = (shim: string) =>
    shim.replaceAll('@WIRE_DIR@', wireDir).replaceAll('@REMOTE_HOME@', mac)
  exe(join(bin, 'ssh'), placed(SSH_SHIM))
  exe(join(bin, 'scp'), placed(SCP_SHIM))
  exe(join(macBin, 'npm'), NPM_STUB)
  symlinkSync(process.execPath, join(macBin, 'node'))
  writeFileSync(join(mac, '.bash_profile'), `export PATH="${macBin}:$PATH"\n`)

  const env = hermeticHostEnv(root, {
    KOVO_SSH_BIN: join(bin, 'ssh'),
    KOVO_SCP_BIN: join(bin, 'scp'),
    KOVO_SYNC_REPO: local,
    KOVO_COMPUTE_POOL: JSON.stringify({ nodes: [{ name: 'local' }, ...nodes] }),
  })
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, env, encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (note: string) => {
    writeFileSync(join(local, 'note.txt'), note)
    git(local, 'add', '-A')
    git(local, 'commit', '-q', '-m', note)
    env.SHA = git(local, 'rev-parse', 'HEAD')
    return env.SHA
  }
  git(root, 'init', '-q', '-b', 'main', local)
  // The machine runs the deps CLI of its own checkout.
  cpSync(join(REPO_ROOT, 'scripts', 'lib'), join(local, 'scripts', 'lib'), { recursive: true })
  writeFileSync(join(local, '.gitignore'), 'node_modules\n')
  writeFileSync(
    join(local, 'package.json'),
    '{"type":"module","dependencies":{"playwright-core":"1.0.0"}}\n',
  )
  writeFileSync(join(local, 'package-lock.json'), '{}\n')
  writeFileSync(join(local, 'worker', 'package-lock.json'), '{"worker":1}\n')
  commit('v1')

  const wire = (host: string) =>
    readdirSync(wireDir)
      .map(file => readFileSync(join(wireDir, file), 'utf8'))
      .filter(e => e.startsWith(`${host}\t`))
      .map(e => e.slice(host.length + 1))
  const exec = (script: string, args: string[]) =>
    spawnSync(process.execPath, [script, ...args], { env, encoding: 'utf8', timeout: 60_000 })
  const sync = (...args: string[]) => {
    rmSync(wireDir, { recursive: true })
    mkdirSync(wireDir)
    const r = exec(POOL_SYNC, ['--json', ...args])
    assert.notEqual(r.stdout, '', r.stderr)
    return { code: r.status, stderr: r.stderr, nodes: JSON.parse(r.stdout).nodes }
  }
  return {
    root,
    env,
    mac,
    checkout: join(mac, 'guardian-lab', 'repo'),
    git,
    commit,
    wire,
    exec,
    sync,
    installChromium: (...dirs: string[]) => {
      for (const d of dirs) {
        const dir = join(mac, 'Library', 'Caches', 'ms-playwright', d)
        mkdirSync(dir, { recursive: true })
        writeFileSync(join(dir, 'INSTALLATION_COMPLETE'), '')
      }
    },
  }
}

/** Real coordinator secrets, so `--with-creds` has a profile, a key, and state files it could send. */
async function coordinatorSecrets(env: Record<string, string>) {
  const home = env.HOME ?? assert.fail('HOME')
  const store = new Store(join(home, 'guardian-data'), { autoRecover: false })
  try {
    const { providerId } = saveModelProvider(
      { name: 'P', endpoint: 'https://llm.example/v1', protocol: 'responses', key: KEY },
      store,
    )
    const model = { providerId, name: 'M', model: 'm', contextWindow: 128_000 }
    const cost = { inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 }
    await saveModelProfile({ ...model, ...cost }, store, { skipConnectionCheck: true })
  } finally {
    store.close()
  }
  const state = join(home, '.config', 'kovo')
  mkdirSync(state, { recursive: true })
  for (const f of ['anthropic-cyber.env', 'frozen-blind-targets.json', 'oss-corpus-manifest.json'])
    writeFileSync(join(state, f), 'sk-test-state\n', { mode: 0o600 })
}

const CHROMIUM = ['chromium-77', 'chromium_headless_shell-77']

test('a missing checkout is created with its deps, then stays converged, then moves forward', t => {
  const f = fixture(t, [MAC])
  f.installChromium(...CHROMIUM)
  const checked = f.sync('--check')
  assert.equal(checked.code, 1)
  assert.equal(checked.nodes[0].status, 'drifted')
  assert.equal(checked.nodes[0].guardian.detail, 'remote_repo_missing')
  assert.equal(existsSync(f.checkout), false, '--check creates nothing')

  const created = f.sync()
  assert.equal(created.code, 0, JSON.stringify(created))
  assert.equal(created.nodes[0].status, 'synced')
  assert.equal(created.nodes[0].chromium.state, 'ok')
  assert.equal(f.git(f.checkout, 'rev-parse', 'HEAD'), f.env.SHA)
  assert.equal(f.git(f.checkout, 'symbolic-ref', 'HEAD'), 'refs/heads/main')
  assert.equal(f.git(f.checkout, 'remote'), '', 'no git remote, so nothing there needs a login')
  assert.ok(existsSync(join(f.checkout, 'worker', 'node_modules', 'just-bash')))
  assert.ok(existsSync(join(f.checkout, 'node_modules', 'playwright-core')))

  const again = f.sync()
  assert.equal(again.nodes[0].status, 'converged', JSON.stringify(again))
  assert.equal(
    f.wire(MAC.host).some(c => c.startsWith('scp ')),
    false,
  )

  const next = f.commit('v2')
  const moved = f.sync()
  assert.equal(moved.nodes[0].status, 'synced', JSON.stringify(moved))
  assert.equal(f.git(f.checkout, 'rev-parse', 'HEAD'), next)
})

test('a directory that holds other files is refused, not initialized', t => {
  const f = fixture(t, [MAC])
  mkdirSync(f.checkout, { recursive: true })
  writeFileSync(join(f.checkout, 'mine.txt'), 'keep')
  const r = f.sync()
  assert.equal(r.code, 1)
  assert.equal(r.nodes[0].guardian.detail, 'create_directory_not_empty')
  assert.equal(existsSync(join(f.checkout, '.git')), false)
})

test('no command or file names a secret, whatever the flags; their absence is not drift', async t => {
  const f = fixture(t, [LINUX, MAC])
  await coordinatorSecrets(f.env)
  f.installChromium(...CHROMIUM)
  const r = f.sync(...FLAGS)
  const mac = r.nodes.find((n: { node: string }) => n.node === MAC.name)
  assert.equal(mac.status, 'synced', JSON.stringify(mac))
  for (const key of ['creds', 'image', 'foundry', 'nodeRegistry'])
    assert.equal(mac[key].state, 'skip', key)
  const sent = f.wire(MAC.host)
  assert.ok(sent.length > 5)
  for (const c of sent) assert.doesNotMatch(c, SECRET)
  const files = sent.filter(c => c.startsWith('scp '))
  assert.equal(files.length, 1)
  assert.match(files[0] ?? '', /^scp # v\d git bundle/)
  for (const c of sent.filter(x => !x.startsWith('scp ')))
    assert.match(c, /^exec nice -n 19 bash -lc /)
  // Nor does the ssh process hold a variable it could send along (a user's `SendEnv`).
  const held = (who: string) =>
    new Set(readFileSync(join(f.root, `wire.env-${who}`), 'utf8').split('\n'))
  assert.ok(held('other').has('KOVO_COMPUTE_POOL'))
  for (const name of held('mac'))
    if (name) assert.match(name, /^(PATH|HOME|USER|LOGNAME|SSH_AUTH_SOCK|PWD|SHLVL|_)$/)
  // Positive control: the same run did offer them to the ordinary node.
  const linux = f.wire(LINUX.name).join('\n')
  for (const word of [/guardian-data/, /anthropic-cyber/, /compute-pool/, /docker/])
    assert.match(linux, word)

  const cron = f.exec(DRIFT_CRON, ['--nodes', MAC.name])
  assert.equal(cron.status, 0, cron.stdout + cron.stderr)
  assert.match(cron.stdout, /^POOL_DRIFT_SYNC converged nodes=1 drifted=none/)
})

test('an ad-hoc name or a parked entry of a test machine is still a test machine', async t => {
  const f = fixture(t, [LINUX, MAC, { ...MAC, name: 'mac-b', host: 'mac-b-ssh', disabled: true }])
  await coordinatorSecrets(f.env)
  for (const [target, host] of [
    ['other=mac-a-ssh', 'mac-a-ssh'],
    ['worker-a=mac-a-ssh', 'mac-a-ssh'],
    ['mac-a=mac-elsewhere', 'mac-elsewhere'],
    ['mac-b=mac-b-ssh', 'mac-b-ssh'],
    ['other=mac-b-ssh', 'mac-b-ssh'],
  ] as const) {
    f.sync('--check', '--nodes', target, ...FLAGS)
    const sent = f.wire(host)
    assert.ok(sent.length > 0, target)
    for (const c of sent) assert.doesNotMatch(c, SECRET, target)
  }
})

test('a missing Chromium is named as drift, by the sync and by the timer job', async t => {
  const f = fixture(t, [MAC])
  await coordinatorSecrets(f.env)
  f.installChromium('chromium-77', 'chromium_headless_shell-76')
  const r = f.sync()
  assert.equal(r.code, 1)
  assert.equal(r.nodes[0].status, 'drifted', JSON.stringify(r))
  assert.deepEqual(r.nodes[0].chromium, { state: 'missing', detail: 'chromium_headless_shell-77' })
  const cron = f.exec(DRIFT_CRON, [])
  assert.equal(cron.status, 1)
  assert.match(cron.stdout, /mac-a:drifted\(chromium_missing:chromium_headless_shell-77\)/)
})

test('another node gets the same commands with and without a test machine in the registry', async t => {
  const alone = fixture(t, [LINUX])
  const beside = fixture(t, [LINUX, MAC])
  // Same coordinator inputs (repo, secrets) for both runs; only the registry differs.
  await coordinatorSecrets(alone.env)
  for (const key of ['HOME', 'KOVO_SYNC_REPO', 'SHA']) beside.env[key] = alone.env[key] ?? ''
  alone.sync(...FLAGS)
  beside.sync(...FLAGS)
  const sorted = (f: typeof alone) => f.wire(LINUX.name).sort()
  assert.ok(sorted(alone).length > 5)
  assert.deepEqual(sorted(beside), sorted(alone))
  for (const c of sorted(alone)) assert.doesNotMatch(c, /^exec nice/)
})
