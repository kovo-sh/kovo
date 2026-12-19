/**
 * scripts/pool-join.sh step 2 headless GUI hygiene: a headless worker gets its desktop/dictation/menu user units
 * disabled and stray GUI daemons stopped by exact name; an interactive registry node, the coordinator itself (same
 * machine-id, e.g. an alias looping back), --dry-run and --register-only never touch desktop services.
 * Hermetic: the real script runs end to end through a fake ssh that executes remote steps locally under a fake $HOME
 * with stub systemctl / pkill / docker first on PATH; scratch lives under ~/.cache/kovo/tmp.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const POOL_JOIN_SH = join(REPO_ROOT, 'scripts/pool-join.sh')
const SCRATCH_ROOT = process.env.KOVO_TMPDIR || join(homedir(), '.cache', 'kovo', 'tmp')
const WORKER_HASH = 'b'.repeat(40)
const UNITS = [
  'superwhisper.service',
  'omarchy-menu-server.service',
  'waybar.service',
  'mako.service',
  'swayosd.service',
  'hypridle.service',
  'hyprpaper.service',
  'elephant.service',
  'walker.service',
]
const PROCS = [
  'superwhisper',
  'waybar',
  'mako',
  'swayosd-server',
  'hypridle',
  'hyprpaper',
  'walker',
  'elephant',
  'Hyprland',
]
const PREFLIGHT_OK = [
  'cpus=32',
  'ram_kb=97000000',
  'docker=ok',
  'node=v99.0.0',
  'git=2.50.0',
  'fstype=btrfs',
  'cow=reflink',
  'rsync=ok',
  'claude=ok',
  'qemu=ok',
  'user=ops',
  'linger=yes',
  'kvm=rw',
  'npmrc=ok',
  'uvtoml=ok',
  'pkg=pacman',
].join(' ')

const BASE_ENV: NodeJS.ProcessEnv = {
  ...process.env,
  GIT_AUTHOR_NAME: 'pool-join-test',
  GIT_AUTHOR_EMAIL: 'pool-join@test.local',
  GIT_COMMITTER_NAME: 'pool-join-test',
  GIT_COMMITTER_EMAIL: 'pool-join@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}
for (const k of [
  'KOVO_COMPUTE_POOL',
  'KOVO_STATE_DIR',
  'KOVO_WARM_FARM_HOST',
  'KOVO_REMOTE_REPO_DIR',
  'KOVO_MACHINE_ID_FILE',
])
  delete BASE_ENV[k]

function writeExec(path: string, body: string[]) {
  writeFileSync(path, `${body.join('\n')}\n`)
  chmodSync(path, 0o755)
}

function gitRepo(dir: string, file: string) {
  mkdirSync(dir, { recursive: true })
  for (const args of [
    ['init', '-q', '-b', 'main'],
    ['add', '.'],
    ['commit', '-q', '-m', file],
  ]) {
    if (args[0] === 'add') writeFileSync(join(dir, file), `${file}\n`)
    const r = spawnSync('git', args, { cwd: dir, encoding: 'utf8', env: BASE_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
  }
}

/** `remoteMachineId`: the fake node's machine-id; `null` = the node is this very box (the coordinator's own id). */
function lab(t: TestContext, remoteMachineId: string | null) {
  mkdirSync(SCRATCH_ROOT, { recursive: true })
  const root = mkdtempSync(join(SCRATCH_ROOT, 'pool-join-gui-test-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const bin = join(root, 'bin')
  const home = join(root, 'home')
  const units = join(root, 'units')
  const procs = join(root, 'procs')
  const guiLog = join(root, 'gui.log')
  const sshLog = join(root, 'ssh.log')
  for (const d of [bin, home, units, procs]) mkdirSync(d, { recursive: true })
  for (const u of UNITS) writeFileSync(join(units, u), 'enabled\n')
  for (const p of PROCS) writeFileSync(join(procs, p), 'running\n')
  const midFile = join(root, 'machine-id')
  if (remoteMachineId !== null) writeFileSync(midFile, `${remoteMachineId}\n`)
  const midEnv = remoteMachineId === null ? '' : `KOVO_MACHINE_ID_FILE="${midFile}" `
  writeExec(join(bin, 'ssh'), [
    '#!/usr/bin/env bash',
    // The runtime smoke (kovo-runtime-smoke --host) ssh-es without `--`: answer its verdict first.
    `case "$*" in *kovo-runtime-smoke.mts*) echo '{"ok":true,"runtime":"podman","image":"kovo-worker:v4","elapsedMs":1}'; exit 0 ;; esac`,
    'while [[ $# -gt 0 && "$1" != "--" ]]; do shift; done; shift; host="$1"; shift',
    'printf "%s\\t%s\\n" "$host" "$(printf %s "$1" | tr "\\n" " ")" >>"$SSH_LOG"',
    'case "$1" in',
    `  *pool-join:preflight*) printf '%s\\n' ${PREFLIGHT_OK}; exit 0 ;;`,
    '  *ms-playwright*) echo "$FAKE_HOME/.cache/ms-playwright/x/chrome-headless-shell"; exit 0 ;;',
    `  *preflight-node-capabilities.ts*) echo '{"ok":true,"codes":[]}'; exit 0 ;;`,
    `  *pool-join:deps*) printf 'npm=skip\\nimage=fresh\\nworker_hash=%s\\n' "$FAKE_WORKER_HASH"; exit 0 ;;`,
    'esac',
    `${midEnv}HOME="$FAKE_HOME" PATH="$FAKE_BIN:$PATH" exec bash -c "$1"`,
  ])
  // Stubs: never the host's systemctl/pkill (the desktop running this test must stay untouched).
  writeExec(join(bin, 'systemctl'), [
    '#!/usr/bin/env bash',
    'printf "systemctl %s\\n" "$*" >>"$GUI_LOG"',
    '[[ "$1" == --user ]] || exit 3',
    'case "$2" in',
    '  is-enabled | is-active) [[ -e "$FAKE_UNITS/$4" ]] ;;',
    '  disable) [[ "$3" == --now ]] && rm -f "$FAKE_UNITS/$4" ;;',
    '  *) exit 3 ;;',
    'esac',
  ])
  writeExec(join(bin, 'pkill'), [
    '#!/usr/bin/env bash',
    'printf "pkill %s\\n" "$*" >>"$GUI_LOG"',
    '[[ "$1" == -x && "$2" == -u && "$4" == -- ]] || exit 2',
    '[[ -e "$FAKE_PROCS/$5" ]] && rm -f "$FAKE_PROCS/$5"',
  ])
  writeExec(join(bin, 'docker'), [
    '#!/usr/bin/env bash',
    'case "$1" in info) exit 0 ;; image) printf "%s\\n" "$FAKE_WORKER_HASH"; exit 0 ;; esac',
    'exit 1',
  ])
  const guardian = join(root, 'guardian')
  const foundry = join(root, 'foundry')
  gitRepo(guardian, 'guardian.txt')
  gitRepo(foundry, 'foundry.txt')
  const poolConfig = join(root, 'state', 'compute-pool.json')
  const env: NodeJS.ProcessEnv = {
    ...BASE_ENV,
    KOVO_SSH_BIN: join(bin, 'ssh'),
    KOVO_TMPDIR: join(root, 'scratch'),
    KOVO_STATE_DIR: join(root, 'smoke-state'),
    SSH_LOG: sshLog,
    GUI_LOG: guiLog,
    FAKE_HOME: home,
    FAKE_BIN: bin,
    FAKE_UNITS: units,
    FAKE_PROCS: procs,
    FAKE_WORKER_HASH: WORKER_HASH,
  }
  const live = (...args: string[]) =>
    spawnSync(
      'bash',
      [
        POOL_JOIN_SH,
        'kovo-worker-4',
        '--repo-dir',
        guardian,
        '--foundry-dir',
        foundry,
        '--pool-config',
        poolConfig,
        ...args,
      ],
      { cwd: REPO_ROOT, env, encoding: 'utf8', timeout: 30_000 },
    )
  const guiCalls = () =>
    existsSync(guiLog) ? readFileSync(guiLog, 'utf8').trim().split('\n').filter(Boolean) : []
  const sshCalls = () =>
    existsSync(sshLog) ? readFileSync(sshLog, 'utf8').trim().split('\n').filter(Boolean) : []
  return { poolConfig, live, guiCalls, sshCalls }
}

const hygieneLine = (stdout: string) =>
  stdout.split('\n').find(l => l.startsWith('pool-join: GUI_HYGIENE ')) ?? ''
const OTHER_MACHINE_ID = 'f'.repeat(32)
const ownMachineId = () => {
  try {
    return readFileSync('/etc/machine-id', 'utf8').trim()
  } catch {
    return ''
  }
}

describe('pool-join.sh headless GUI hygiene', () => {
  test('a headless worker disables desktop user units and stops GUI daemons by exact name; re-run is a no-op', t => {
    assert.notEqual(ownMachineId(), OTHER_MACHINE_ID)
    const l = lab(t, OTHER_MACHINE_ID)
    const first = l.live()
    assert.equal(first.status, 0, `${first.stdout}\n${first.stderr}`)
    assert.equal(
      hygieneLine(first.stdout),
      `pool-join: GUI_HYGIENE node=kovo-worker-4 status=checked units_stopped=${UNITS.length} procs_stopped=${PROCS.length}`,
    )
    assert.match(first.stdout, /^pool-join: READY node=kovo-worker-4/m)
    const calls = l.guiCalls()
    for (const u of UNITS)
      assert.ok(calls.includes(`systemctl --user disable --now ${u}`), calls.join('\n'))
    const killed = calls.filter(c => c.startsWith('pkill ')).map(c => c.split(' ').at(-1))
    assert.deepEqual(killed, PROCS, 'exact-name pkill only, Hyprland last')
    for (const c of calls.filter(c => c.startsWith('pkill ')))
      assert.match(c, /^pkill -x -u \d+ -- \S+$/)
    // Hygiene rides inside the bootstrap SSH call: no extra remote step.
    const markers = l.sshCalls().flatMap(c => /pool-join:([\w-]+)/.exec(c)?.[1] ?? [])
    assert.deepEqual(markers, ['preflight', 'bootstrap', 'deps', 'verify'])

    const again = l.live()
    assert.equal(again.status, 0, `${again.stdout}\n${again.stderr}`)
    assert.equal(
      hygieneLine(again.stdout),
      'pool-join: GUI_HYGIENE node=kovo-worker-4 status=checked units_stopped=0 procs_stopped=0',
    )
    assert.equal(
      l.guiCalls().filter(c => c.includes('disable')).length,
      UNITS.length,
      'no second disable',
    )
  })

  test('an interactive registry node never touches desktop services', t => {
    const l = lab(t, OTHER_MACHINE_ID)
    mkdirSync(dirname(l.poolConfig), { recursive: true })
    writeFileSync(
      l.poolConfig,
      JSON.stringify({
        nodes: [{ name: 'kovo-worker-4', host: 'kovo-worker-4', interactive: true }],
      }),
    )
    const r = l.live()
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    assert.match(hygieneLine(r.stdout), / status=skipped-interactive /)
    assert.deepEqual(l.guiCalls(), [])
  })

  test('the coordinator itself (same machine-id) is never touched', t => {
    const l = lab(t, null)
    const r = l.live()
    assert.equal(r.status, 0, `${r.stdout}\n${r.stderr}`)
    assert.match(hygieneLine(r.stdout), / status=skipped-coordinator /)
    assert.deepEqual(l.guiCalls(), [])
  })

  test('--dry-run plans the hygiene and --register-only skips it, both without SSH or desktop calls', t => {
    const l = lab(t, OTHER_MACHINE_ID)
    const plan = l.live('--dry-run')
    assert.equal(plan.status, 0, plan.stderr)
    assert.match(
      plan.stdout,
      /headless GUI hygiene: disable superwhisper\.service .* pkill -x .*Hyprland/,
    )
    assert.equal(hygieneLine(plan.stdout), '')
    const reg = l.live('--register-only')
    assert.equal(reg.status, 0, reg.stderr)
    assert.equal(hygieneLine(reg.stdout), '')
    assert.deepEqual(l.sshCalls(), [])
    assert.deepEqual(l.guiCalls(), [])
  })
})
