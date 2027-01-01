/**
 * Both QEMU launches of `scripts/release-smoke-vm.sh` (image bake and smoke boot) run inside `kovo-vm-isolated.slice`,
 * the cgroup that worker-host firewalls match. The script's own functions run; only host tools are PATH shims.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { spawnAsync } from './helpers/spawn-async.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const SCRIPT = join(REPO_ROOT, 'scripts/release-smoke-vm.sh')
const SLICE_ARGS = ['--user', '--scope', '--slice=kovo-vm-isolated.slice', '--']

/** Like `systemd-run --scope`: record argv, then exec the command after `--` in the same pid. */
const SYSTEMD_RUN_OK = `printf '%s\\n' "$@" > "$SHIM_LOG/systemd-run"
while [[ "$1" != -- ]]; do shift; done
shift
exec "$@"`
const SYSTEMD_RUN_NO_USER_MANAGER = 'echo "Failed to connect to user scope bus" >&2; exit 1'

const QEMU = `printf '%s\\n' "$@" > "$SHIM_LOG/qemu"
printf '%s' "$$" > "$SHIM_LOG/qemu-pid"
for arg in "$@"; do
  [[ "$arg" != file:* ]] || printf 'kovo-bake-result: ok\\n' > "\${arg#file:}"
done`

interface Sandbox {
  readonly bin: string
  readonly log: string
  readonly env: NodeJS.ProcessEnv
}

function sandbox(t: TestContext, systemdRun: string): Sandbox {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-vm-slice-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const [bin, log, cache, tmp] = ['bin', 'log', 'cache', 'tmp'].map(name => join(dir, name)) as [
    string,
    string,
    string,
    string,
  ]
  for (const path of [bin, log, cache, tmp]) mkdirSync(path)
  const shims = {
    'systemd-run': systemdRun,
    'qemu-system-x86_64': QEMU,
    'qemu-img': '[[ "$1" != convert ]] || printf image > "${@: -1}"',
    'ssh-keygen': 'printf key > "${@: -1}.pub"',
    mkisofs: 'exit 0',
    sleep: 'exit 0',
  }
  for (const [name, body] of Object.entries(shims))
    writeFileSync(join(bin, name), `#!/usr/bin/env bash\n${body}\n`, { mode: 0o755 })
  const env = {
    ...process.env,
    PATH: `${bin}${delimiter}${process.env.PATH ?? ''}`,
    SHIM_LOG: log,
    KOVO_RELEASE_VM_CACHE: cache,
    TMPDIR: tmp,
  }
  return { bin, log, env }
}

/** Source the real script (its `main` does not run) and then run `program`. */
function runSourced(t: TestContext, env: NodeJS.ProcessEnv, program: string, ...args: string[]) {
  return spawnAsync(
    t,
    'bash',
    ['-c', `source "$1"; ISO_BUILDER=mkisofs; ${program}`, 'bash', SCRIPT, ...args],
    {
      cwd: REPO_ROOT,
      env,
      signal: t.signal,
    },
  )
}

const BOOT =
  'install_traps; BOOT_BASE_IMG=base.img; boot_vm; printf "%s %s\\n" "$SSH_PORT" "$QEMU_PID"; wait "$QEMU_PID"'
const BAKE =
  'install_traps; DOCKER_BASE_IMG="$CACHE_DIR/ubuntu-24.04-docker-ready-test.qcow2"; bake_docker_base_image'

const lines = (path: string): string[] => readFileSync(path, 'utf8').trimEnd().split('\n')

test('the script parses', async t => {
  const { status, stderr } = await spawnAsync(t, 'bash', ['-n', SCRIPT], {
    cwd: REPO_ROOT,
    signal: t.signal,
  })
  assert.equal(status, 0, stderr)
})

test('the smoke VM boots in the isolated slice, keeps its SSH forward and stays killable by pid', async t => {
  const { log, env } = sandbox(t, SYSTEMD_RUN_OK)
  const { status, stdout, stderr } = await runSourced(t, env, BOOT)
  assert.equal(status, 0, stderr)
  const [port, pid] = stdout.trim().split(' ')
  const qemu = lines(join(log, 'qemu'))
  assert.deepEqual(lines(join(log, 'systemd-run')), [...SLICE_ARGS, 'qemu-system-x86_64', ...qemu])
  assert.equal(qemu[qemu.indexOf('-name') + 1], 'kovo-release-smoke')
  assert.equal(qemu[qemu.indexOf('-netdev') + 1], `user,id=net0,hostfwd=tcp:127.0.0.1:${port}-:22`)
  assert.equal(
    readFileSync(join(log, 'qemu-pid'), 'utf8'),
    pid,
    'teardown signals the QEMU process itself',
  )
})

test('the image bake VM boots in the isolated slice', async t => {
  const { log, env } = sandbox(t, SYSTEMD_RUN_OK)
  const { status, stderr } = await runSourced(t, env, BAKE)
  assert.equal(status, 0, stderr)
  const qemu = lines(join(log, 'qemu'))
  assert.deepEqual(lines(join(log, 'systemd-run')), [...SLICE_ARGS, 'qemu-system-x86_64', ...qemu])
  assert.equal(qemu[qemu.indexOf('-name') + 1], 'kovo-release-bake')
  assert.equal(qemu[qemu.indexOf('-netdev') + 1], 'user,id=net0')
})

test('no VM starts when the slice cannot be entered', async t => {
  await Promise.all(
    [BOOT, BAKE].map(async program => {
      const { log, env } = sandbox(t, SYSTEMD_RUN_NO_USER_MANAGER)
      const { status } = await runSourced(t, env, program)
      assert.notEqual(status, 0)
      assert.equal(existsSync(join(log, 'qemu')), false, 'QEMU never runs outside the slice')
    }),
  )
})

test('the prerequisite check fails when systemd-run is missing or has no user manager', async t => {
  const { bin, env } = sandbox(t, SYSTEMD_RUN_NO_USER_MANAGER)
  const unreachable = await spawnAsync(t, 'bash', [SCRIPT, '--check-prereqs'], {
    cwd: REPO_ROOT,
    env,
    signal: t.signal,
  })
  assert.equal(unreachable.status, 3, unreachable.stderr)
  assert.match(
    unreachable.stdout,
    /\[MISSING\] systemd user scope in kovo-vm-isolated\.slice \(user manager unreachable\)/,
  )

  rmSync(join(bin, 'systemd-run'))
  // With only the shims on PATH, systemd-run is absent.
  const absent = await runSourced(t, env, 'PATH="$2"; check_prereqs', bin)
  assert.equal(absent.status, 1, absent.stderr)
  assert.match(absent.stdout, /\[MISSING\] systemd-run\n/)
})
