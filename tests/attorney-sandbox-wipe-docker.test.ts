/**
 * The post-loop reviewers' wipe (`judged-attorney-sandbox.ts`) inside a real `kovo-worker:v4` container: the pool, the
 * worker backend, the bridge and the kernel's mounts are real, so a wipe that refuses every container shows up here.
 *
 * Rootless Podman copies the image's root-owned files into its `/tmp` mount, where the worker uid can never delete them.
 * `plantImageFile` puts another uid's file there on any engine, so this suite covers that case on Docker as well.
 * `DOCKER_HOST=unix://$XDG_RUNTIME_DIR/podman/podman.sock` runs it on Podman itself.
 *
 * Skips when Docker or a fresh image is missing, and fails instead when `KOVO_REQUIRE_DOCKER_TESTS=1`.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { before, describe, test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  createWorkerShellPool,
  type WorkerShellPool,
} from '../src/server/engine/worker-shell-pool.ts'
import {
  createAttorneySandbox,
  type LeasedSandbox,
  type WipeFailure,
} from '../src/server/orchestration/judged-attorney-sandbox.ts'
import { LinuxWorkerBackend } from '../src/server/runtime/sandbox/worker-backend.ts'
import { prepareRunSharedDir } from '../src/server/runtime/sandbox/worker-backend-mounts.ts'
import { STORE_SCRATCH_ROOT } from './helpers/store-scratch-root.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const IMAGE = process.env.KOVO_WORKER_IMAGE?.trim() || 'kovo-worker:v4'
const REQUIRE_DOCKER = process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
const SOURCE_HASH_LABEL_FORMAT = '{{ index .Config.Labels "kovo.worker.source_hash" }}'
const COMMAND_TIMEOUT_MS = 20_000

const docker = (...args: string[]) =>
  spawnSync('docker', args, { encoding: 'utf8', timeout: 10_000 })

/** Why the real container cannot run here, or `null` when the engine and an image of this tree's `worker/` are present. */
function dockerUnavailableReason(): string | null {
  const info = docker('info', '--format', '{{.ServerVersion}}')
  if (info.error || info.status !== 0)
    return `docker info failed: ${(info.stderr || String(info.error)).trim()}`
  const image = docker('image', 'inspect', '--format', SOURCE_HASH_LABEL_FORMAT, IMAGE)
  if (image.status !== 0) return `image ${IMAGE} absent (build it with: npm run worker:build)`
  const script = join(REPO_ROOT, 'scripts/worker-source-hash.sh')
  const want = spawnSync('bash', [script, '--print-hash'], { cwd: REPO_ROOT, encoding: 'utf8' })
  if (want.status !== 0) return `worker-source-hash.sh failed: ${want.stderr.trim()}`
  const have = image.stdout.trim()
  return have === want.stdout.trim()
    ? null
    : `image ${IMAGE} is stale (source_hash ${have || '<none>'}; rebuild with: npm run worker:build)`
}

const dockerGap = dockerUnavailableReason()

interface Lab {
  readonly pool: WorkerShellPool
  readonly counts: ReadonlyMap<string, number>
  readonly failures: readonly WipeFailure[]
  /** One command in one lease: its inline stdout. */
  readonly sh: (command: string) => Promise<string>
  readonly run: <T>(use: (box: LeasedSandbox) => Promise<T>) => Promise<T>
  /** What an engine that copies image content into `/tmp` leaves there: a file the worker uid cannot delete. */
  readonly plantImageFile: (mode: '644' | '666') => Promise<void>
}

function lab(t: TestContext): Lab {
  const runId = `attorney-wipe-${randomUUID()}`
  const repo = mkdtempSync(join(STORE_SCRATCH_ROOT, 'kovo-attorney-wipe-'))
  writeFileSync(join(repo, 'long.txt'), 'a long line of text\n'.repeat(5_000))
  const shared = prepareRunSharedDir(process.env)
  const counts = new Map<string, number>()
  const failures: WipeFailure[] = []
  const pool = createWorkerShellPool({
    backend: new LinuxWorkerBackend({ image: IMAGE, runId }),
    assignmentId: 'w-attorney-wipe',
    runId,
    reposDir: repo,
    capacity: 1,
    onCloseFailed: err => assert.fail(String(err)),
  })
  const sandbox = createAttorneySandbox(
    pool,
    name => void counts.set(name, (counts.get(name) ?? 0) + 1),
    failure => void failures.push(failure),
  )
  t.after(async () => {
    await sandbox.close()
    shared.cleanup()
    rmSync(repo, { recursive: true, force: true })
  })
  const { signal } = new AbortController()
  const run: Lab['run'] = use => sandbox.run(shared.sharedDir, signal, use)
  const sh: Lab['sh'] = command =>
    run(async box => {
      const r = await box.exec(command, COMMAND_TIMEOUT_MS)
      assert.ok(!r.truncated && r.exitCode === 0, JSON.stringify(r))
      return r.stdout
    })
  const plantImageFile: Lab['plantImageFile'] = async mode => {
    const id = (await sh('cat /etc/hostname')).trim() // the engine names a container's host after its id
    const file = '/tmp/image-content/file'
    const plant = `umask 022; mkdir /tmp/image-content && echo image > ${file} && chmod ${mode} ${file}`
    const planted = docker('exec', '--user', '10002:10002', id, 'bash', '-c', plant)
    assert.equal(planted.status, 0, planted.stderr || String(planted.error))
  }
  return { pool, counts, failures, sh, run, plantImageFile }
}

/** Every directory a command can write, whichever engine made the container. */
const WRITABLE_DIRS =
  "find / '(' -path /proc -o -path /sys ')' -prune -o -type d -writable -print 2>/dev/null"

describe(
  'attorney sandbox wipe in a real worker container',
  { skip: dockerGap !== null && !REQUIRE_DOCKER ? dockerGap : false },
  () => {
    before(() => assert.equal(dockerGap, null, `KOVO_REQUIRE_DOCKER_TESTS=1 but ${dockerGap}`))

    test('sequential commands share one container, and none sees what an earlier one wrote', async t => {
      const { pool, counts, failures, sh, run, plantImageFile } = lab(t)
      assert.equal(
        await sh('mkdir -p /tmp/.d/e; echo A > /tmp/.d/e/mark; cat /tmp/.d/e/mark'),
        'A\n',
      )
      await plantImageFile('644')

      const marked = await sh(
        `${WRITABLE_DIRS} | while read -r d; do echo A > "$d/mark" && echo "$d"; done`,
      )
      for (const dir of ['/tmp', '/dev/shm', '/kovo-ipc'])
        assert.ok(marked.split('\n').includes(dir), `${dir} is writable: ${marked}`)
      const look =
        "find / '(' -path /proc -o -path /sys ')' -prune -o '(' -name mark -o -name .d ')' -print 2>/dev/null"
      assert.equal(await sh(`${look} | grep -vE '^/(opt|usr|repos)/'; echo done`), 'done\n')

      const spill = await run<string>(async box => {
        const r = await box.exec('cat /repos/long.txt', COMMAND_TIMEOUT_MS)
        assert.ok(r.truncated, 'the output is past the inline ceiling')
        return r.outputPath
      })
      assert.equal(await sh(`test -e '${spill}' || echo gone`), 'gone\n')
      assert.equal(
        await sh('cat /tmp/image-content/file'),
        'image\n',
        'the image keeps its own files',
      )

      assert.deepEqual(failures, [])
      assert.equal(counts.get('attorney_shell.wipe_failed') ?? 0, 0)
      assert.equal(pool.stats().created, 1)
    })

    test('a process that outlives its command costs the container, and the refusal says why', async t => {
      const { pool, counts, failures, sh } = lab(t)
      const escape = 'setsid sleep 300 </dev/null >/dev/null 2>&1 & sleep 0.5; echo escaped'
      assert.equal(await sh(escape), 'escaped\n', 'the finished command keeps its result')
      assert.equal(counts.get('attorney_shell.wipe_failed'), 1)
      const [failure] = failures
      assert.ok(failures.length === 1 && failure?.kind === 'refused', JSON.stringify(failures))
      assert.equal(failure.exitCode, 1)
      assert.match(failure.stderr, /^process \d+ is still running \(state S\)\n$/)

      assert.equal(await sh('cat /proc/[0-9]*/comm | grep -c sleep; true'), '0\n')
      assert.equal(pool.stats().created, 2)
      assert.equal(counts.get('attorney_shell.wipe_failed'), 1, 'the fresh container is clean')
    })

    test("another uid's file that a command could write into is refused", async t => {
      const { pool, failures, sh, plantImageFile } = lab(t)
      await sh('true')
      await plantImageFile('666')
      await sh('echo A > /tmp/image-content/file')
      const [failure] = failures
      assert.ok(failures.length === 1 && failure?.kind === 'refused', JSON.stringify(failures))
      assert.match(failure.stderr, /another uid's file is writable: \/tmp\/image-content\/file/)
      await sh('true')
      assert.equal(pool.stats().created, 2)
    })

    test('a tree that cannot be deleted is refused, with a bounded reason', async t => {
      const { pool, failures, sh } = lab(t)
      // Every entry is one error line, far past one inline reply.
      await sh('mkdir /tmp/locked && touch /tmp/locked/{1..400} && chmod 500 /tmp/locked')
      const [failure] = failures
      assert.ok(failures.length === 1 && failure?.kind === 'refused', JSON.stringify(failures))
      assert.match(failure.stderr, /\/tmp\/locked\/\d+.*Permission denied/)
      assert.match(
        failure.stderr,
        /\n\[\.\.\.\]\n/,
        'head and tail of the reply, not all 400 lines',
      )
      await sh('true')
      assert.equal(pool.stats().created, 2)
    })
  },
)
