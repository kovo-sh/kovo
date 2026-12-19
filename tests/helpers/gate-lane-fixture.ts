/**
 * A scratch Git repo for the gate's lane plan: base commit on `main`, branch `batch` checked out, the real
 * `scripts/worker-gate.sh` copied in and the real selector modules symlinked (a fixture file of the same path wins,
 * e.g. a stub base selector). `plan()` runs the real `worker-gate.sh --print-plan`.
 */
import assert from 'node:assert/strict'
import { execFile, execFileSync } from 'node:child_process'
import {
  copyFileSync,
  mkdirSync,
  mkdtempSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { homedir } from 'node:os'
import { dirname, join } from 'node:path'
import type { TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'

const execFileAsync = promisify(execFile)
const ROOT = fileURLToPath(new URL('../..', import.meta.url))
const SELECTOR_LINKS = [
  'scripts/lib/gate-lane-plan.mts',
  'scripts/lib/gate-graph-select.mts',
  'scripts/lib/test-impact.ts',
  'scripts/lib/preflight-test-select.ts',
  'scripts/gen-kernel-manifest.ts',
  'scripts/test-tiers.ts',
]
const KERNEL_SRC = 'src/server/kernel/oracle.ts'
/** Kernel manifest, kernel file + its importer, and the kernel-core safety anchors every fixture ships. */
const BASE_FILES: Readonly<Record<string, string>> = {
  '.gitignore': '/node_modules/\n/.kovo/\n',
  'scripts/kernel-manifest.json': `{"version":1,"files":["${KERNEL_SRC}"]}\n`,
  [KERNEL_SRC]: 'export const k = 1\n',
  'tests/oracle.test.ts': `import { k } from '../${KERNEL_SRC}'\nvoid k\n`,
  'tests/kernel-parity-pin.test.ts': 'export {}\n',
  'tests/sys-contract-canary.test.ts': 'export {}\n',
  'tests/verification-lead-lattice-and-admission.test.ts': 'export {}\n',
  'tests/unrelated.test.ts': "import { other } from '../src/other.ts'\nvoid other\n",
  'src/other.ts': 'export const other = 1\n',
}

export interface GatePlan {
  readonly mode: string
  readonly reason: string
  readonly scopedTestFiles: string[]
}

export interface GateLaneFixture {
  readonly repo: string
  put(path: string, content: string): void
  git(...args: string[]): string
  /** `worker-gate.sh --print-plan` as a merge gate (`KOVO_MERGE_STREAM_BASE=main`). */
  plan(extra?: NodeJS.ProcessEnv, flags?: readonly string[]): Promise<GatePlan>
}

export function gateLaneFixture(
  t: TestContext,
  files: Readonly<Record<string, string>>,
): GateLaneFixture {
  const scratch = join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(scratch, { recursive: true })
  const repo = realpathSync(mkdtempSync(join(scratch, 'gate-lane-')))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (...args: string[]): string =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8' }).trim()
  const put = (path: string, content: string): void => {
    mkdirSync(dirname(join(repo, path)), { recursive: true })
    writeFileSync(join(repo, path), content)
  }
  git('init', '-q', '-b', 'main')
  git('config', 'user.name', 'Gate Lane Test')
  git('config', 'user.email', 'gate-lane-test@example.invalid')
  const all = { ...BASE_FILES, ...files }
  for (const [path, content] of Object.entries(all)) put(path, content)
  mkdirSync(join(repo, 'scripts/lib'), { recursive: true })
  copyFileSync(join(ROOT, 'scripts/worker-gate.sh'), join(repo, 'scripts/worker-gate.sh'))
  for (const path of SELECTOR_LINKS)
    if (!Object.hasOwn(all, path)) symlinkSync(join(ROOT, path), join(repo, path))
  git('add', '-A')
  git('commit', '-qm', 'base')
  git('checkout', '-qb', 'batch')
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_GATE_FULL: '0',
    KOVO_GATE_SLICED: '1',
    KOVO_GATE_SHARD_NODES: '0',
    KOVO_GATE_BASE_REF: 'main',
    KOVO_MERGE_STREAM_BASE: 'main',
  }
  delete env.NODE_TEST_CONTEXT
  const plan = async (
    extra: NodeJS.ProcessEnv = {},
    flags: readonly string[] = [],
  ): Promise<GatePlan> => {
    const r = await execFileAsync('bash', ['scripts/worker-gate.sh', '--print-plan', ...flags], {
      cwd: repo,
      env: { ...env, ...extra },
      timeout: 20_000,
      encoding: 'utf8',
    }).then(
      ({ stdout, stderr }) => ({ status: 0 as number | null, stdout, stderr }),
      (e: { code?: unknown; stdout?: string; stderr?: string }) => ({
        status: typeof e.code === 'number' ? e.code : null,
        stdout: e.stdout ?? '',
        stderr: `${e.stderr ?? ''}\n${String(e)}`,
      }),
    )
    assert.equal(r.status, 0, `${r.stdout}${r.stderr}`)
    return JSON.parse(r.stdout) as GatePlan
  }
  return { repo, put, git, plan }
}
