// The real Emulate behind Kovo's compatibility layer, driven by a script with the vendors' own libraries: one container
// with no network, from the pinned probe image (`scripts/emulate-compat/probe/Dockerfile`). The layer's sources, the
// script and the repo's own scripts are mounted read-only. Only for tests under `KOVO_REQUIRE_DOCKER_TESTS=1`.
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { appendFileSync, cpSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { promisify } from 'node:util'

const ROOT = resolve(import.meta.dirname, '..', '..')
const LAYER_DIR = join(ROOT, 'packages', 'cli', 'assets', 'emulate-compat')
const PROBE_DIR = join(ROOT, 'scripts', 'emulate-compat', 'probe')
const TESTS_DIR = join(ROOT, 'tests')
const SCRIPTS_DIR = join(ROOT, 'scripts')
/** Where a container finds `tests/`, and `scripts/` beside it: a script's imports, and those of a helper, read as they do here. */
const TESTS_AT = '/opt/tests'
const SCRIPTS_AT = '/opt/scripts'
const execFileAsync = promisify(execFile)

/** `{ skip }` for a test that needs the engine: it runs only when this run asks for Docker tests, and then never skips. */
export const needsDocker = {
  skip:
    process.env.KOVO_REQUIRE_DOCKER_TESTS === '1'
      ? false
      : 'needs a container engine: run with KOVO_REQUIRE_DOCKER_TESTS=1',
}

/** One docker command that must succeed; its standard output. @param {string[]} args */
export async function docker(...args) {
  const { stdout } = await execFileAsync('docker', args, { maxBuffer: Infinity }).catch(error =>
    assert.fail(`docker ${args.slice(0, 2).join(' ')}: ${error.stderr ?? error.message}`),
  )
  return stdout.trim()
}

/** The pinned image with Emulate and the vendor libraries (built once; the engine's cache answers after that). */
export const probeImage = () => docker('build', '-q', PROBE_DIR)

/** The same image with more Dockerfile lines at its end. @param {import('node:test').TestContext} t @param {string[]} lines */
export function probeImageWith(t, lines) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-probe-image-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  cpSync(PROBE_DIR, dir, { recursive: true })
  appendFileSync(join(dir, 'Dockerfile'), `\n${lines.join('\n')}\n`)
  return docker('build', '-q', dir)
}

/**
 * Run `tests/fixtures/emulate-compat/<script>` in a container and return the JSON document it prints last.
 * @param {string} image @param {string} script @param {string[]} [args] arguments of the script
 * @param {string[]} [options] more `docker run` options
 */
export async function runScript(image, script, args = [], options = []) {
  const out = await docker(
    // `--init`: something has to reap Emulate when a script kills the layer above it.
    ...['run', '--rm', '--init', '--network', 'none', '--user', 'node', '--cap-drop=ALL'],
    ...['--security-opt', 'no-new-privileges', '--read-only', '--tmpfs', '/tmp'],
    ...['--volume', `${LAYER_DIR}:/opt/kovo-compat:ro`, '--volume', `${TESTS_DIR}:${TESTS_AT}:ro`],
    ...['--volume', `${SCRIPTS_DIR}:${SCRIPTS_AT}:ro`],
    ...['--env', 'PATH=/opt/probe/node_modules/.bin:/usr/local/bin:/usr/bin:/bin'],
    ...options,
    ...[image, 'node', `${TESTS_AT}/fixtures/emulate-compat/${script}`, ...args],
  )
  return JSON.parse(out.split('\n').at(-1))
}
