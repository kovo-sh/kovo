/**
 * Gate unit cache twins' fixture: the unit tracer as a synthetic checkout carries it (`test-import-trace.mts` and its
 * hook modules `gate-unit-cache-tracer-hooks.mts` / `gate-unit-cache-host-paths.mts`, type-stripped once into `<dir>/*.mjs` so every traced unit process
 * loads plain JS instead of re-stripping them), and `twin`: one synthetic checkout whose `unit.mjs` runs as a real
 * traced unit root (`runTracedUnit`) under a shadow session.
 */
import assert from 'node:assert/strict'
import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { stripTypeScriptTypes } from 'node:module'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import {
  openGateUnitSession,
  runTracedUnit,
  type GateUnitSession,
  type Lookup,
} from '../../scripts/lib/gate-unit-cache.mts'

const LIB = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'scripts', 'lib')
const MODULES = [
  'test-import-trace',
  'gate-unit-cache-tracer-hooks',
  'gate-unit-cache-host-paths',
] as const
const stripped = new Map(
  MODULES.map(m => [
    m,
    MODULES.reduce(
      (js, dep) => js.replaceAll(`./${dep}.mts'`, `./${dep}.mjs'`),
      stripTypeScriptTypes(readFileSync(join(LIB, `${m}.mts`), 'utf8')),
    ),
  ]),
)

/** Write the tracer pair into `dir`; returns the tracer path (the unit root's `--import`). */
export function writeUnitTracer(dir: string): string {
  mkdirSync(dir, { recursive: true })
  for (const [m, js] of stripped) writeFileSync(join(dir, `${m}.mjs`), js)
  return join(dir, 'test-import-trace.mjs')
}

export interface Twin {
  readonly root: string
  readonly cache: string
  readonly tracer: string
  readonly lines: string[]
  session(): GateUnitSession
  run(env?: Readonly<Record<string, string>>, tempRoots?: readonly string[]): Lookup
}

export const PATH = process.env.PATH ?? '/usr/bin:/bin'

/** A synthetic checkout (`app-a`) holding the tracer, `unit.mjs` and `files`. */
export function twin(
  scratch: string,
  name: string,
  unit: string,
  files: Readonly<Record<string, string>> = {},
): Twin {
  const root = join(scratch, name)
  const cache = join(scratch, `${name}-cache`)
  const tracer = writeUnitTracer(join(root, 'scripts', 'lib'))
  writeFileSync(join(root, 'unit.mjs'), unit)
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
  const lines: string[] = []
  const session = () => {
    const s = openGateUnitSession({
      lane: 'twin',
      root,
      jobs: 1,
      env: {
        KOVO_GATE_UNIT_CACHE: 'shadow',
        KOVO_CACHE_DIR: cache,
        // Custody (the consult latch): unset, it is the host's live `~/.config/kovo`.
        KOVO_DATA_DIR: join(scratch, `${name}-data`),
        KOVO_TMPDIR: scratch,
      },
      log: l => lines.push(l),
    })
    assert.ok(s)
    return s
  }
  return {
    root,
    cache,
    tracer,
    lines,
    session,
    run(extra = {}, tempRoots = []) {
      const env = { PATH, ...extra }
      const spec = { name: 'unit', argv: ['unit.mjs'], env, tempRoots, inputs: [], runs: [] }
      const cmd = { tracer, execArgv: [], script: 'unit.mjs', args: [], cwd: root, env }
      const r = runTracedUnit(session().begin(spec), cmd)
      assert.equal(r.status, 0, lines.join('\n'))
      return r.lookup
    },
  }
}

export const entries = (t: Twin) =>
  readdirSync(join(t.cache, 'gate-unit-cache')).filter(f => /^[0-9a-f]{64}\.json$/.test(f))
