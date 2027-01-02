// @isolated: runs a production Vite build in this process (sets NODE_ENV, loads native bundler plugins)
/**
 * The production server bundle starts its on-disk worker entries (Rung 1, $0). Vite moves server modules into
 * `build/server/assets/`, so an entry resolved next to its module exists in every source-run test and nowhere in
 * production. The real `vite.config.ts` builds into a temp app root laid out like the Docker image (`/app`), with one
 * extra entry chunk that re-exports the callers under readable names; a child process then runs them from the bundle.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { availableParallelism, tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, before, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import type { Plugin } from 'vite'

const REPO = fileURLToPath(new URL('..', import.meta.url))
const SMOKE_ID = 'virtual:kovo-bundle-smoke'
const SMOKE_CHUNK = 'assets/bundle-smoke.js'
const server = (rel: string): string => JSON.stringify(join(REPO, 'src/server', rel))
const SMOKE_ENTRY = `
export { preflightProofTypeScript } from ${server('verify/coding-prove/prove-ts-preflight.ts')}
export { buildCodeGraph } from ${server('discovery/code-graph/builder.ts')}
export { runCodeGraphQuery } from ${server('discovery/code-graph/query.ts')}
export { UNRECORDED_TURN0 } from ${server('observability/turn0-timeline.ts')}
export { spawnDisposable } from ${server('runtime/disposable-handles.ts')}
`

/** Adds the smoke entry to the server build, beside the entries the production config declares. */
const smokeEntry: Plugin = {
  name: 'kovo-bundle-smoke',
  applyToEnvironment: env => env.name === 'ssr',
  buildStart() {
    this.emitFile({
      type: 'chunk',
      id: SMOKE_ID,
      fileName: SMOKE_CHUNK,
      preserveSignature: 'strict',
    })
  },
  resolveId: id => (id === SMOKE_ID ? `\0${SMOKE_ID}` : null),
  load: id => (id === `\0${SMOKE_ID}` ? SMOKE_ENTRY : null),
}

let app = ''
/** Runs `body` (an ES module with the smoke chunk as `bundle`) in a child process and parses its JSON stdout line. */
async function runBundled(body: string): Promise<unknown> {
  const script = join(app, 'smoke.mjs')
  writeFileSync(
    script,
    `import * as bundle from './build/server/${SMOKE_CHUNK}'\n` +
      `const out = await (async () => {${body}})()\n` +
      `process.stdout.write('\\nSMOKE ' + JSON.stringify(out) + '\\n')\n`,
  )
  const { NODE_TEST_CONTEXT: _ctx, KOVO_APP_ROOT: _root, ...env } = process.env
  const { stdout } = await promisify(execFile)(process.execPath, [script], {
    cwd: tmpdir(), // never the app root: a cwd fallback must not hide a failed lookup from the bundle
    env: { ...env, KOVO_DATA_DIR: join(app, 'data') },
  })
  const line = stdout.split('\n').find(l => l.startsWith('SMOKE '))
  assert.ok(line, stdout)
  return JSON.parse(line.slice('SMOKE '.length))
}

before(async () => {
  // Size the native pools for the merge test runner before Vite loads Rolldown.
  const threads = String(Math.min(4, availableParallelism()))
  process.env.ROLLDOWN_WORKER_THREADS ??= process.env.TOKIO_WORKER_THREADS ?? threads
  process.env.RAYON_NUM_THREADS ??= threads
  const { createBuilder } = await import('vite')
  app = mkdtempSync(join(tmpdir(), 'kovo-built-bundle-'))
  copyFileSync(join(REPO, 'package.json'), join(app, 'package.json'))
  for (const dir of ['src', 'worker', 'node_modules']) symlinkSync(join(REPO, dir), join(app, dir))
  const builder = await createBuilder(
    {
      root: REPO,
      configFile: join(REPO, 'vite.config.ts'),
      logLevel: 'error',
      plugins: [smokeEntry],
      environments: {
        client: { build: { outDir: join(app, 'build/client'), emptyOutDir: true } },
        ssr: { build: { outDir: join(app, 'build/server'), emptyOutDir: true } },
      },
    },
    null,
  )
  await builder.buildApp()
})
after(() => rmSync(app, { recursive: true, force: true }))

it('the bundled proof-script preflight starts its worker, admits a valid script and refuses an invalid one', async () => {
  const verdicts = await runBundled(`
    const check = s => bundle.preflightProofTypeScript(s, 'body', { kind: 'unbound' }, undefined)
    const valid = await check("const r = await kovo.users.anon.fetch('/a')\\nvoid r")
    const invalid = await check('await kovo.mint()')
    return [valid.ok, invalid.ok]
  `)
  assert.deepEqual(verdicts, [true, false])
})

it('the bundled code graph parses on its worker threads and answers sql from its child process', async () => {
  const repo = join(app, 'repo')
  mkdirSync(repo)
  writeFileSync(
    join(repo, 'a.ts'),
    'export function callee() {}\nexport function caller() { callee() }\n',
  )
  const db = join(app, 'graph.sqlite')
  const answer = await runBundled(`
    const { UNRECORDED_TURN0: timeline } = bundle
    await bundle.buildCodeGraph(${JSON.stringify(repo)}, ${JSON.stringify(db)}, null, timeline)
    return await bundle.runCodeGraphQuery(
      ${JSON.stringify(db)},
      ['sql', 'SELECT name FROM defs ORDER BY name'],
      { json: false, tier: 'any', depth: { kind: 'command_default' }, up: false, without: null, stdin: '',
        spawnChild: bundle.spawnDisposable },
    )
  `)
  assert.deepEqual(answer, { code: 0, stdout: ['callee', 'caller'], stderr: [] })
})
