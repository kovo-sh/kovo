/**
 * What a process loads just by importing an engine module (static imports only, as Node loads them; `scanSource` is the
 * gate selector's scanner). Each case holds one cut: a constant or small reader lives in a leaf, so its readers never
 * load the stack beside it, and the TypeScript compiler (the costliest module of the engine) loads on the first parse.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { posix, resolve } from 'node:path'
import test from 'node:test'
import ts from 'typescript-v6'
import { scanSource } from '../scripts/lib/test-impact-graph.ts'
import { compiler } from '../src/server/verify/coding-prove/ts-compiler.ts'

const REPO = resolve(import.meta.dirname, '..')
const PROVE = 'src/server/verify/coding-prove'
const SWARM = 'src/server/engine/coding-swarm'
const COMPILER = 'typescript-v6'

const eagerImports = (file: string): readonly string[] =>
  scanSource(readFileSync(resolve(REPO, file), 'utf8'), false)
    .deps.filter(d => d.kind === 'import' && !d.lazy)
    .map(d => d.spec)

/** Every repo module `root` loads eagerly, with the specifiers it imports. */
function eagerClosure(root: string): ReadonlyMap<string, readonly string[]> {
  const closure = new Map<string, readonly string[]>()
  const pending = [root]
  for (let file = pending.pop(); file !== undefined; file = pending.pop()) {
    if (closure.has(file)) continue
    const specs = eagerImports(file)
    closure.set(file, specs)
    for (const spec of specs)
      if (/^\.{1,2}\/.*\.[cm]?tsx?$/.test(spec)) pending.push(posix.join(posix.dirname(file), spec))
  }
  return closure
}

test('importing the prove host never loads the TypeScript compiler', () => {
  const closure = eagerClosure(`${PROVE}/prove-host.ts`)
  assert.ok(closure.has(`${PROVE}/ts-compiler.ts`), 'the walk reaches the lazy compiler leaf')
  const eager = [...closure].filter(([, specs]) => specs.includes(COMPILER)).map(([file]) => file)
  assert.deepEqual(eager, [], `take the compiler from ${PROVE}/ts-compiler.ts instead`)
})

test('the lazy leaf hands out the compiler every static importer shares, never a second copy', () => {
  // Compare outside `assert.equal`: its failure diff inspects the whole compiler and exhausts the runner's memory.
  assert.ok(compiler() === ts, 'require() and import must yield one compiler')
  assert.ok(compiler() === compiler(), 'the leaf loads the compiler once')
})

test('the live scan entry loads the TypeScript compiler at startup, before any proof round', () => {
  assert.ok(eagerImports('src/server/execution.ts').includes(COMPILER))
})

test('the scan CLI never loads the operator-chat session or the patch workflow at startup', () => {
  const closure = eagerClosure('scripts/lib/cli-scan.ts')
  for (const reader of ['planner/exec-recon-planner-coordinator', 'execution-patch-workflow'])
    assert.ok(closure.has(`src/server/orchestration/${reader}.ts`), `the walk reaches ${reader}.ts`)
  for (const onDemand of ['runtime/agent/agent-session', 'remediation/patch-workflow'])
    assert.equal(closure.has(`src/server/${onDemand}.ts`), false, `${onDemand}.ts loads on demand`)
  const durable = [...closure].filter(([, specs]) => specs.includes('@earendil-works/pi-durable'))
  assert.deepEqual(durable, [], 'only the operator chat needs the durable-session package')
})

test('rendering the SDK declaration never loads the prove dispatch stack', () => {
  const closure = eagerClosure(`${PROVE}/kovo-sdk-dts.ts`)
  assert.ok(closure.has(`${PROVE}/sdk-auth-jar-spec.ts`), 'the walk reaches the jar declaration')
  for (const heavy of [
    'prove-auth-jar-transition',
    'prove-auth-handshake-round',
    'prove-host-dispatch',
  ])
    assert.equal(closure.has(`${PROVE}/${heavy}.ts`), false, `${heavy}.ts is back in the SDK text`)
})

test('the recorded-run classifier never loads the swarm worker loop', () => {
  const closure = eagerClosure('scripts/lib/bench-trajectory-classify.mts')
  assert.ok(
    closure.has(`${SWARM}/failure-cause-codes.ts`),
    'the walk reaches the cause-code reader',
  )
  assert.equal(closure.has(`${SWARM}/swarm-worker-loop.ts`), false)
})

test('the Proof-GT replay entry never loads the choreography runtime', () => {
  const closure = eagerClosure('scripts/proof-gt-replay.mts')
  const armPlan = `${PROVE}/choreography/arm-plan.ts`
  assert.ok(closure.has(armPlan), 'the walk reaches the arm-plan resolver')
  const runtime = [...closure.keys()].filter(
    file => file.startsWith(`${PROVE}/choreography/`) && file !== armPlan,
  )
  assert.deepEqual(runtime, [], `resolve arm plans from ${armPlan} instead`)
})
