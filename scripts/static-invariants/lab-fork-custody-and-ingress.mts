/**
 * Lab fork custody and ingress: a fork is reached only through its run's one `fork.sock` mux, and nothing that touches
 * its containers outlives its `ForkLifetimeScope`.
 *
 *   1. `publish`: no `--publish` argv text in `src/server/runtime/lab/**` (a lab container never gets a host port).
 *      The short `-p` is left to `assertSandboxRuleArgv`, which sees the engine argv: `postgres -p` is legitimate here.
 *   2. `relay`: no `FORK_INGRESS_RELAY_SCRIPT` in `src/**` (the retired per-fork relay container).
 *   3. `unwatch`: no discarded `unwatch(..)` promise in `src/server/runtime/lab/**`; a fork's teardown awaits it.
 *   4. `rss`: `measureForkSetRss` runs only as `sampleWithin(run, lifetime, s => measureForkSetRss(.., s))`, on the
 *      signal the fork's lifetime aborts, so no `docker stats` reads a container that is being removed.
 */
import ts from 'typescript-v6'
import type { RepoInvariant } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const LAB = 'src/server/runtime/lab'
/** Declares `measureForkSetRss`; when it is missing there, clause 4 would watch a name nobody uses. */
const MEMORY = `${LAB}/lab-fork-memory.ts`
const MEASURE = 'measureForkSetRss'
const RELAY = 'FORK_INGRESS_RELAY_SCRIPT'
const PUBLISH = '--publish'
const PROMISE_CHAIN: ReadonlySet<string> = new Set(['then', 'catch', 'finally'])

const calleeName = (call: ts.CallExpression): string | null => {
  const callee = unwrapExpression(call.expression)
  if (ts.isIdentifier(callee)) return callee.text
  return ts.isPropertyAccessExpression(callee) ? callee.name.text : null
}

/** Whether `expr` is an `unwatch(..)` call, or a `.then` / `.catch` / `.finally` chain on one. */
function isUnwatchPromise(expr: ts.Expression): boolean {
  const call = unwrapExpression(expr)
  if (!ts.isCallExpression(call)) return false
  const name = calleeName(call)
  if (name === 'unwatch') return true
  const callee = unwrapExpression(call.expression)
  return (
    name !== null &&
    PROMISE_CHAIN.has(name) &&
    ts.isPropertyAccessExpression(callee) &&
    isUnwatchPromise(callee.expression)
  )
}

/** `measureForkSetRss(.., s)` inside the `s => ..` a `sampleWithin(..)` call takes: bound to the fork's lifetime. */
function isLifetimeBound(name: ts.Identifier): boolean {
  const call = name.parent
  if (!ts.isCallExpression(call) || call.expression !== name) return false
  const signal = call.arguments.at(-1)
  const measure = ts.findAncestor(call, ts.isFunctionLike)
  const param = measure?.parameters[0]?.name
  if (signal === undefined || measure === undefined || param === undefined) return false
  if (!ts.isIdentifier(signal) || !ts.isIdentifier(param) || signal.text !== param.text)
    return false
  const sampler = measure.parent
  return (
    ts.isCallExpression(sampler) &&
    calleeName(sampler) === 'sampleWithin' &&
    sampler.arguments.some(arg => arg === measure)
  )
}

/** The declaration itself, an import / export that keeps the name, or a type-only `typeof`. */
function isInertMention(name: ts.Identifier): boolean {
  const { parent } = name
  if (ts.isImportSpecifier(parent) || ts.isExportSpecifier(parent))
    return parent.propertyName === undefined
  return ts.isTypeQueryNode(parent) || (ts.isFunctionDeclaration(parent) && parent.name === name)
}

function violationOf(node: ts.Node, inLab: boolean): string | null {
  if (ts.isIdentifier(node)) {
    if (node.text === RELAY)
      return `${RELAY} is retired; expose the fork through the run's fork.sock mux`
    if (node.text === MEASURE && !isInertMention(node) && !isLifetimeBound(node))
      return `detached ${MEASURE}; run it as sampleWithin(runId, lifetime, s => ${MEASURE}(.., s))`
    return null
  }
  if (!inLab) return null
  if (
    (ts.isStringLiteralLike(node) ||
      ts.isTemplateHead(node) ||
      ts.isTemplateMiddleOrTemplateTail(node)) &&
    node.text.includes(PUBLISH)
  )
    return `${PUBLISH} gives a lab container a host port; reach it through the run's proxy socket`
  if (
    (ts.isVoidExpression(node) || ts.isExpressionStatement(node)) &&
    isUnwatchPromise(node.expression)
  )
    return 'discarded unwatch(..); await it in a ForkLifetimeScope onBeforeTeardown hook'
  return null
}

const MEMORY_SOURCE = `export async function ${MEASURE}(docker, containers, signal) {}\n`
const CLEAN = [
  `import { ${MEASURE} } from './lab-fork-memory.ts'`,
  'export async function launch(rss, docker, own, lifetime, collector, ids) {',
  `  rss.sampleWithin('run', lifetime, s => ${MEASURE}(docker, own, s))`,
  '  lifetime.onBeforeTeardown(async () => {',
  '    await collector.unwatch(ids)',
  '  })',
  "  return ['postgres', '-p', '5432']",
  '}',
  '',
].join('\n')
const VIOLATING = [
  `import { ${MEASURE} } from './lab-fork-memory.ts'`,
  'export function launch(rss, docker, own, signal, collector, ids) {',
  `  void rss.sample('run', () => ${MEASURE}(docker, own, signal))`,
  '  void collector.unwatch(ids)',
  `  return ['run', '${PUBLISH}', '127.0.0.1::80', ${RELAY}]`,
  '}',
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'lab-fork-custody-and-ingress',
  description:
    'lab forks publish no host port, run no relay, and leave no work outside their ForkLifetimeScope',
  check(ctx) {
    const out: string[] = []
    const declaresMeasure = ctx
      .sourceFile(MEMORY)
      .statements.some(s => ts.isFunctionDeclaration(s) && s.name?.text === MEASURE)
    if (!declaresMeasure)
      out.push(`${MEMORY}: no longer declares ${MEASURE}; update this rule with the rename`)
    for (const file of ctx.files('src')) {
      if (!/\.tsx?$/.test(file)) continue
      const inLab = file.startsWith(`${LAB}/`)
      const text = ctx.read(file)
      if (!inLab && !text.includes(RELAY) && !text.includes(MEASURE)) continue
      const sf = ctx.sourceFile(file)
      const visit = (node: ts.Node): void => {
        const violation = violationOf(node, inLab)
        if (violation !== null)
          out.push(
            `${file}:${sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1}: ${violation}`,
          )
        ts.forEachChild(node, visit)
      }
      visit(sf)
    }
    return out
  },
  fixtures: {
    clean: { [MEMORY]: MEMORY_SOURCE, [`${LAB}/lab-fork-coordinator.ts`]: CLEAN },
    violating: { [MEMORY]: MEMORY_SOURCE, [`${LAB}/planted.ts`]: VIOLATING },
  },
}
