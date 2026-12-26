/**
 * Hygiene of the run-scoped runtime contracts (`src/server/core/contracts/**`), read straight from the AST so no
 * central contract registry ever exists:
 *
 *   1. Purity fence: no file of `scripts/kernel-manifest.json` and no `src/server/protocol/**` file imports the
 *      contracts (type-only and dynamic imports count), and no contracts file is itself in the manifest.
 *   2. Promise-hook fence: no `async_hooks.createHook` in `src/**` (proof realms refuse to run under promise hooks).
 *   3. Layer prefix: every `defineContract('<layer>.<subject>.<rule>', ...)` has a literal id whose prefix is the
 *      layer `scripts/layer-map.json` gives the declaring file.
 *   4. Tripping-test parity (Residual Heuristic, Debt): some string literal under `tests/**` names each declared id. It
 *      proves a reference, not a trip; retire it if it ever yields vacuous tests.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const CONTRACTS = 'src/server/core/contracts/'
const PROTOCOL = 'src/server/protocol'
const MANIFEST = 'scripts/kernel-manifest.json'
const TS_FILE = /\.[mc]?tsx?$/

interface Declaration {
  readonly at: string
  readonly rel: string
  /** `null`: the id is not a string literal. */
  readonly id: string | null
}

const lineOf = (node: ts.Node): number => {
  const source = node.getSourceFile()
  return source.getLineAndCharacterOfPosition(node.getStart(source)).line + 1
}

function walk(root: ts.Node, visit: (node: ts.Node) => void): void {
  const step = (node: ts.Node): void => {
    visit(node)
    ts.forEachChild(node, step)
  }
  step(root)
}

function manifestFiles(ctx: RepoInvariantContext): readonly string[] {
  const { files } = JSON.parse(ctx.read(MANIFEST)) as { files?: unknown }
  if (!Array.isArray(files) || files.length === 0 || !files.every(f => typeof f === 'string'))
    throw new Error(`${MANIFEST} lists no files`)
  return files
}

function purityFence(ctx: RepoInvariantContext): string[] {
  const manifest = new Set(manifestFiles(ctx))
  const protocol = ctx.files(PROTOCOL).filter(rel => TS_FILE.test(rel))
  return [...new Set([...manifest, ...protocol])].flatMap(rel => {
    const why = manifest.has(rel) ? `is in ${MANIFEST}` : `is under ${PROTOCOL}/`
    if (rel.startsWith(CONTRACTS))
      return [`${rel} ${why}; the kernel must not reach core/contracts`]
    return ctx
      .imports(rel)
      .filter(edge => edge.resolved?.startsWith(CONTRACTS))
      .map(edge => `${rel}:${edge.line} ${why}; move contract to a non-manifest caller`)
  })
}

/** Any code use of the name (import, member, destructuring, `['createHook']`); prose and message strings do not count. */
function createHookLines(source: ts.SourceFile): number[] {
  const lines = new Set<number>()
  walk(source, node => {
    const named =
      (ts.isIdentifier(node) && node.text === 'createHook') ||
      (ts.isElementAccessExpression(node) &&
        ts.isStringLiteralLike(node.argumentExpression) &&
        node.argumentExpression.text === 'createHook')
    if (named) lines.add(lineOf(node))
  })
  return [...lines]
}

function declarationsIn(source: ts.SourceFile, rel: string): Declaration[] {
  const names = new Set(['defineContract'])
  const out: Declaration[] = []
  walk(source, node => {
    if (ts.isImportSpecifier(node) && node.propertyName?.text === 'defineContract')
      names.add(node.name.text)
    if (!ts.isCallExpression(node)) return
    const callee = unwrapExpression(node.expression)
    const declares = ts.isPropertyAccessExpression(callee)
      ? callee.name.text === 'defineContract'
      : ts.isIdentifier(callee) && names.has(callee.text)
    if (!declares) return
    const arg = node.arguments[0] && unwrapExpression(node.arguments[0])
    const id = arg && ts.isStringLiteralLike(arg) ? arg.text : null
    out.push({ at: `${rel}:${lineOf(node)}`, rel, id })
  })
  return out
}

function prefixViolations(ctx: RepoInvariantContext, declared: readonly Declaration[]): string[] {
  return declared.flatMap(({ at, rel, id }) => {
    if (id === null) return [`${at} defineContract needs a string-literal contract id`]
    const layer = ctx.layers().layerOf(rel)
    return id.split('.')[0] === layer
      ? []
      : [`${at} ${id} is declared in layer '${layer ?? 'unassigned'}': its id must start with it`]
  })
}

/** Dotted words of every string literal and template chunk, so `id=core.a.b` names `core.a.b` but never `core.a`. */
function literalWords(source: ts.SourceFile): Set<string> {
  const words = new Set<string>()
  walk(source, node => {
    if (
      ts.isStringLiteralLike(node) ||
      ts.isTemplateHead(node) ||
      ts.isTemplateMiddleOrTemplateTail(node)
    )
      for (const word of node.text.split(/[^\w.]+/)) words.add(word)
  })
  return words
}

function untripped(ctx: RepoInvariantContext, declared: readonly Declaration[]): string[] {
  const missing = new Set(declared.flatMap(({ id }) => (id === null ? [] : [id])))
  for (const rel of ctx.files('tests')) {
    if (missing.size === 0) break
    if (!TS_FILE.test(rel)) continue
    const text = ctx.read(rel)
    const candidates = [...missing].filter(id => text.includes(id))
    if (candidates.length === 0) continue
    const words = literalWords(ctx.sourceFile(rel))
    for (const id of candidates) if (words.has(id)) missing.delete(id)
  }
  return [...missing].map(id => `${id} missing tripping fixture under tests/`)
}

const DECLARING = 'src/server/engine/sample-contracts.ts'
const PURE = `${PROTOCOL}/sample-codec.ts`
const IMPORT = "import { defineContract } from '../core/contracts/index.ts'\n"
const CLEAN = {
  [MANIFEST]: JSON.stringify({ files: ['src/server/kernel/sample.ts'] }),
  'src/server/kernel/sample.ts': "import { decode } from '../protocol/sample-codec.ts'\n",
  [PURE]: 'export const decode = 1 // core/contracts stays out\n',
  [`${CONTRACTS}index.ts`]:
    'export const defineContract = (id: string, sev: string) => ({ id, sev })\n',
  'src/server/core/hooks-note.ts': "export const note = 'async_hooks.createHook is banned'\n",
  [DECLARING]: `${IMPORT}export const C = defineContract('engine.sample.rule', 'diagnostic')\n`,
  'tests/sim/sample.ts': "assert.equal(trip.id, 'engine.sample.rule')\n",
}

export const invariant: RepoInvariant = {
  id: 'runtime-contracts-hygiene',
  description:
    'runtime contracts stay out of the kernel manifest and protocol, install no async hook, carry their layer prefix ' +
    'and are each named by a test',
  check(ctx) {
    const out = purityFence(ctx)
    const declared: Declaration[] = []
    for (const rel of ctx.files('src')) {
      if (!TS_FILE.test(rel)) continue
      const text = ctx.read(rel)
      if (text.includes('async_hooks') && text.includes('createHook'))
        for (const line of createHookLines(ctx.sourceFile(rel)))
          out.push(
            `${rel}:${line} uses async_hooks.createHook, which proof realms refuse to run under`,
          )
      if (text.includes('defineContract'))
        declared.push(...declarationsIn(ctx.sourceFile(rel), rel))
    }
    return [...out, ...prefixViolations(ctx, declared), ...untripped(ctx, declared)]
  },
  fixtures: {
    clean: CLEAN,
    violating: {
      ...CLEAN,
      [PURE]:
        "import type { Contract } from '../core/contracts/index.ts'\nexport type C = Contract\n",
      'src/server/core/hooks-note.ts':
        "import * as hooks from 'node:async_hooks'\nhooks.createHook({}).enable()\n",
      [DECLARING]: `${IMPORT}export const C = defineContract('runtime.sample.rule', 'diagnostic')\n`,
    },
  },
}
