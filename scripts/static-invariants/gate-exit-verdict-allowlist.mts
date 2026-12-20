/**
 * A gate's child exit becomes a verdict only through an explicit exit allow-list: every `gateVerdict` /
 * `syncGateVerdict` / `execVerdict` call passes a `VerdictExits` built by `verdictExits({ 0: 'pass', 1: 'fail' })` or
 * `verdictExitsReading([0, 1], read)` (scripts/lib/merge-infra-verdict.mts), read from that gate script's own exit
 * contract. A free mapping function in that slot (`code => code`, `c => c === 0`, `() => detail`) is the
 * infra-fault-as-verdict class of three QA bug hunts in 24h: an exit 2 from a gate's top-level catch (a runtime throw,
 * OOM) read as a cacheable red main / branch FAIL. Any exit outside the list is `inconclusive` (retried, never cached).
 *
 * Auto-discovered over every `scripts/**` module (`.mts` / `.ts` / `.mjs` / `.js`: the untyped `.mjs` callers are
 * covered here, and at runtime by gateVerdict's brand check). AST check: a call to one of the gate-verdict functions
 * whose exit-mapping argument (the third) is an arrow function or function expression, or is missing.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'
import { unwrapExpression } from '../lib/ts-unwrap-expression.mts'

const ROOT = 'scripts'
const EXTS: readonly string[] = ['.mts', '.ts', '.mjs', '.js']
/** Gate-verdict functions and the index of their exit-mapping argument. */
const GATE_VERDICT_FNS: ReadonlyMap<string, number> = new Map([
  ['gateVerdict', 2],
  ['syncGateVerdict', 2],
  ['execVerdict', 2],
])

const calleeName = (call: ts.CallExpression): string | null => {
  const callee = call.expression
  if (ts.isIdentifier(callee)) return callee.text
  if (ts.isPropertyAccessExpression(callee)) return callee.name.text
  return null
}

/** A free mapping function (through parens, `as` / `satisfies` / `!` wrappers): the identity / catch-all form. */
const isFunctionLiteral = (node: ts.Expression): boolean => {
  const inner = unwrapExpression(node)
  return ts.isArrowFunction(inner) || ts.isFunctionExpression(inner)
}

/** Every scripts module that names a gate-verdict function (one text read each; parse only those). */
function candidates(ctx: RepoInvariantContext): string[] {
  if (!ctx.exists(ROOT)) return []
  return ctx
    .files(ROOT)
    .filter(f => EXTS.some(e => f.endsWith(e)))
    .filter(f => {
      const text = ctx.read(f)
      return [...GATE_VERDICT_FNS.keys()].some(name => text.includes(`${name}(`))
    })
}

function violations(file: string, sf: ts.SourceFile): string[] {
  const out: string[] = []
  const visit = (node: ts.Node): void => {
    if (ts.isCallExpression(node)) {
      const name = calleeName(node)
      const at = name === null ? undefined : GATE_VERDICT_FNS.get(name)
      if (at !== undefined) {
        const mapping = node.arguments[at]
        if (mapping === undefined || isFunctionLiteral(mapping)) {
          const line = sf.getLineAndCharacterOfPosition(node.getStart(sf)).line + 1
          out.push(
            `${file}:${line}: \`${name}\` maps the exit with ${mapping ? 'a free function' : 'nothing'}; pass the ` +
              "gate's verdict exits (verdictExits({ 0: 'pass', 1: 'fail' }) / verdictExitsReading([0, 1], read)) " +
              'so an exit outside its contract (2: a top-level catch, OOM) is inconclusive, never a verdict',
          )
        }
      }
    }
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return out
}

const CLEAN_FILE = `${ROOT}/lib/pre-enqueue-fixture-gate.mts`
const VIOLATING_FILE = `${ROOT}/lib/fixture-replay-gate.mts`

const CLEAN = [
  "import { foldInfraVerdict, gateVerdict, verdictExits, verdictExitsReading } from './merge-infra-verdict.mts'",
  "import { syncGateVerdict } from './merge-infra-spawn-sync.mts'",
  "const REPLAY_EXITS = verdictExits({ 0: 'pass', 1: 'fail' })",
  'export function replay(r) {',
  "  return foldInfraVerdict(syncGateVerdict(r, 'replay', REPLAY_EXITS), {",
  '    conclusive: v => v,',
  "    inconclusive: () => 'fault',",
  '  })',
  '}',
  'export function plan(rc, out) {',
  "  return gateVerdict(rc, 'plan', verdictExitsReading([0], () => out.trim() || null))",
  '}',
  '',
].join('\n')

const VIOLATING = [
  "import { gateVerdict } from './merge-infra-verdict.mts'",
  "import { syncGateVerdict } from './merge-infra-spawn-sync.mts'",
  'export function replay(r) {',
  "  return syncGateVerdict(r, 'replay', code => code)",
  '}',
  'export function gate(rc) {',
  "  return gateVerdict(rc, 'gate', c => c === 0)",
  '}',
  '',
].join('\n')

export const invariant: RepoInvariant = {
  id: 'gate-exit-verdict-allowlist',
  description:
    'every gateVerdict / syncGateVerdict / execVerdict call under scripts/ maps exits through an explicit verdict-exit allow-list (verdictExits / verdictExitsReading), never an identity or catch-all function',
  check(ctx) {
    return candidates(ctx).flatMap(file => violations(file, ctx.sourceFile(file)))
  },
  fixtures: {
    clean: { [CLEAN_FILE]: CLEAN },
    violating: { [CLEAN_FILE]: CLEAN, [VIOLATING_FILE]: VIOLATING },
  },
}
