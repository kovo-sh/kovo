/**
 * c60-f9cc4931f7: a regex that is only a character-class run ending at `$` (`/[),.;]+$/`) has no start anchor, so V8
 * retries it from every index of a long interior run: O(n^2) on a wire string. `wireCodeOf`, the signed-URL needle
 * extractor and the signed cloud-URL parser each stalled the synchronous kernel that way.
 *
 * Flagged in the kernel, the wire codecs and the protocol readers: every regex literal without the sticky flag whose
 * whole source is one class, an open-ended quantifier and `$`. Strip with `stripTrailingRun` instead.
 */
import ts from 'typescript-v6'
import type { RepoInvariant, RepoInvariantContext } from '../check-repo-invariants.mts'

const ROOTS = [
  'src/server/core/http',
  'src/server/kernel',
  'src/server/proof-kernel',
  'src/server/protocol',
] as const

/** Sites that predate the rule, by file and literal. Shrink-only: an entry whose literal is gone is a violation. */
const KNOWN: ReadonlyMap<string, string> = new Map([
  ['src/server/kernel/support/boolean-parity-core.ts', String.raw`/[ \t\r\n]+$/`],
  ['src/server/proof-kernel/control-legitimacy.ts', String.raw`/[\s.\u0000-\u001f]+$/`],
])

const CLASS_RUN_TO_END = /^\/\[(?:\\.|[^\]\\])+\](?:[+*]|\{\d+,\})\$\/([a-z]*)$/

function fileHits(sf: ts.SourceFile): { readonly line: number; readonly text: string }[] {
  const out: { line: number; text: string }[] = []
  const visit = (n: ts.Node): void => {
    if (ts.isRegularExpressionLiteral(n)) {
      const m = CLASS_RUN_TO_END.exec(n.text)
      if (m && !m[1]!.includes('y'))
        out.push({
          line: sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1,
          text: n.text,
        })
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return out
}

function check(ctx: RepoInvariantContext): string[] {
  const out: string[] = []
  for (const root of ROOTS) {
    if (!ctx.exists(root)) continue
    for (const rel of ctx.files(root)) {
      if (!rel.endsWith('.ts') || rel.endsWith('.d.ts')) continue
      const known = KNOWN.get(ctx.canonical(rel))
      if (known === undefined && !ctx.read(rel).includes('$/')) continue
      const hits = fileHits(ctx.sourceFile(rel))
      if (known !== undefined && !hits.some(h => h.text === known))
        out.push(`${rel} no longer holds ${known}: delete its KNOWN entry in this rule`)
      for (const h of hits)
        if (h.text !== known)
          out.push(
            `${rel}:${h.line} ${h.text} backtracks O(n^2) over a long interior run of wire text: ` +
              'use `stripTrailingRun` (src/server/core/http/auth-denial-codes.ts)',
          )
    }
  }
  return out
}

const TARGET = 'src/server/kernel/support/signed-url-parse.ts'

export const invariant: RepoInvariant = {
  id: 'no-end-anchored-class-run-on-wire-text',
  description:
    'kernel, wire-codec and protocol code never runs a character-class run anchored only at `$` (quadratic backtracking)',
  check,
  fixtures: {
    clean: {
      [TARGET]: [
        "import { stripTrailingRun } from '../../core/http/auth-denial-codes.ts'",
        '/** Never `/[),.;]+$/` (comments are not literals). */',
        "export const trim = raw => stripTrailingRun(raw.trim(), '),.;')",
        'export const whole = raw => /^[a-z]+$/.test(raw)',
        'export const at = /[a-z]+$/y',
        '',
      ].join('\n'),
    },
    violating: {
      [TARGET]: "export const trim = raw => raw.trim().replace(/[),.;]+$/, '')\n",
      'src/server/core/http/wire.ts': 'export const tail = raw => /[\\]\\s]{2,}$/u.test(raw)\n',
    },
  },
}
