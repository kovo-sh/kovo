/**
 * Bounded policy syntax phases (C61 audit fix 2): the one constructor of a polyglot syntax index for policy callers that
 * hold no run-scoped index (a one-off `extractPolicyModel`, a guard-anchor port, a one-off anchor verification). Every
 * grammar call of the phase is bounded by a finite deadline (the caller's run deadline, or the operator's run
 * wall-clock budget from the phase start for callers that hold none), never an unbounded wait.
 *
 * Disposal: `endPhase` retires the grammar worker and resets the phase breaker (`closePolyglotParseClient`) while the
 * content-keyed cache stays readable, so a long-lived owner (the guard-anchor port) ends one phase per synchronous call;
 * `close` additionally disposes the index (any later lookup throws).
 */
import { resolve as resolveRealpath } from 'node:path'

import type { RepoSourceFile } from './data-access-obligations.ts'
import { resolveRunWallClockBudget } from '../../run-safety-budgets.ts'
import { createPolyglotSyntaxIndex } from '../syntax/index.ts'
import { closePolyglotParseClient, createPolyglotLowerFn } from '../syntax/polyglot-client.ts'
import type { ParsedSyntaxFile, PolicyUnitSyntaxHost, SyntaxFile } from '../syntax/polyglot-ir.ts'

/**
 * Where structural readers (the ORM / SDL obligation walk, the policy unit parser) read non-TypeScript structure from
 * (C61 Wave 2d): the run-scoped, content-keyed polyglot IR index (`createPolyglotSyntaxIndex`), shared with every other
 * consumer of the run so each `(realpath, byteLength, sha256)` lowers once; realpaths resolve under `repoRoot`. Callers
 * without a run index open one bounded phase (`openPolicySyntaxPhase`), so every grammar call stays under a finite
 * deadline. Owned here (not by the policy model contracts) so syntax readers never depend on the policy model.
 */
export interface PolicySyntaxSource {
  readonly kind: 'syntax_index'
  readonly host: PolicyUnitSyntaxHost
  readonly repoRoot: string
}

export interface PolicySyntaxPhase {
  readonly source: PolicySyntaxSource
  /** Retires the grammar worker (the phase's breaker resets); the index cache stays readable. */
  readonly endPhase: () => void
  /** Ends the phase and disposes the index. */
  readonly close: () => void
}

/** Absolute deadline of a phase whose caller holds no run deadline: the operator's run wall-clock budget from now. */
export function policySyntaxDeadlineAtMs(): number {
  return Date.now() + resolveRunWallClockBudget().ms
}

/** Open one bounded syntax phase over `repoRoot` whose grammar calls stop at `deadlineAtMs` (epoch ms, finite). */
export function openPolicySyntaxPhase(repoRoot: string, deadlineAtMs: number): PolicySyntaxPhase {
  if (!Number.isFinite(deadlineAtMs)) {
    throw new Error(`policy syntax phase needs a finite deadline, got ${String(deadlineAtMs)}`)
  }
  const host = createPolyglotSyntaxIndex(createPolyglotLowerFn({ deadlineAtMs }))
  const endPhase = (): void => {
    closePolyglotParseClient().then(
      () => undefined,
      (err: unknown) =>
        console.warn(`[policy-syntax-phase] polyglot_parse_close_failed ${String(err)}`),
    )
  }
  return {
    source: { kind: 'syntax_index', host, repoRoot },
    endPhase,
    close: () => {
      host.dispose()
      endPhase()
    },
  }
}

/** Run `fn` inside one bounded syntax phase over `repoRoot`, closed on return. */
export function withPolicySyntaxPhase<T>(
  repoRoot: string,
  deadlineAtMs: number,
  fn: (source: PolicySyntaxSource) => T,
): T {
  const phase = openPolicySyntaxPhase(repoRoot, deadlineAtMs)
  try {
    return fn(phase.source)
  } finally {
    phase.close()
  }
}

/** The source's syntax of one repo-relative file (realpath resolved under the source's repo root). */
export function syntaxFileOf(source: PolicySyntaxSource, rel: string, text: string): SyntaxFile {
  return source.host.syntaxOf({ rel, realpath: resolveRealpath(source.repoRoot, rel), text })
}

/** The injected per-file IR reader of one source: unparsed files read as `null` (fail closed), never tallied. */
export function policySyntaxOf(
  source: PolicySyntaxSource,
): (f: RepoSourceFile) => ParsedSyntaxFile | null {
  return (f: RepoSourceFile) => {
    const sf = syntaxFileOf(source, f.rel, f.text)
    return sf.kind === 'parsed' ? sf : null
  }
}
