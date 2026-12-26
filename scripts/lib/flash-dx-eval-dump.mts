/**
 * What one flash-dx-eval run leaves behind and what it may spend (`scripts/flash-dx-eval.mts`):
 *   - artifacts are published atomically at mode 0600 after `src/server/redact.ts` scrubbed every string (the run's
 *     provider key by exact value, credential shapes by pattern): a raw reply can quote anything;
 *   - `SpendCeiling` holds the operator's `--budget-usd`: a call is sent only when what is already spent, the worst case
 *     of every call in flight and its own worst case fit together.
 */
import { join } from 'node:path'
import { type NamedSecret, redactJsonValue } from '../../src/server/redact.ts'
import { writeFileAtomic } from './atomic-write.mts'

/** Publish one JSON artifact, redacted, owner-only. */
export function writeRedactedJson(
  file: string,
  value: unknown,
  secrets: readonly NamedSecret[],
): void {
  writeFileAtomic(file, `${JSON.stringify(redactJsonValue(value, secrets), null, 2)}\n`)
}

/** `trials.jsonl` (every trial) and `failures.jsonl` (every failed one) in `dumpDir`. */
export function writeDump(
  dumpDir: string,
  records: readonly { readonly pass: boolean }[],
  secrets: readonly NamedSecret[],
): void {
  const jsonl = (rs: typeof records): string =>
    rs.map(r => `${JSON.stringify(redactJsonValue(r, secrets))}\n`).join('')
  writeFileAtomic(join(dumpDir, 'trials.jsonl'), jsonl(records))
  writeFileAtomic(join(dumpDir, 'failures.jsonl'), jsonl(records.filter(r => !r.pass)))
}

/** The operator's USD budget of one run, shared by every concurrent call. */
export class SpendCeiling {
  readonly budgetUsd: number
  #spentUsd = 0
  /** Worst case of each call in flight. */
  readonly #inFlight = new Set<{ readonly worstUsd: number }>()
  #waiting: (() => void)[] = []

  constructor(budgetUsd: number) {
    this.budgetUsd = budgetUsd
  }

  /**
   * Admit one call of at most `worstUsd`, waiting while calls in flight may still free budget. Returns how to settle
   * it with the provider's exact cost (`null`, unknown: charged in full), or `null` when the budget cannot hold it.
   */
  async admit(worstUsd: number): Promise<((costUsd: number | null) => void) | null> {
    while (this.#committedUsd() + worstUsd > this.budgetUsd) {
      if (this.#inFlight.size === 0) return null
      await new Promise<void>(wake => this.#waiting.push(wake))
    }
    const call = { worstUsd }
    this.#inFlight.add(call)
    return costUsd => {
      if (!this.#inFlight.delete(call)) throw new Error('a call was settled twice')
      this.#spentUsd += costUsd ?? worstUsd
      const woken = this.#waiting
      this.#waiting = []
      for (const wake of woken) wake()
    }
  }

  #committedUsd(): number {
    return [...this.#inFlight].reduce((sum, c) => sum + c.worstUsd, this.#spentUsd)
  }
}
