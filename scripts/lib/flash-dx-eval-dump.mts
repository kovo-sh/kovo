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

/** Budget set aside for one call in flight. */
export interface SpendHold {
  /** Set the worst case anew; `false`, and nothing changes, when the budget cannot hold the growth. */
  readonly resize: (worstUsd: number) => boolean
  /** End the call at its exact cost (`null`, unknown: its worst case). */
  readonly settle: (costUsd: number | null) => void
}

/** The operator's USD budget of one run, shared by every concurrent call. */
export class SpendCeiling {
  readonly budgetUsd: number
  #spentUsd = 0
  /** Worst case of each call in flight. */
  readonly #inFlight = new Set<{ worstUsd: number }>()
  #waiting: (() => void)[] = []

  constructor(budgetUsd: number) {
    this.budgetUsd = budgetUsd
  }

  /**
   * Admit one call of at most `worstUsd`, waiting while calls in flight may still free budget. Returns how to settle
   * it with the provider's exact cost (`null`, unknown: charged in full), or `null` when the budget cannot hold it.
   */
  async admit(worstUsd: number): Promise<((costUsd: number | null) => void) | null> {
    return (await this.hold(worstUsd))?.settle ?? null
  }

  /** {@link admit} for a call whose worst case is only known exactly once its body exists. */
  async hold(worstUsd: number): Promise<SpendHold | null> {
    while (this.#committedUsd() + worstUsd > this.budgetUsd) {
      if (this.#inFlight.size === 0) return null
      await new Promise<void>(wake => this.#waiting.push(wake))
    }
    const call = { worstUsd }
    this.#inFlight.add(call)
    return {
      resize: exactWorstUsd => {
        const growUsd = exactWorstUsd - call.worstUsd
        if (growUsd > 0 && this.#committedUsd() + growUsd > this.budgetUsd) return false
        call.worstUsd = exactWorstUsd
        if (growUsd < 0) this.#wake()
        return true
      },
      settle: costUsd => {
        if (!this.#inFlight.delete(call)) throw new Error('a call was settled twice')
        this.#spentUsd += costUsd ?? call.worstUsd
        this.#wake()
      },
    }
  }

  #wake(): void {
    const woken = this.#waiting
    this.#waiting = []
    for (const wake of woken) wake()
  }

  #committedUsd(): number {
    return [...this.#inFlight].reduce((sum, c) => sum + c.worstUsd, this.#spentUsd)
  }
}
