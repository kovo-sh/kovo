/**
 * What one cross-site recorder may keep in memory (`layer: boundary`): bytes, never a record count, so a page of many
 * small modules is witnessed whole while a page that streams without end still cannot exhaust the host.
 */
import { CROSS_SITE_WITNESS_BUDGET } from '../../core/budgets/run-safety-budgets-witness.ts'

export class WitnessRetention {
  private readonly recorder: string
  private held = 0
  private warned = false

  constructor(recorder: string) {
    this.recorder = recorder
  }

  /** Whether `parts` still fit; they are then held for the recorder's life. */
  admit(...parts: readonly string[]): boolean {
    const bytes = parts.reduce((n, part) => n + Buffer.byteLength(part), 0)
    const { maxRetainedBytes } = CROSS_SITE_WITNESS_BUDGET
    if (this.held + bytes <= maxRetainedBytes) {
      this.held += bytes
      return true
    }
    if (!this.warned)
      process.emitWarning(
        `${this.recorder}: ${maxRetainedBytes} retained bytes reached; surplus omitted`,
        {
          code: 'KOVO_CROSS_SITE_WITNESS_RETENTION',
        },
      )
    this.warned = true
    return false
  }
}
