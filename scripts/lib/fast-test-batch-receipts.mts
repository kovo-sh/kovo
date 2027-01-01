/**
 * One receipt per finished file list of a `run-fast-tests.sh --files-stream <token> --json --batch-receipts` run, so that
 * who waits for the files (session-tests-broker.mts) need not wait for the report at the end of the whole run.
 *
 * Line: `[gate-batch] RECEIPT <token> <n> <base64 JSON of the rows>`, `n` as in WANT / DONE and 0 for the head. Its rows are
 * the report's own (`reportSuiteCases`), and it is withheld whenever the report would name no row if the run ended now: a
 * quarantined case of the list passed or is gone, or benchmarks/results/ changed. Such a list waits for the report.
 *
 * A list is finished once each of its files has a result. A red file counts with its first result: the isolated retry runs
 * only after every delivered file, and a file called red too early just runs once more elsewhere.
 */
import { reportSuiteCases, type SuiteCases, suiteCasesField } from './tests-only-failures.mts'
import { visibleText } from './tests-only-trust.mts'

/** Asks the tree CLI and its runner for these lines. A checkout that does not know it prints none. */
export const BATCH_RECEIPTS_FLAG = '--batch-receipts'

interface FileResult {
  readonly file: string
  readonly ok: boolean
  readonly reason: string
  readonly nowPassingQuarantined: readonly unknown[]
  readonly missingQuarantined: readonly unknown[]
}

export function createBatchReceipts<R extends FileResult>(o: {
  readonly token: string
  readonly head: readonly string[]
  /** The report's row of a result. */
  readonly rowOf: (r: R) => object
  /** What changed under benchmarks/results/ since the run began. */
  readonly drift: () => readonly unknown[]
  readonly write: (line: string) => void
}): { deliver(files: readonly string[]): void; settle(r: R): void } {
  const results = new Map<string, R>()
  const open = new Map<number, readonly string[]>([[0, o.head]])
  let delivered = 0
  const receipt = (n: number, ran: readonly R[]) => {
    const { suites } = reportSuiteCases({
      files: ran.map(o.rowOf),
      failedFiles: ran.filter(r => !r.ok),
      staleEntries: ran.flatMap(r => [...r.nowPassingQuarantined, ...r.missingQuarantined]),
      ledgerDrift: o.drift(),
    })
    if (!suites) return
    const rows = Buffer.from(JSON.stringify(suites), 'utf8').toString('base64')
    o.write(`[gate-batch] RECEIPT ${o.token} ${n} ${rows}`)
  }
  return {
    deliver: files => void open.set(++delivered, files),
    settle(r) {
      results.set(r.file, r)
      for (const [n, files] of open) {
        if (!files.includes(r.file)) continue
        const ran = files.flatMap(f => results.get(f) ?? [])
        if (ran.length < files.length) continue
        open.delete(n)
        receipt(n, ran)
      }
    },
  }
}

/** The rows of a receipt that attests exactly `files`; null: it does not, and only the end of the run can. */
export function readBatchReceipt(text: string, files: readonly string[]): SuiteCases[] | null {
  let rows: unknown
  try {
    rows = JSON.parse(visibleText(Buffer.from(text, 'base64').toString('utf8')))
  } catch {
    return null // a torn line attests nothing
  }
  const { suites } = suiteCasesField(rows)
  const named = new Set(suites?.map(s => s.file))
  return suites?.length === files.length && files.every(f => named.has(f)) ? suites : null
}
