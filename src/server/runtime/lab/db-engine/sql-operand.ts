/** A lowered column expression (`layer: runtime`), and the one place that makes it. */
import type { DbCellForm } from '../db-plant.ts'

declare const sqlOperandSym: unique symbol

/**
 * A column expression already lowered for its cell form (a raw-byte column as hex), minted by a driver alone: a bare
 * column name cannot reach a text form or a comparison.
 */
export interface SqlOperand {
  readonly sql: string
  /** The cell form `sql` was lowered from: what a digest needs to render the cell losslessly. */
  readonly form: DbCellForm
  readonly [sqlOperandSym]: true
}

/** For the drivers: `sql` is what the engine reads a cell of `form` with. */
export const operand = (sql: string, form: DbCellForm): SqlOperand => ({ sql, form }) as SqlOperand
