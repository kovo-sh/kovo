/**
 * Whether a decoded JSON value states one id for certain. A number past the safe range was rounded by the parser and may
 * stand for several ids; the same digits in a string (a 64-bit snowflake) are exact. Text no longer tells the two apart,
 * so this reads the value as decoded, before `selfIdNorm` or `readOwnPrimaryId` turns it into text.
 */
import { jsonPathLeaves } from '../../kernel/support/response-leaves.ts'
import { readOwnPrimaryId } from '../../kernel/support/shared-authz-bedrock.ts'

export const isExactId = (value: unknown): boolean =>
  typeof value !== 'number' || !Number.isInteger(value) || Number.isSafeInteger(value)

/** The record's own primary id, or `null` when it states none or only a rounded number. */
export function readOwnExactId(record: Readonly<Record<string, unknown>>): string | null {
  const id = readOwnPrimaryId(record)
  const exact = Object.fromEntries(Object.entries(record).filter(([, value]) => isExactId(value)))
  return id !== null && readOwnPrimaryId(exact) === id ? id : null
}

/** `jsonPathLeaves` without the rounded numbers. */
export function exactJsonLeavesOf(root: unknown): ReadonlyMap<string, string> {
  // The walk bounds the depth, so a document it refuses is never copied.
  if (jsonPathLeaves(root) === null) return new Map()
  const exact: unknown = JSON.parse(JSON.stringify(root), (_key, value: unknown) =>
    isExactId(value) ? value : null,
  )
  return jsonPathLeaves(exact) ?? new Map()
}
