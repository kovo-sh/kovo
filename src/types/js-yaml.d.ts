/**
 * Minimal ambient types for the `js-yaml` 4.x surface Kovo uses (the package ships no declarations and the
 * `@types/js-yaml` package is not vendored). Keep in sync with `src/server/discovery/providers/phase0/surface-parsers.ts` and
 * `src/server/core/compose/compose-parse-yaml.ts`.
 */
declare module 'js-yaml' {
  export interface Type {
    readonly tag: string
  }
  export interface Schema {
    readonly __jsYamlSchema: unique symbol
    extend(definition: {
      readonly implicit?: readonly Type[]
      readonly explicit?: readonly Type[]
    }): Schema
  }
  export const JSON_SCHEMA: Schema
  export const CORE_SCHEMA: Schema
  export const types: { readonly merge: Type }
  export interface LoadOptions {
    readonly filename?: string
    readonly schema?: Schema
    readonly json?: boolean
    readonly maxDepth?: number
    readonly maxTotalMergeKeys?: number
  }
  export interface Mark {
    readonly line: number
    readonly column: number
  }
  export class YAMLException extends Error {
    readonly reason: string
    readonly mark: Mark | undefined
  }
  export function load(text: string, options?: LoadOptions): unknown
}
