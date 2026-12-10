/**
 * Minimal ambient types for the `js-yaml` 4.x surface Kovo uses (the package ships no declarations and the
 * `@types/js-yaml` package is not vendored). Keep in sync with `src/server/discovery/providers/phase0/surface-parsers.ts`.
 */
declare module 'js-yaml' {
  export interface Schema {
    readonly __jsYamlSchema: unique symbol
  }
  export const JSON_SCHEMA: Schema
  export interface LoadOptions {
    readonly filename?: string
    readonly schema?: Schema
    readonly json?: boolean
  }
  export class YAMLException extends Error {
    readonly reason: string
  }
  export function load(text: string, options?: LoadOptions): unknown
}
