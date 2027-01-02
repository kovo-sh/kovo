/**
 * The one rule for a kovo-dispatch `--flag <value>` pair, shared by the launch parser, the `--append` parser and the
 * node relay: a token starting with `--` is the next option, never this flag's value.
 */

/** `next` as the value of a bare `flag`; throws when it is missing or is itself an option (`--title --dry-run`). */
export function separateFlagValue(
  flag: string,
  next: string | undefined,
  UsageError: new (message: string) => Error,
): string {
  if (next === undefined) throw new UsageError(`${flag} requires a value`)
  if (next.startsWith('--'))
    throw new UsageError(
      `${flag} requires a value, got option ${JSON.stringify(next)} ` +
        `(a value that really starts with "--" must be passed as ${flag}=<value>)`,
    )
  return next
}
