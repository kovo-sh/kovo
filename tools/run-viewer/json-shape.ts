/**
 * Reads saved JSON into a known shape, or throws with the place that differs. Node alone is enough to run it: the shared
 * machine fetches runs and updates its viewer without any package installed.
 */
export type Reader<T> = (value: unknown, at?: string) => T
export type Read<R> = R extends Reader<infer T> ? T : never
type Readers = Readonly<Record<string, Reader<unknown>>>
type Flat<T> = { [K in keyof T]: T[K] }

const WHOLE = 'the JSON'

function wrong(at: string, wanted: string): never {
  throw new Error(`${at} is not ${wanted}`)
}

export const text: Reader<string> = (value, at = WHOLE) =>
  typeof value === 'string' ? value : wrong(at, 'a text')
export const number: Reader<number> = (value, at = WHOLE) =>
  typeof value === 'number' && Number.isFinite(value) ? value : wrong(at, 'a number')
export const boolean: Reader<boolean> = (value, at = WHOLE) =>
  typeof value === 'boolean' ? value : wrong(at, 'true or false')

export const matching =
  (pattern: RegExp): Reader<string> =>
  (value, at = WHOLE) =>
    pattern.test(text(value, at)) ? text(value, at) : wrong(at, `of the form ${pattern}`)

/** A time as `Date.toISOString` writes it. */
export const isoTime: Reader<string> = (value, at = WHOLE) => {
  const time = new Date(text(value, at))
  return !Number.isNaN(time.getTime()) && time.toISOString() === value ? value : wrong(at, 'a time')
}

export const literal =
  <const T extends string | number | boolean>(wanted: T): Reader<T> =>
  (value, at = WHOLE) =>
    value === wanted ? wanted : wrong(at, JSON.stringify(wanted))

export const nullable =
  <T>(read: Reader<T>): Reader<T | null> =>
  (value, at) =>
    value === null ? null : read(value, at)

export const listOf =
  <T>(read: Reader<T>): Reader<T[]> =>
  (value, at = WHOLE) =>
    Array.isArray(value)
      ? value.map((item, index) => read(item, `${at}[${index}]`))
      : wrong(at, 'a list')

function fieldsOf(value: unknown, at: string): Readonly<Record<string, unknown>> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : wrong(at, 'an object')
}

export const recordOf =
  <T>(read: Reader<T>): Reader<Record<string, T>> =>
  (value, at = WHOLE) =>
    Object.fromEntries(
      Object.entries(fieldsOf(value, at)).map(([name, inner]) => [name, read(inner, `${at}.${name}`)]),
    )

/** Fields named in neither list are left out of the result. */
export const object =
  <R extends Readers, O extends Readers = Record<never, never>>(
    required: R,
    optional?: O,
  ): Reader<Flat<{ [K in keyof R]: Read<R[K]> } & { [K in keyof O]?: Read<O[K]> | undefined }>> =>
  (value, at = WHOLE) => {
    const fields = fieldsOf(value, at)
    const present = Object.entries(optional ?? {}).filter(([name]) => fields[name] !== undefined)
    const readers: [string, Reader<unknown>][] = [...Object.entries(required), ...present]
    // Each field went through the reader the type names for it.
    return Object.fromEntries(
      readers.map(([name, read]) => [name, read(fields[name], `${at}.${name}`)]),
    ) as Flat<{ [K in keyof R]: Read<R[K]> } & { [K in keyof O]?: Read<O[K]> | undefined }>
  }

/** `read`, but only for an object with no fields beside those it keeps. */
export const nothingElseIn =
  <T extends object>(read: Reader<T>): Reader<T> =>
  (value, at = WHOLE) => {
    const kept = read(value, at)
    const extra = Object.keys(fieldsOf(value, at)).find(name => !Object.hasOwn(kept, name))
    return extra === undefined ? kept : wrong(at, `without a field ${JSON.stringify(extra)}`)
  }
