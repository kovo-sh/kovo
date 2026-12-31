/** What is heard in a stream of data or of changes, in the short words of `channel.ts`, whatever carries it. */
import type { Calls } from './lab.ts'
import { dataOf, idOf, kindsOf, sleep, sorted } from './values.ts'
import type { Fits, Json } from './values.ts'

/** The first value under this name, however deep. */
function find(value: Json, name: string): Json {
  if (value === null || typeof value !== 'object') return undefined
  return (
    value[name] ??
    Object.values(value)
      .map(inner => find(inner, name))
      .find(Boolean)
  )
}

/** One stream of a page or of an app's server. */
export abstract class Heard {
  readonly events: string[] = []
  /** The first answer of the service. */
  opened = { status: 0, text: '' }
  ended = false
  answers = 0
  resumeToken: string | undefined
  streamToken: string | undefined
  /** Names and kinds of the fields of the error that ended the stream. */
  formOfTheError: string | undefined
  protected readonly clean: Calls['clean']
  readonly #page = new Set<string>()

  constructor(clean: Calls['clean']) {
    this.clean = clean
  }

  /** Opens the stream with its first message and starts to listen. */
  abstract open(first: object): Promise<void>
  abstract send(...messages: readonly object[]): Promise<unknown>
  abstract close(): Promise<void>

  /** The documents a page shows now. */
  shows(): string[] {
    return [...this.#page].sort()
  }

  /** One message of the service, as events. */
  protected told(one: Json): string[] {
    // The service wraps an error that ends the channel: {"__sm__":{"status":[[{"error":{...}}]]}}.
    const error = one.error ?? (one.__sm__ && find(one.__sm__, 'error'))
    if (error) {
      this.formOfTheError = sorted(kindsOf(one.__sm__ ? { __sm__: one.__sm__ } : { error }))
      return [`error ${error.status ?? error.code}: ${this.clean(error.message ?? '')}`]
    }
    if (one.targetChange) return this.#aboutTarget(one.targetChange)
    if (one.documentChange) {
      const { document, targetIds = [], removedTargetIds = [] } = one.documentChange
      const path = idOf(document.name)
      this.#page[targetIds.length > 0 ? 'add' : 'delete'](path)
      const inOut = [
        ...(targetIds.length > 0 ? [` in ${targetIds.join(',')}`] : []),
        ...(removedTargetIds.length > 0 ? [` out of ${removedTargetIds.join(',')}`] : []),
      ]
      return [`document ${path} ${this.clean(sorted(dataOf(document)))}${inOut.join('')}`]
    }
    if (one.documentDelete ?? one.documentRemove) {
      const path = idOf((one.documentDelete ?? one.documentRemove).document)
      this.#page.delete(path)
      return [`${one.documentDelete ? 'deleted' : 'removed'} ${path}`]
    }
    if (one.filter) return [`filter ${one.filter.targetId} count ${one.filter.count ?? 0}`]
    if (one.streamToken) this.streamToken = one.streamToken
    if (one.writeResults ?? one.commitTime) return [`written ${(one.writeResults ?? []).length}`]
    return one.streamToken ? ['ready to write'] : [`other ${sorted(kindsOf(one))}`]
  }

  #aboutTarget({ targetChangeType, targetIds, cause, resumeToken }: Json): string[] {
    if (resumeToken) this.resumeToken = resumeToken
    if (targetChangeType === undefined || targetChangeType === 'NO_CHANGE') return []
    if (targetChangeType === 'RESET' || targetChangeType === 'REMOVE') this.#page.clear()
    const which = targetIds ? ` ${targetIds.join(',')}` : ''
    const why = cause ? ` because ${cause.code} ${this.clean(cause.message ?? '')}` : ''
    return [`${targetChangeType}${which}${why}`]
  }

  /** Waits until an event fits, the channel ends, or the time is over. */
  async until(fits: Fits, ms = 15_000): Promise<boolean> {
    const end = Date.now() + ms
    for (;;) {
      if (this.events.some(fits)) return true
      if (this.ended || Date.now() > end) return false
      await sleep(25)
    }
  }

  /** The answer a question notes: what was heard. */
  heard() {
    const { opened, events, formOfTheError } = this
    return {
      status: opened.status,
      facts: { events, ...(opened.status === 200 ? {} : { text: opened.text }) } as Json,
      ...(formOfTheError === undefined ? {} : { varies: { formOfTheError } }),
    }
  }
}
