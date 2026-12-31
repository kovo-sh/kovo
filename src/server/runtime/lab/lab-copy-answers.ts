/**
 * Whether the app of a copy answers as the original does (`layer: runtime`). The lab copy gate knows that a copy holds the
 * original's rows, but it cannot reach the original's app, so this is the server's check: the same harmless reads on both,
 * before any proof counts on the copy.
 *
 * An answer is its status, its headers and its body, the last two cut into words. A word counts only when every read of the
 * original gave the same one, so a clock, a random token or a counter is left out without a rule that names it. Any word
 * that counts and differs refuses the copy.
 */
import { request } from 'node:http'
import { createPinnedLookup } from '../../boundary/egress/gateway-address.ts'
import { isUnauthenticatedPersonaId } from '../../core/ports/kernel-host-ports.ts'
import type { CapturedWireFrame } from '../../core/ports/run-graph.ts'

/**
 * Where one app listens: `addresses` are what Kovo's lookup said of `host`, and the only ones a read connects to. Its
 * original's `Host` goes with every read: an app may answer by the name it is asked for.
 */
export interface AppAddress {
  readonly host: string
  readonly addresses: readonly string[]
  readonly port: number
}

/** Text cut into its words and what stands between them. */
type Words = readonly string[]

interface AppAnswer {
  readonly status: number
  readonly headers: ReadonlyMap<string, Words>
  readonly body: Words
}
/** The answers to every read, by path. */
export type AppAnswers = ReadonlyMap<string, AppAnswer>

/**
 * What the run already read of `origin` without an account and got a whole answer to: a second read starts nothing the
 * first one did not. An app the run read nothing of is asked for its root.
 */
export function harmlessReadsOf(
  frames: readonly CapturedWireFrame[],
  origin: string,
): readonly string[] {
  const read = frames.filter(
    frame =>
      frame.method === 'GET' &&
      isUnauthenticatedPersonaId(frame.persona) &&
      frame.origin.toLowerCase() === origin.toLowerCase() &&
      frame.rawResponseBody !== null &&
      !frame.responseBodyTruncated &&
      !frame.pathTruncated,
  )
  const paths = [...new Set(read.map(frame => frame.pathAndQuery))]
  return paths.length === 0 ? ['/'] : paths
}

const BETWEEN_WORDS = new Set([...' \t\r\n"\'`<>{}[](),;:&?'])

/** The words of a text of any format. A token, a number or a time is one or more of its own. */
function wordsOf(text: string): Words {
  const words: string[] = []
  let from = 0
  for (let at = 0; at <= text.length; at += 1) {
    if (at < text.length && !BETWEEN_WORDS.has(text.charAt(at))) continue
    if (at > from) words.push(text.slice(from, at))
    if (at < text.length) words.push(text.charAt(at))
    from = at + 1
  }
  return words
}

function readAnswer(
  { host, addresses, port }: AppAddress,
  canonicalHost: string,
  path: string,
  signal: AbortSignal,
): Promise<AppAnswer> {
  return new Promise((resolve, reject) => {
    const headers = { host: canonicalHost, accept: '*/*', connection: 'close' }
    const lookup = createPinnedLookup(host, addresses) as never
    const asked = request({ host, lookup, port, path, headers, signal, agent: false }, response => {
      const chunks: Buffer[] = []
      response.on('data', (chunk: Buffer) => chunks.push(chunk))
      response.on('error', reject)
      response.on('end', () => {
        const all = Object.entries(response.headersDistinct)
        // The length of a body is as long as its random words are; the body itself is compared.
        const named = all.filter(([name]) => name !== 'content-length')
        resolve({
          status: response.statusCode ?? 0,
          headers: new Map(named.map(([name, value]) => [name, wordsOf((value ?? []).join('\n'))])),
          // Every byte is one character of latin1, so reading changes no body.
          body: wordsOf(Buffer.concat(chunks).toString('latin1')),
        })
      })
    })
    asked.on('error', reject)
    asked.end()
  })
}

/** The answers of the app at `at` to `paths`, one after the other. Rejects when one of them does not come. */
export async function readAnswers(
  at: AppAddress,
  canonicalHost: string,
  paths: readonly string[],
  signal: AbortSignal,
): Promise<AppAnswers> {
  const answers = new Map<string, AppAnswer>()
  for (const path of paths) answers.set(path, await readAnswer(at, canonicalHost, path, signal))
  return answers
}

/** Whether `copy` differs from `originals` in a word they all agree on (`undefined`: the answer has no such text). */
function wordsDiffer(copy: Words | undefined, originals: readonly (Words | undefined)[]): boolean {
  const [first] = originals
  // Texts of different lengths have no word in the same place.
  if (originals.some(one => one?.length !== first?.length)) return false
  if (copy === undefined || first === undefined) return copy !== first
  if (copy.length !== first.length) return true
  return first.some((word, at) => copy[at] !== word && originals.every(one => one?.[at] === word))
}

function answerDiffers(copy: AppAnswer, originals: readonly AppAnswer[]): boolean {
  // An original that answers now this way, now that way, says nothing about the copy's way.
  if (new Set(originals.map(one => one.status)).size > 1) return false
  if (originals.some(one => one.status !== copy.status)) return true
  const names = new Set([copy, ...originals].flatMap(one => [...one.headers.keys()]))
  const headerDiffers = (name: string): boolean =>
    wordsDiffer(
      copy.headers.get(name),
      originals.map(one => one.headers.get(name)),
    )
  return (
    [...names].some(headerDiffers) ||
    wordsDiffer(
      copy.body,
      originals.map(one => one.body),
    )
  )
}

/**
 * Whether the app of the copy is not up yet: it fails where the original does not. The health wait of every fork draws the
 * same line (`origin-recovery-probe.ts`).
 */
export const isComingUp = (copy: AppAnswers, original: AppAnswers): boolean =>
  [...copy].some(([path, { status }]) => status >= 500 && (original.get(path)?.status ?? 500) < 500)

/** The first path the copy answers differently from what every one of `originals` answers, else `null`. */
export function differingRead(copy: AppAnswers, originals: readonly AppAnswers[]): string | null {
  for (const [path, answer] of copy) {
    const read = originals.flatMap(one => one.get(path) ?? [])
    if (read.length === 0 || answerDiffers(answer, read)) return path
  }
  return null
}
