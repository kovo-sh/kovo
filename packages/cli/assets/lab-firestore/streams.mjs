// The two long-lived streams of Firestore, `Listen` for data (`listen.mjs`) and `Write` for changes (`write.mjs`), whatever carries them:
// the channels of a page (`channels.mjs`) or gRPC (`grpc-streams.mjs`). Who may ask, what ends a stream and what the log says of it is
// decided here. What carries one only cuts messages out of its bytes, and writes down what is told.
import { checkNames } from './calls.mjs'
import { openListen } from './listen.mjs'
import { badRequest, fault, Refusal } from './refusals.mjs'
import { whoAsks } from './who.mjs'
import { openWrite } from './write.mjs'

const OPEN = { Listen: openListen, Write: openWrite }
/** How often the server looks whether a token has ended or a page is gone. No limit: both have their own. */
export const LOOK_MS = 1000

/**
 * @typedef {keyof typeof OPEN} StreamKind
 * @typedef {{ tell: (message: object) => void, end: (refusal: Refusal) => void, isOver: () => boolean,
 *   whenFree: () => Promise<void> }} Line what carries a stream, and calls its `over` once nothing more is to be taken. `tell`: one
 *   message; `end`: the last word; `isOver`: nobody hears any more; `whenFree`: resolves when the other side has taken what it was told,
 *   or is gone
 * @typedef {ReturnType<ReturnType<typeof createStreams>['open']>} Stream
 */

/** The names a stream is opened with, judged. @param {unknown} asked `projects/<id>/databases/<id>` @param {string} project the lab's */
export function checkDatabase(asked, project) {
  const [, itsProject, database] = /^projects\/([^/]+)\/databases\/([^/]+)$/.exec(String(asked ?? '')) ?? []
  if (itsProject === undefined) throw badRequest()
  checkNames({ project: itsProject, database }, project)
}

/**
 * @param {{ keys: import('../lab-firebase/keys.mjs').LabKeys, now: () => number, database: string,
 *   emulator: ReturnType<typeof import('./emulator.mjs').createEmulator>, reader: ReturnType<typeof import('./messages.mjs').createReader>,
 *   log: (line: string) => void }} lab
 */
export function createStreams({ keys, now, database, emulator, reader, log }) {
  /** @type {Set<{ isStillTaken: () => boolean, dataChanged: () => void, over: () => void }>} */
  const streams = new Set()
  emulator.whenChanged(() => streams.forEach(({ dataChanged }) => dataChanged()))
  const looking = setInterval(() => [...streams].forEach(({ isStillTaken }) => isStillTaken()), LOOK_MS).unref()

  /** @param {StreamKind} kind @param {import('./who.mjs').Given} given @param {Line} line */
  function open(kind, given, line) {
    const who = whoAsks({ keys, now }, given)
    const note = (status, code) => log(`lab-firestore call="${kind}" who=${who.kind} status=${status} code=${code}`)
    const isOver = () => !streams.has(entry)
    /** Nothing more is taken or told. */
    const over = () => {
      if (streams.delete(entry)) asked.over()
    }
    /** Ends the stream over whatever was thrown, also when nobody hears of it any more. @param {unknown} error */
    const endOver = error => {
      if (isOver()) return
      if (!(error instanceof Refusal)) log(`lab-firestore call="${kind}" failed: ${error instanceof Error ? error.name : 'unknown'}`)
      const refusal = error instanceof Refusal ? error : fault()
      note(refusal.status, refusal.code)
      line.end(refusal)
      over()
    }
    /** A token ends for a stream when a plain call no longer takes it. */
    const isStillTaken = () => {
      if (who.kind === 'refused' || isOver()) return true
      const again = whoAsks({ keys, now }, given)
      if (again.kind !== 'refused') return true
      endOver(again.refusal)
      return false
    }
    const asked = OPEN[kind]({ who, database, line, emulator, reader, note, log, isOver })
    const entry = { isStillTaken, dataChanged: asked.dataChanged, over }
    streams.add(entry)
    return {
      /** Refuses at once whom Google's front refuses. @param {() => void} judge what else is known before the first message; throws */
      begin(judge) {
        try {
          if (who.kind === 'refused' && who.by === 'front') throw who.refusal
          judge()
        } catch (error) {
          endOver(error)
        }
      },
      /** The next message, one at a time. @param {() => unknown} read it, not judged yet; what it throws ends the stream */
      async receive(read) {
        if (isOver()) return
        try {
          if (isStillTaken()) await asked.receive(read())
        } catch (error) {
          endOver(error)
        }
      },
      endOver,
      over,
    }
  }

  return {
    open,
    close() {
      clearInterval(looking)
      for (const { over } of [...streams]) over()
    },
  }
}
