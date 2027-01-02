// @ts-check
// How setup shows its steps to a person, the same in every terminal: the running step with one living line under it (what happens
// now, for how long, and a bar where the amount is known), and every finished step as one short line.
//
// The running step is always the last thing on the screen and is redrawn in place. Whatever else is printed meanwhile goes above
// it, so nothing is ever drawn over. The old Windows console and its raster font show ASCII, so the bar and the moving sign are
// ASCII everywhere; only the check mark is nicer where the terminal has one. Output that is no console gets plain lines.

/**
 * How much of a piece of work is done. Only {@link knownAmount} makes one, so there is always a total, and always something left:
 * work without a known total has no amount, and so no percentage.
 * @typedef {{ done: number, total: number, unit: 'bytes' | 'units' }} Amount `units`: what another program counts in
 * @typedef {{ done: string, failed: string, open: string }} Marks
 * @typedef {{ kind: 'silent' } | { kind: 'plain' }
 *   | { kind: 'console', columns: () => number, rows: () => number, marks: Marks }} Screen `silent`: nobody watches
 * @typedef {{ line: string, head: string, title: string }} Step `line`: the step where lines are plain; `head`: `[3/7]`; `title`:
 *   what it does, with how long it usually takes in brackets at the end
 * @typedef {'done' | 'failed' | 'person' | 'agent' | 'running' | 'left' | 'stopped'} StepEnd `person`, `agent`: the step waits for them;
 *   `running`: its background job goes on without this command; `left`: setup does another step first; `stopped`: Ctrl+C
 * @typedef {(ms: number, tick: () => void) => () => void} Every runs `tick` every `ms` until the returned stop is called
 * @typedef {(restore: () => void) => () => void} OnExit runs `restore` when this process is about to end, until the returned
 *   function is called
 */

/**
 * `done` of `total`; null when that is no known part of a whole, or nothing is left (what still runs then is other work).
 * @param {number} done @param {number} total @param {Amount['unit']} unit @returns {Amount | null}
 */
export function knownAmount(done, total, unit) {
  if (!Number.isFinite(done) || !Number.isFinite(total) || done < 0 || done >= total) return null
  return { done, total, unit }
}

/**
 * A progress with its amount, when that is known. @template {object} P
 * @param {P} progress @param {Amount | null} amount @returns {P | (P & { amount: Amount })}
 */
export const withAmount = (progress, amount) => (amount === null ? progress : { ...progress, amount })

/** Whole percent, never 100: an amount always has something left. @param {Amount} amount */
export const percentOf = ({ done, total }) => Math.floor((done / total) * 100)

const FRAME_MS = 250
const SIGNS = ['|', '/', '-', '\\']
const HIDE_CURSOR = '\x1b[?25l'
const SHOW_CURSOR = '\x1b[?25h'
const CLEAR_REST_OF_LINE = '\x1b[K'
const CLEAR_BELOW = '\x1b[J'

/** @type {Marks} */
export const PLAIN_MARKS = { done: 'ok', failed: 'x', open: '>' }
/** For a modern terminal, and for the chat of a coding agent. @type {Marks} */
export const CHAT_MARKS = { done: '✓', failed: '✗', open: '>' }

/**
 * What `stream` can show. `KOVO_CONSOLE_CHECK_MARK`: `resume.ps1` found the check mark of the old console's own fonts in its code page.
 * @param {{ isTTY?: boolean, columns?: number, rows?: number }} stream
 * @param {{ env: Record<string, string | undefined>, platform: NodeJS.Platform }} host @returns {Screen}
 */
export function screenOf(stream, { env, platform }) {
  if (!stream.isTTY || env.TERM === 'dumb') return { kind: 'plain' }
  const utf8 = /utf-?8/i.test(env.LC_ALL || env.LC_CTYPE || env.LANG || '') && env.TERM !== 'linux'
  const modern = platform === 'win32' ? env.WT_SESSION !== undefined : utf8
  const marks = modern
    ? CHAT_MARKS
    : env.KOVO_CONSOLE_CHECK_MARK === '1' ? { ...PLAIN_MARKS, done: '√' } : PLAIN_MARKS
  return { kind: 'console', columns: () => stream.columns || 80, rows: () => stream.rows || 24, marks }
}

/** "2 min 5 s" @param {number} ms */
export function elapsedText(ms) {
  const seconds = Math.max(0, Math.floor(ms / 1000))
  if (seconds < 60) return `${seconds} s`
  const minutes = Math.floor(seconds / 60)
  return minutes < 60 ? `${minutes} min ${seconds % 60} s` : `${Math.floor(minutes / 60)} h ${minutes % 60} min`
}

/** "[#####-----]" @param {{ done: number, total: number }} amount @param {number} size the columns between the brackets */
export function barText({ done, total }, size) {
  const filled = Math.floor((done / total) * size)
  return `[${'#'.repeat(filled)}${'-'.repeat(size - filled)}]`
}

/** The columns a character takes at most: CJK and emoji take two. @param {string} char */
const cellsOf = char => (/** @type {number} */ (char.codePointAt(0)) < 0x1100 ? 1 : 2)
/** @param {string} text */
const widthOf = text => Array.from(text).reduce((sum, char) => sum + cellsOf(char), 0)

/**
 * `text` in lines of at most `width` columns, broken between words; a word that is longer is split.
 * @param {string} text @param {number} width @returns {string[]}
 */
export function wrapWords(text, width) {
  const lines = []
  let line = ''
  let used = 0
  const next = () => {
    lines.push(line)
    line = ''
    used = 0
  }
  for (const word of text.split(' ')) {
    const wide = widthOf(word)
    if (line && used + 1 + wide > width) next()
    else if (line) {
      line += ' '
      used += 1
    }
    for (const char of wide > width ? Array.from(word) : [word]) {
      const cells = widthOf(char)
      if (line && used + cells > width) next()
      line += char
      used += cells
    }
  }
  if (line) lines.push(line)
  return lines
}

/** Without the characters that move the cursor or have no width of their own. @param {string} text */
const printable = text => text.replace(/[\p{Cc}\p{Cf}]+/gu, ' ')

/** "Starting Kovo (about 5 minutes the first time)" is "Starting Kovo" once it is over. @param {string} title */
export const shortTitle = title => title.replace(/ \([^()]*\)$/, '')

/** @param {StepEnd} end @param {string} spent */
function endText(end, spent) {
  switch (end) {
    case 'done':
      return spent
    case 'failed':
      return `failed after ${spent}`
    case 'person':
      return `waits for you (after ${spent})`
    case 'agent':
      return `your coding agent goes on with this (after ${spent})`
    case 'running':
      return `goes on in the background (${spent} so far)`
    case 'left':
      return `not finished yet (after ${spent})`
    case 'stopped':
      return `stopped after ${spent}`
    default:
      throw new Error(`Unexpected end of a step: ${String(end)}`)
  }
}

/** @param {StepEnd} end @param {Marks} marks */
const markOf = (end, marks) => (end === 'done' ? marks.done : end === 'failed' || end === 'stopped' ? marks.failed : marks.open)

/** @type {Every} */
const realEvery = (ms, tick) => {
  const timer = setInterval(tick, ms)
  timer.unref()
  return () => clearInterval(timer)
}

/** @type {OnExit} */
const realOnExit = restore => {
  const signals = /** @type {const} */ (['SIGINT', 'SIGTERM', 'SIGHUP'])
  const off = () => {
    process.off('exit', restore)
    for (const signal of signals) process.off(signal, onSignal)
  }
  /** Then the signal ends the process, as it does without a listener. @param {NodeJS.Signals} signal */
  const onSignal = signal => {
    restore()
    off()
    process.kill(process.pid, signal)
  }
  process.on('exit', restore)
  for (const signal of signals) process.on(signal, onSignal)
  return off
}

/**
 * Lines at the bottom of a console that are redrawn in place.
 * @param {Extract<Screen, { kind: 'console' }>} on @param {(text: string) => void} print writes text and a line end
 */
function livingLines(on, print) {
  /** The widths of the lines that are on the screen. @type {number[]} */
  let drawn = []
  return {
    isShown: () => drawn.length > 0,
    /**
     * Write `above` for good where the living lines are now, and `block` under it. One write, so nothing flickers.
     * @param {string[]} above @param {string[]} block @param {string} cursor
     */
    paint(above, block, cursor) {
      // A window made narrower since has broken the lines on the screen.
      const height = drawn.reduce((sum, width) => sum + Math.max(1, Math.ceil(width / on.columns())), 0)
      const up = height === 0 ? '' : `\r\x1b[${height}A`
      // The cursor waits on the line under the block, and cannot go up to a line that has left the window.
      const fits = block.slice(0, Math.max(1, on.rows() - 1))
      drawn = fits.map(widthOf)
      const lines = [...above, ...fits]
      // `print` ends the line: with nothing to show, that line is the one above.
      print(`${cursor}${up}${lines.join(`${CLEAR_REST_OF_LINE}\n`)}${CLEAR_BELOW}${lines.length === 0 ? '\x1b[1A' : ''}`)
    },
  }
}

/**
 * One block of lines that is redrawn in place until `end`, or until this process ends: its last lines stay on the screen then.
 * @param {{ screen: Extract<Screen, { kind: 'console' }>, print: (text: string) => void, onExit?: OnExit }} port
 */
export function liveBlock({ screen, print, onExit = realOnExit }) {
  const living = livingLines(screen, print)
  /** @type {string[] | null} */
  let last = null
  const leave = () => {
    if (last !== null) living.paint(last, [], SHOW_CURSOR)
    last = null
  }
  const forget = onExit(leave)
  return {
    /** @param {string[]} lines */
    draw(lines) {
      last = lines
      living.paint([], lines, HIDE_CURSOR)
    },
    end() {
      leave()
      forget()
    },
  }
}

/**
 * The steps of one command on `screen`. At most one is open.
 * @param {{ screen: Screen, print: (text: string) => void, margin: string, now: () => number, every?: Every, onExit?: OnExit,
 *   goesOn?: string }} port
 *   `print`: writes text and a line end; `margin`: goes before each line of a step; `goesOn`: what a person reads when Ctrl+C ends this
 *   command while the background job of the open step goes on
 */
export function stepLines({ screen, print, margin, now, every = realEvery, onExit = realOnExit, goesOn = '' }) {
  /**
   * `standing`: its first line is above a question the user got and is not redrawn; `peak`: the highest amount shown so far;
   * `hasJob`: a background job does it; `stoodStill`: since when the user has their turn, which is no time of the work
   * @type {{ step: Step, began: number, stoodStill: number | null, label: string | null, amount: Amount | null,
   *   peak: Amount | null, standing: boolean, hasJob: boolean } | null}
   */
  let open = null
  /** The lines of the open step. */
  const living = screen.kind === 'console' ? livingLines(screen, print) : null
  /** The steps with a check mark on the screen. @type {Set<string>} */
  const listed = new Set()
  let frame = 0
  let paused = false
  let stopFrames = () => {}
  let forget = () => {}

  /** How long the work of a step has taken. @param {NonNullable<typeof open>} at */
  const spentOn = at => elapsedText((at.stoodStill ?? now()) - at.began)

  /** @param {Marks} marks @param {string} mark */
  const pad = (marks, mark) => mark.padEnd(Math.max(...Object.values(marks).map(m => m.length)))

  /**
   * `mark` and `text`, with every line after the first under the text.
   * @param {Extract<Screen, { kind: 'console' }>} on @param {string} mark @param {string} text
   */
  const marked = (on, mark, text) => {
    const lead = `${margin}${pad(on.marks, mark)} `
    const lines = wrapWords(text, Math.max(1, on.columns() - 1 - lead.length))
    return lines.map((line, i) => `${i === 0 ? lead : ' '.repeat(lead.length)}${line}`)
  }

  /** @param {Extract<Screen, { kind: 'console' }>} on @param {NonNullable<typeof open>} at @returns {string[]} */
  const livingLine = (on, at) => {
    const columns = on.columns()
    const size = columns >= 70 ? 16 : columns >= 50 ? 10 : 0
    const spent = spentOn(at)
    const parts = [SIGNS[frame % SIGNS.length]]
    if (at.amount !== null) {
      if (size > 0) parts.push(barText(at.amount, size))
      parts.push(`${String(percentOf(at.amount)).padStart(2)}%`)
    }
    parts.push(` ${spent}`)
    if (at.label !== null) parts.push(` ${printable(at.label)}`)
    const lead = ' '.repeat(margin.length + pad(on.marks, '').length + 1)
    return wrapWords(parts.join(' '), Math.max(1, columns - 1 - lead.length)).map(line => `${lead}${line}`)
  }

  /** @param {Extract<Screen, { kind: 'console' }>} on @param {NonNullable<typeof open>} at @param {string[]} above */
  const draw = (on, at, above) => {
    const first = at.standing ? [] : marked(on, on.marks.open, `${at.step.head} ${at.step.title}`)
    living?.paint(above, [...first, ...livingLine(on, at)], HIDE_CURSOR)
  }

  /** The last line of a step. @param {NonNullable<typeof open>} at @param {StepEnd} end */
  const lastText = (at, end) => `${at.step.head} ${shortTitle(at.step.title)} - ${endText(end, spentOn(at))}`

  /** @param {StepEnd} how */
  const end = how => {
    if (open === null) return
    const at = open
    open = null
    stopFrames()
    // Setup looks again whether a finished step still holds: when nothing had to run for that, the list says it already.
    const known = how === 'done' && at.label === null && listed.has(at.step.head)
    if (how === 'done') listed.add(at.step.head)
    if (screen.kind === 'console') {
      const last = known ? [] : marked(screen, markOf(how, screen.marks), lastText(at, how))
      if (last.length > 0 || living?.isShown()) living?.paint(last, [], SHOW_CURSOR)
    }
    if (screen.kind === 'plain' && !known) print(`${margin}${markOf(how, PLAIN_MARKS)} ${lastText(at, how)}`)
    forget()
  }

  /** This command ends before its step does. */
  const interrupted = () => {
    if (open === null) return
    const { hasJob } = open
    end(hasJob ? 'running' : 'stopped')
    if (hasJob && goesOn !== '') print(`${margin}${goesOn}`)
  }

  return {
    /** Open `step`. One that is still open waits for it. @param {Step} step */
    begin(step) {
      end('left')
      open = { step, began: now(), stoodStill: null, label: null, amount: null, peak: null, standing: false, hasJob: false }
      if (screen.kind === 'plain') print(step.line)
      if (screen.kind !== 'silent') forget = onExit(interrupted)
      if (screen.kind !== 'console') return
      stopFrames = every(FRAME_MS, () => {
        if (open === null || paused) return
        frame += 1
        draw(screen, open, [])
      })
      draw(screen, open, [])
    },
    /**
     * What the open step does now. The next frame shows it: this costs the work nothing.
     * @param {string | null} label null: nothing to say @param {Amount | null} amount @param {number} since when its background job started, which can be
     *   before this command did
     */
    progress(label, amount, since) {
      if (open === null) return
      open.began = Math.min(open.began, since)
      if (screen.kind === 'plain' && label !== null && label !== open.label) print(`${margin}   ${printable(label)}`)
      open.label = label
      const { peak } = open
      const same = amount !== null && peak !== null && amount.total === peak.total && amount.unit === peak.unit
      // The same work never goes back.
      open.amount = same && peak.done > amount.done ? peak : amount
      open.peak = open.amount ?? peak
    },
    /** A background job does the open step: it goes on when this command ends. */
    hasJob() {
      if (open !== null) open.hasJob = true
    },
    /** The job of the open step has ended, maybe a while ago: the step took as long as that. @param {number} ms */
    jobTook(ms) {
      if (open === null) return
      open.began = now() - ms
      open.hasJob = false
    },
    /**
     * Wait for the user while a step is open. That counts for the step only while a background job works on it.
     * @template T @param {() => Promise<T>} wait @returns {Promise<T>}
     */
    async userTurn(wait) {
      const at = open
      if (at === null || at.hasJob) return wait()
      const since = now()
      at.stoodStill = since
      try {
        return await wait()
      } finally {
        at.stoodStill = null
        at.began += now() - since
      }
    },
    /** From now on Ctrl+C says this, where the caller learns only on its way what the job is about. @param {string} text */
    goesOnWith(text) {
      goesOn = text
    },
    /** The open step is over. @param {StepEnd} how */
    end,
    /** Print something else while a step is open. @param {string} text */
    note(text) {
      if (screen.kind !== 'console' || open === null || paused) print(text)
      else draw(screen, open, text.split('\n'))
    },
    /**
     * Run `question`, which writes to the terminal and reads from it, under the open step. @template T
     * @param {() => Promise<T>} question @returns {Promise<T>}
     */
    async pausedFor(question) {
      if (screen.kind !== 'console' || open === null) return question()
      if (!open.standing) living?.paint(marked(screen, screen.marks.open, `${open.step.head} ${open.step.title}`), [], SHOW_CURSOR)
      else if (living?.isShown()) living.paint([], [], SHOW_CURSOR)
      open.standing = true
      paused = true
      try {
        return await question()
      } finally {
        paused = false
      }
    },
  }
}
