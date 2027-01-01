// @ts-check
// What the serial log of a VM says, as lines of text. A boot loader draws its menu on the same console: it clears the screen, puts the
// cursor in a place and writes there, again at every second of its countdown. A program that logs writes one line after the other.
import { ANSI_ESCAPES } from '../lab-network.mjs'

/** Those that {@link ANSI_ESCAPES} does not know: keep the place of the cursor (`ESC 7`), go back to it, and the like. */
const SHORT_ESCAPES = /\x1b[ -/]*[0-~]/g
/** The screen is cleared: what was on it, and what comes now, are two things. */
const CLEARED = /(?:\x1b\[[\d;]*[Hf])?\x1b\[\d*J(?:\x1b\[[\d;]*[Hf])?|\x1bc/
/** Text at a place of its own on the screen. One who only asks for the size of the screen moves the cursor too, and writes nothing. */
const DRAWN = /\x1b\[[\d;]*[Hf](?:\x1b\[[\d;]*m)*[^\x00-\x1f\x7f]/

/**
 * The lines that were logged, without what was drawn and without control characters. What was written before the last drawn line of the
 * same screen belongs to the drawing.
 * @param {string} text @returns {string[]}
 */
export function loggedLines(text) {
  const logged = text.split(CLEARED).flatMap(screen => {
    const lines = screen.split('\n')
    return lines.slice(lines.findLastIndex(line => DRAWN.test(line)) + 1)
  })
  return logged
    .map(line => line.replace(ANSI_ESCAPES, '').replace(SHORT_ESCAPES, '').replace(/\p{Cc}+/gu, ' ').trimEnd())
    .filter(line => line.trim() !== '')
}
