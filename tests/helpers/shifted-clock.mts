/**
 * Preloaded (`node --import`) by a test: `performance.now()` runs ahead of the real clock by the milliseconds in the file
 * that KOVO_TEST_CLOCK_FILE names, and `Date.now()` by those in the file that KOVO_TEST_DATE_FILE names. Timers are untouched.
 */
import { readFileSync } from 'node:fs'

const file = process.env.KOVO_TEST_CLOCK_FILE
if (file) {
  const real = performance.now.bind(performance)
  const now = () => real() + Number(readFileSync(file, 'utf8'))
  Object.defineProperty(performance, 'now', { value: now })
}

const dateFile = process.env.KOVO_TEST_DATE_FILE
if (dateFile) {
  const real = Date.now
  Date.now = () => real() + Number(readFileSync(dateFile, 'utf8'))
}
