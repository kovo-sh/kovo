/**
 * "Verify Fix" on an upload that came back as it was sent, where something else speaks against a repair: never "fixed". The
 * app is the only stand-in (`helpers/verify-fix-scan.ts`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { keepFile, runFile, scanOf, UPLOAD } from './helpers/verify-fix-scan.ts'

/** As a Swiss app writes a number: the kernel does not read this one as the result. */
const grouped = (digits: string) => digits.replace(/\B(?=(\d{3})+$)/g, '’')

const NOT_INERT = {
  'an app that shows the source and the result': (file: string) => {
    const { body } = runFile(file, 1)
    return { status: 200, body: body === file ? file : `${file}<hr>${grouped(body)}` }
  },
  'an app that fails on a file it cannot run': (file: string) =>
    file.includes('<?php') && runFile(file, 1).body === file
      ? { status: 500, body: '' }
      : keepFile(file, 1),
} as const

test('an app that keeps the file and still runs it, or fails beside it', async t => {
  const { app, confirm, verifyFix } = await scanOf(t)
  const finding = await confirm(UPLOAD)
  for (const [name, answer] of Object.entries(NOT_INERT)) {
    app.hits.length = 0
    app.state.upload = answer
    const { verdict, why } = await verifyFix(finding)
    assert.equal(verdict, 'inconclusive', `${name}: ${why}`)
  }
})
