/**
 * "Verify Fix" on an upload that ran code, where the app does not show enough: never "fixed". The app is the only stand-in
 * (`helpers/verify-fix-scan.ts`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { keepFile, runFile, scanOf, UPLOAD } from './helpers/verify-fix-scan.ts'

/** One retest round of `UPLOAD` sends this many files. */
const FILES_PER_ROUND = 9
const isCode = (file: string) => file.includes('<?php')
const ERROR_PAGE = '<h1>Something went wrong</h1>'

const UNDECIDED = {
  'an app that is broken and answers every upload with a server error': () => ({
    status: 500,
    body: ERROR_PAGE,
  }),
  'an app that answers every upload with an error page under a 200': () => ({
    status: 200,
    body: ERROR_PAGE,
  }),
  'an app that no longer takes the harmless file': (file: string) =>
    isCode(file) ? keepFile(file, 1) : { status: 500, body: ERROR_PAGE },
  'an app that loses the harmless file and keeps the code': (file: string) =>
    isCode(file) ? keepFile(file, 1) : { status: 200, body: ERROR_PAGE },
  'an app that does not answer the upload with code': (file: string) =>
    isCode(file) ? { status: 500, body: ERROR_PAGE } : keepFile(file, 1),
  'an app that refuses the upload with code': (file: string) =>
    isCode(file) ? { status: 415, body: '' } : keepFile(file, 1),
  'an app that runs only some of the files': (file: string, nth: number) =>
    nth === FILES_PER_ROUND ? keepFile(file, nth) : runFile(file, nth),
} as const

test('"Verify Fix" never says fixed for an app that shows less', async t => {
  const { app, confirm, verifyFix } = await scanOf(t)
  const finding = await confirm(UPLOAD)
  for (const [name, answer] of Object.entries(UNDECIDED)) {
    app.hits.length = 0
    app.state.upload = answer
    const { verdict, why } = await verifyFix(finding)
    assert.equal(verdict, 'inconclusive', `${name}: ${why}`)
  }
})

test('the code runs again in the second round: "Verify Fix" says it is still open', async t => {
  const { app, confirm, verifyFix } = await scanOf(t)
  const finding = await confirm(UPLOAD)
  app.state.upload = (file, nth) =>
    nth <= FILES_PER_ROUND ? keepFile(file, nth) : runFile(file, nth)
  const { verdict, why } = await verifyFix(finding)
  assert.equal(verdict, 'reproduced', why)
})

test('code in a text field, not in a file, stays open to question', async t => {
  const { app, confirm, verifyFix } = await scanOf(t)
  const script = UPLOAD.script
    .replace('/upload', '/note')
    .replace('bodyBase64: btoa(file)', 'body: file')
  const finding = await confirm({ ...UPLOAD, script })
  app.state.upload = keepFile
  const { verdict, why } = await verifyFix(finding)
  assert.equal(verdict, 'inconclusive', why)
})
