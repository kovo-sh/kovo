import assert from 'node:assert/strict'
import test from 'node:test'
import { labAssetOrigin, parseSeedOrigin, publicAssetOrigin } from '../src/domain/project-inputs.ts'

test('parseSeedOrigin public rule rejects everything publicAssetOrigin rejects (client chips match the server)', () => {
  for (const input of [
    'http://app.example.com',
    'https://app.example.com:8443',
    'https://app.example.com/path',
    'https://app.example.com/?q=1',
    'https://user:pass@app.example.com',
    '10.0.0.5',
    'localhost',
    'not a url',
  ]) {
    assert.equal(parseSeedOrigin(input, 'public', false), null, input)
    assert.equal(publicAssetOrigin.safeParse(input).success, false, input)
  }
  assert.equal(parseSeedOrigin(' App.Example.com ', 'public', false), 'https://app.example.com')
  assert.equal(publicAssetOrigin.parse('App.Example.com'), 'https://app.example.com')
})

test('parseSeedOrigin lab rule reads bare hosts as http (one dedupe key) and only when the lab env is enabled', () => {
  assert.equal(parseSeedOrigin('localhost:3000', 'local-lab', true), 'http://localhost:3000')
  assert.equal(parseSeedOrigin('http://localhost:3000', 'local-lab', true), 'http://localhost:3000')
  assert.equal(parseSeedOrigin('169.254.169.254', 'local-lab', true), null)
  assert.equal(parseSeedOrigin('localhost:3000', 'local-lab', false), null)
  assert.equal(parseSeedOrigin('app.example.com', 'local-lab', false), 'https://app.example.com')
})

test('labAssetOrigin follows parseSeedOrigin for the current lab env flag', () => {
  const prev = process.env.KOVO_ALLOW_LOCAL_LAB
  try {
    process.env.KOVO_ALLOW_LOCAL_LAB = '1'
    assert.equal(
      labAssetOrigin.parse('localhost:3000'),
      parseSeedOrigin('localhost:3000', 'local-lab', true),
    )
    delete process.env.KOVO_ALLOW_LOCAL_LAB
    const blocked = labAssetOrigin.safeParse('localhost:3000')
    assert.equal(blocked.success, false)
    assert.match(blocked.error?.issues[0]?.message ?? '', /KOVO_ALLOW_LOCAL_LAB=1/)
  } finally {
    if (prev === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
    else process.env.KOVO_ALLOW_LOCAL_LAB = prev
  }
})
