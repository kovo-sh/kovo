/**
 * The lab copy gate against a real engine: a lab with MySQL and one with MariaDB (`lab-copy-gate-docker.test.ts` has the
 * rest).
 *
 * Gate: only with `KOVO_REQUIRE_DOCKER_TESTS=1`, where a missing daemon or image fails.
 *
 * @landing-docker-images node:24-bookworm-slim mysql:8.4.2 mariadb:11.4
 */
import { after, before, describe, test } from 'node:test'
import { Rig, skip, wholeRound } from './helpers/lab-copy-gate-rig.ts'
import type { LabShape } from './helpers/lab-copy-gate-rig.ts'

const MYSQL = 'mysql:8.4.2'
const MARIADB = 'mariadb:11.4'

const labWith = (image: string): LabShape => ({
  db: {
    image,
    args: [
      ...['--env', 'MYSQL_ALLOW_EMPTY_PASSWORD=yes', '--env', 'MYSQL_DATABASE=app'],
      ...['--env', 'MYSQL_USER=app', '--env', 'MYSQL_PASSWORD=lab', '--env', 'MYSQL_ROOT_HOST=%'],
    ],
  },
  app: ['--user', '1000:1000', '--env', 'DB=mysql'],
})

describe('the lab copy gate with MySQL and MariaDB', { skip }, () => {
  let rig: Rig
  before(async () => {
    rig = await Rig.open([MYSQL, MARIADB])
  })
  after(() => rig?.close())

  for (const [name, image] of [
    ['mysql', MYSQL],
    ['mariadb', MARIADB],
  ] as const)
    test(`an app with ${name}: copied, changed, read and removed`, async t => {
      const lab = await rig.startLab(name, labWith(image))
      await wholeRound(t, rig, { lab, uid: 1000, database: 'app', port: 3306 })
    })
})
