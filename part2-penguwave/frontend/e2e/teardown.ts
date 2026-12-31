import { rmSync } from 'node:fs'
import { database } from '../playwright.config'

/** Removes this run's throwaway database (and SQLite's WAL side files). */
export default function teardown() {
  for (const file of [database, `${database}-wal`, `${database}-shm`]) rmSync(file, { force: true })
}
