import pg from 'pg'
import type { AppConfig } from '../config/env.js'

const { Pool } = pg

export function createPool(config: AppConfig): pg.Pool {
  return new Pool({
    host: config.database.host,
    port: config.database.port,
    database: config.database.database,
    user: config.database.user,
    password: config.database.password,
    max: 10,
  })
}

export async function assertDatabaseReady(pool: pg.Pool): Promise<void> {
  await pool.query('SELECT 1')
}
