import 'dotenv/config'
import { createServer } from 'node:http'
import { loadConfig } from './config/env.js'
import { createPool } from './db/pool.js'
import { createApp } from './app.js'
import { attachSessionGateway, closeLiveSessions } from './modules/sessions/gateway.js'
import { startAccountRecoveryLoop } from './modules/accounts/recover.js'
import { startScheduledRotationLoop } from './modules/accounts/scheduledRotation.js'
import { reconcileInterruptedSessions } from './modules/sessions/request.js'

const config = loadConfig()
const pool = createPool(config)
const app = createApp(pool, config)
const server = createServer(app)
attachSessionGateway(server, pool, config)

void reconcileInterruptedSessions(pool).catch(() => {
  console.error('Unable to reconcile interrupted sessions.')
})

const stopAccountRecovery = startAccountRecoveryLoop(pool, config)
const stopScheduledRotation = startScheduledRotationLoop(pool, config)

server.listen(config.port, config.listenHost, () => {
  console.log(`PAM API listening on http://${config.listenHost}:${config.port}`)
})

async function shutdown(): Promise<void> {
  stopAccountRecovery()
  stopScheduledRotation()
  closeLiveSessions()
  server.close()
  await pool.end()
}

process.on('SIGINT', () => {
  void shutdown()
})
process.on('SIGTERM', () => {
  void shutdown()
})
