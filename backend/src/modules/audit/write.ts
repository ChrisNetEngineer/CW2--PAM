import type { PoolClient } from 'pg'

type AuditInput = {
  actorId: string | null
  actorType: 'user' | 'system'
  action: string
  outcome: 'success' | 'failure' | 'denied'
  requestId: string
  sourceIp: string | null
  reasonCode: string | null
  safeId?: string | null
  accountId?: string | null
  sessionId?: string | null
  jobId?: string | null
  metadata?: Record<string, string>
}

export async function writeAuditEvent(client: PoolClient, input: AuditInput): Promise<void> {
  await client.query(
    `INSERT INTO audit_events (
       actor_id, actor_type, action, outcome, request_id, source_ip, reason_code, safe_id, account_id, session_id, job_id, metadata
     ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb)`,
    [
      input.actorId,
      input.actorType,
      input.action,
      input.outcome,
      input.requestId,
      input.sourceIp,
      input.reasonCode,
      input.safeId ?? null,
      input.accountId ?? null,
      input.sessionId ?? null,
      input.jobId ?? null,
      JSON.stringify(input.metadata ?? {}),
    ],
  )
}
