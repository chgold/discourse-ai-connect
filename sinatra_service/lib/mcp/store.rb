# frozen_string_literal: true

require 'securerandom'

# 1.4.0 — storage of the native MCP endpoint in the bridge's PostgreSQL database: the tool-call audit table (one row per
# call on the REST tool endpoints and the MCP endpoint, channel rest / mcp) and the extra client columns of Approved apps
# and Client ID Metadata Documents. Idempotent; runs at start with DB.init_schema.
module McpStore
  AUDIT_RETENTION_DAYS = 90

  module_function

  def init_schema
    DB.conn.exec(<<~SQL)
      CREATE TABLE IF NOT EXISTS ai_connect_tool_audit (
        log_id BIGSERIAL PRIMARY KEY,
        audit_id VARCHAR(40) UNIQUE NOT NULL,
        user_id INTEGER NOT NULL DEFAULT 0,
        client_id VARCHAR(100),
        channel VARCHAR(20) NOT NULL DEFAULT 'rest',
        tool VARCHAR(120) NOT NULL,
        outcome VARCHAR(20) NOT NULL,
        http_status SMALLINT NOT NULL DEFAULT 0,
        error_code VARCHAR(64),
        confid VARCHAR(40),
        created_at BIGINT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_tool_audit_user ON ai_connect_tool_audit(user_id);
      CREATE INDEX IF NOT EXISTS idx_tool_audit_created ON ai_connect_tool_audit(created_at);
      ALTER TABLE ai_clients
        ADD COLUMN IF NOT EXISTS client_type VARCHAR(20) NOT NULL DEFAULT 'public',
        ADD COLUMN IF NOT EXISTS client_secret_hash VARCHAR(64),
        ADD COLUMN IF NOT EXISTS metadata_url VARCHAR(255),
        ADD COLUMN IF NOT EXISTS created_by INTEGER NOT NULL DEFAULT 0,
        ADD COLUMN IF NOT EXISTS updated_at BIGINT NOT NULL DEFAULT 0;
    SQL
  end

  def outcome_for(status)
    return (status == 202 ? 'pending' : 'allowed') if status.between?(200, 299)
    return 'rate_limited' if status == 429
    return 'denied' if [401, 403, 404, 405].include?(status)

    'failed'
  end

  # Record one call. Never raises: a failed write returns ''.
  def record(uid:, client_id:, channel:, tool:, status:, code: nil, conf_id: nil)
    id = "aud_#{SecureRandom.hex(12)}"
    DB.conn.exec_params(
      'INSERT INTO ai_connect_tool_audit (audit_id, user_id, client_id, channel, tool, outcome, http_status, error_code, confid, created_at) ' \
      'VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)',
      [id, uid.to_i, client_id.to_s[0, 100], channel.to_s[0, 20], tool.to_s[0, 120], outcome_for(status.to_i), status.to_i,
       code.to_s[0, 64], conf_id.to_s[0, 40], (Time.now.to_f * 1000).to_i]
    )
    if rand < 0.005
      DB.conn.exec_params('DELETE FROM ai_connect_tool_audit WHERE created_at < $1', [((Time.now.to_i - (AUDIT_RETENTION_DAYS * 86_400)) * 1000)])
    end
    id
  rescue StandardError => e
    DiscourseAiConnect::LOGGER.warn("audit write failed: #{e.class}") if defined?(DiscourseAiConnect)
    ''
  end

  def get(audit_id)
    DB.conn.exec_params('SELECT * FROM ai_connect_tool_audit WHERE audit_id=$1', [audit_id.to_s]).first
  end

  # A client row by its exact id (never the loose name matching).
  def client_exact(client_id)
    DB.conn.exec_params('SELECT * FROM ai_clients WHERE client_id=$1', [client_id.to_s]).first
  end
end
