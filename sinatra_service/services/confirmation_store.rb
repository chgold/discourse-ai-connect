# frozen_string_literal: true

require 'json'
require 'securerandom'
require_relative 'db'

# ConfirmationStore — persistence for the user-confirm-v1 flow (1.2.7).
#
# Three tables, created idempotently next to the bridge's own tables:
#   ai_connect_pending_actions   one row per action an agent asked for (pending → executing → executed|failed,
#                                pending → rejected|expired). Bound to user + tool + args hash + client.
#   ai_connect_confirmation_events  append-only audit log (requested, reused, confirmed, executed, ...).
#   ai_connect_autonomy_grants   "let this client run this tool without asking me" (per user, tool, client).
module ConfirmationStore
  RESULT_KEEP_DAYS = 30
  SECRET_KEY_RE = /(password|secret|token)\z/i

  def self.conn
    DB.conn
  end

  def self.init_schema
    conn.exec(<<~SQL)
      CREATE TABLE IF NOT EXISTS ai_connect_pending_actions (
        id VARCHAR(40) PRIMARY KEY,
        uid INTEGER NOT NULL,
        tool VARCHAR(150) NOT NULL,
        args_hash VARCHAR(64) NOT NULL,
        args_json TEXT NOT NULL,
        client_key VARCHAR(120) NOT NULL,
        client_id VARCHAR(100),
        scope VARCHAR(100) NOT NULL,
        token_prefix VARCHAR(16),
        risk VARCHAR(20) NOT NULL DEFAULT 'destructive',
        summary VARCHAR(255) NOT NULL,
        details_json TEXT,
        preview_json TEXT,
        locale VARCHAR(20),
        status VARCHAR(12) NOT NULL DEFAULT 'pending',
        result_json TEXT,
        created_at BIGINT NOT NULL,
        expires_at BIGINT NOT NULL,
        decided_at BIGINT,
        executed_at BIGINT,
        delivered_at BIGINT
      );
      CREATE INDEX IF NOT EXISTS idx_aicpa_lookup ON ai_connect_pending_actions(uid, tool, args_hash, client_key, status);
      CREATE INDEX IF NOT EXISTS idx_aicpa_uid_status ON ai_connect_pending_actions(uid, status);
      CREATE TABLE IF NOT EXISTS ai_connect_confirmation_events (
        id SERIAL PRIMARY KEY,
        action_id VARCHAR(40),
        event VARCHAR(30) NOT NULL,
        uid INTEGER,
        actor_uid INTEGER,
        tool VARCHAR(150),
        client_id VARCHAR(100),
        ip VARCHAR(64),
        created_at BIGINT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_aicce_uid ON ai_connect_confirmation_events(uid, created_at);
      CREATE TABLE IF NOT EXISTS ai_connect_autonomy_grants (
        id SERIAL PRIMARY KEY,
        uid INTEGER NOT NULL,
        tool VARCHAR(150) NOT NULL,
        client_id VARCHAR(100) NOT NULL,
        created_at BIGINT NOT NULL,
        revoked_at BIGINT
      );
      CREATE UNIQUE INDEX IF NOT EXISTS idx_aicag_active ON ai_connect_autonomy_grants(uid, tool, client_id) WHERE revoked_at IS NULL;
    SQL
    init_schema_v2
  end

  # v2 (1.3.0, CONFIRMATION-FLOW-SPEC §10–§18): additive — the 1.2.7–1.2.12 code ignores the new columns/tables.
  def self.init_schema_v2
    conn.exec(<<~SQL)
      ALTER TABLE ai_connect_pending_actions ADD COLUMN IF NOT EXISTS secret_hash CHAR(64);
      ALTER TABLE ai_connect_pending_actions ADD COLUMN IF NOT EXISTS runtime VARCHAR(32);
      ALTER TABLE ai_connect_pending_actions ADD COLUMN IF NOT EXISTS decided_via VARCHAR(32);
      ALTER TABLE ai_connect_pending_actions ADD COLUMN IF NOT EXISTS grant_id INTEGER;
      ALTER TABLE ai_connect_confirmation_events ADD COLUMN IF NOT EXISTS detail TEXT;
      CREATE INDEX IF NOT EXISTS idx_aicce_event ON ai_connect_confirmation_events(event, created_at);
      CREATE TABLE IF NOT EXISTS ai_connect_grants (
        id SERIAL PRIMARY KEY,
        uid INTEGER NOT NULL,
        client_key VARCHAR(120) NOT NULL,
        client_id VARCHAR(100) NOT NULL DEFAULT '',
        runtime VARCHAR(32),
        scope VARCHAR(170) NOT NULL,
        duration VARCHAR(16) NOT NULL,
        expires_at BIGINT,
        token_hash CHAR(64) UNIQUE,
        token_prefix VARCHAR(16),
        granted_via VARCHAR(32) NOT NULL,
        granted_by INTEGER NOT NULL DEFAULT 0,
        created_at BIGINT NOT NULL,
        revoked_at BIGINT,
        revoked_by VARCHAR(64),
        last_used_at BIGINT,
        use_count INTEGER NOT NULL DEFAULT 0,
        seen_at BIGINT,
        legacy_id INTEGER UNIQUE
      );
      CREATE INDEX IF NOT EXISTS idx_aicg_user_client ON ai_connect_grants(uid, client_key, revoked_at);
      CREATE TABLE IF NOT EXISTS ai_connect_grant_codes (
        code_hash CHAR(64) PRIMARY KEY,
        uid INTEGER NOT NULL,
        client_key VARCHAR(120) NOT NULL,
        client_id VARCHAR(100) NOT NULL,
        runtime VARCHAR(32) NOT NULL,
        scope VARCHAR(170) NOT NULL,
        duration VARCHAR(16) NOT NULL,
        code_challenge VARCHAR(128) NOT NULL,
        redirect_uri VARCHAR(500) NOT NULL,
        created_at BIGINT NOT NULL,
        expires_at BIGINT NOT NULL,
        used_at BIGINT
      );
    SQL
    AiConnect::RuntimeSignature.init_schema if defined?(AiConnect::RuntimeSignature)
    # v1 "let this client run this tool without asking me" rows (1.2.7–1.2.12) → v2 grants (tool scope, until revoked,
    # token-less, no runtime). Idempotent (legacy_id unique). The v1 table stays for a rollback to the old code.
    conn.exec(<<~SQL)
      INSERT INTO ai_connect_grants (uid, client_key, client_id, runtime, scope, duration, expires_at, granted_via,
                                     granted_by, created_at, seen_at, legacy_id)
      SELECT g.uid, 'rest:' || g.client_id, g.client_id, NULL, 'tool:' || g.tool, 'permanent', NULL, 'v1_confirm_page',
             g.uid, g.created_at, g.created_at, g.id
        FROM ai_connect_autonomy_grants g
       WHERE g.revoked_at IS NULL AND NOT EXISTS (SELECT 1 FROM ai_connect_grants n WHERE n.legacy_id = g.id)
      ON CONFLICT DO NOTHING
    SQL
  end

  def self.now
    Time.now.to_i
  end

  def self.new_id
    "conf_#{SecureRandom.hex(16)}"
  end

  def self.row(sql, params)
    r = conn.exec_params(sql, params).first
    r && decode(r)
  end

  def self.decode(r)
    r = r.dup
    %w[uid created_at expires_at decided_at executed_at delivered_at grant_id].each { |k| r[k] = r[k]&.to_i }
    r['args'] = JSON.parse(r['args_json'] || '{}')
    r['details'] = r['details_json'] ? JSON.parse(r['details_json']) : []
    r['preview'] = r['preview_json'] ? JSON.parse(r['preview_json']) : nil
    r['result'] = r['result_json'] ? JSON.parse(r['result_json']) : nil
    r
  end

  # Turns every pending action past its TTL into 'expired' and drops results older than 30 days.
  def self.sweep!
    t = now
    expired = conn.exec_params(
      "UPDATE ai_connect_pending_actions SET status='expired', decided_at=$1, secret_hash=NULL WHERE status='pending' AND expires_at <= $1 RETURNING id, uid, tool, client_id",
      [t]
    ).to_a
    expired.each { |e| add_event(e['id'], 'expired', uid: e['uid'].to_i, tool: e['tool'], client_id: e['client_id']) }
    expired.each { |e| scrub_args(e['id']) }
    conn.exec_params('DELETE FROM ai_connect_pending_actions WHERE created_at < $1', [t - RESULT_KEEP_DAYS * 86_400])
  rescue StandardError
    nil
  end

  # Daily cleanup (bridge cleanup thread): old events, used/expired grant codes, expired nonces.
  def self.cleanup!
    sweep!
    t = now
    conn.exec_params('DELETE FROM ai_connect_confirmation_events WHERE created_at < $1', [t - RESULT_KEEP_DAYS * 86_400])
    conn.exec_params('DELETE FROM ai_connect_grant_codes WHERE expires_at < $1', [t - 86_400])
    conn.exec_params('DELETE FROM ai_connect_rt_nonce WHERE expires_at <= $1', [t])
  rescue StandardError
    nil
  end

  def self.create(uid:, tool:, args:, args_hash:, client_key:, client_id:, scope:, token_prefix:, risk:, summary:,
                  details:, preview:, locale:, ttl:, runtime: nil)
    id = new_id
    t = now
    values = [id, uid, tool, args_hash, JSON.generate(args), client_key, client_id, scope, token_prefix, risk,
              summary, JSON.generate(details || []), preview.nil? ? nil : JSON.generate(preview), locale, t, t + ttl, runtime]
    conn.exec_params(<<~SQL, values)
      INSERT INTO ai_connect_pending_actions
        (id, uid, tool, args_hash, args_json, client_key, client_id, scope, token_prefix, risk, summary, details_json,
         preview_json, locale, status, created_at, expires_at, runtime)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,'pending',$15,$16,$17)
    SQL
    find(id)
  end

  def self.find(id)
    row('SELECT * FROM ai_connect_pending_actions WHERE id=$1', [id.to_s])
  end

  def self.find_pending(uid, tool, args_hash, client_key)
    row(<<~SQL, [uid, tool, args_hash, client_key, now])
      SELECT * FROM ai_connect_pending_actions
       WHERE uid=$1 AND tool=$2 AND args_hash=$3 AND client_key=$4 AND status='pending' AND expires_at > $5
       ORDER BY created_at DESC LIMIT 1
    SQL
  end

  # Executed (or failed) within `recent` seconds, or within `uncollected` seconds and never collected by the agent.
  def self.find_recent_executed(uid, tool, args_hash, client_key, recent:, uncollected:)
    t = now
    row(<<~SQL, [uid, tool, args_hash, client_key, t - recent, t - uncollected])
      SELECT * FROM ai_connect_pending_actions
       WHERE uid=$1 AND tool=$2 AND args_hash=$3 AND client_key=$4 AND status IN ('executed','failed')
         AND (executed_at >= $5 OR (executed_at >= $6 AND delivered_at IS NULL))
       ORDER BY executed_at DESC LIMIT 1
    SQL
  end

  # Single use: only one request can move a pending action to 'executing'.
  # The confirm secret is erased in the same statement (single use).
  def self.claim(id, uid, via: 'page')
    t = now
    row(<<~SQL, [id.to_s, uid, t, via])
      UPDATE ai_connect_pending_actions SET status='executing', decided_at=$3, decided_via=$4, secret_hash=NULL
       WHERE id=$1 AND uid=$2 AND status='pending' AND expires_at > $3
       RETURNING *
    SQL
  end

  def self.reject(id, uid, via: 'page')
    t = now
    r = row(<<~SQL, [id.to_s, uid, t, via])
      UPDATE ai_connect_pending_actions SET status='rejected', decided_at=$3, decided_via=$4, secret_hash=NULL
       WHERE id=$1 AND uid=$2 AND status='pending' AND expires_at > $3
       RETURNING *
    SQL
    scrub_args(id) if r
    r
  end

  # A new one-time confirm secret for a waiting action (rotates: the previous one stops working). Only its HMAC is kept.
  def self.set_secret(id, runtime)
    secret = AiConnect::ConfirmPolicy.random_token('csec_')
    conn.exec_params(
      "UPDATE ai_connect_pending_actions SET secret_hash=$2, runtime=COALESCE(runtime, $3) WHERE id=$1 AND status='pending'",
      [id.to_s, AiConnect::ConfirmPolicy.hash_secret(secret), runtime]
    )
    secret
  end

  def self.finish(id, ok, result, grant_id: nil)
    conn.exec_params(
      'UPDATE ai_connect_pending_actions SET status=$2, result_json=$3, executed_at=$4, grant_id=COALESCE($5, grant_id) WHERE id=$1',
      [id.to_s, ok ? 'executed' : 'failed', JSON.generate(redact(result)), now, grant_id]
    )
    scrub_args(id)
    find(id)
  end

  # Secret-looking argument values (passwords) are not kept once the action is decided.
  def self.scrub_args(id)
    r = conn.exec_params('SELECT args_json FROM ai_connect_pending_actions WHERE id=$1', [id.to_s]).first
    return unless r

    args = JSON.parse(r['args_json'] || '{}')
    red = redact(args)
    conn.exec_params('UPDATE ai_connect_pending_actions SET args_json=$2 WHERE id=$1', [id.to_s, JSON.generate(red)]) if red != args
  rescue StandardError
    nil
  end

  def self.mark_delivered(id)
    conn.exec_params('UPDATE ai_connect_pending_actions SET delivered_at=$2 WHERE id=$1 AND delivered_at IS NULL', [id.to_s, now])
  end

  def self.pending_for_user(uid)
    sweep!
    conn.exec_params(
      "SELECT * FROM ai_connect_pending_actions WHERE uid=$1 AND status='pending' AND expires_at > $2 ORDER BY created_at DESC LIMIT 50",
      [uid, now]
    ).map { |r| decode(r) }
  end

  def self.recent_for_user(uid, limit = 20)
    conn.exec_params(
      "SELECT * FROM ai_connect_pending_actions WHERE uid=$1 AND status <> 'pending' ORDER BY COALESCE(decided_at, created_at) DESC LIMIT $2",
      [uid, limit]
    ).map { |r| decode(r) }
  end

  # ── audit (append-only) ──
  def self.add_event(action_id, event, uid: nil, actor_uid: nil, tool: nil, client_id: nil, ip: nil, detail: nil)
    d = detail.is_a?(Hash) && !detail.empty? ? JSON.generate(detail) : nil
    conn.exec_params(
      'INSERT INTO ai_connect_confirmation_events (action_id, event, uid, actor_uid, tool, client_id, ip, created_at, detail) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)',
      [action_id, event, uid, actor_uid, tool.to_s[0, 150], client_id.to_s[0, 100], ip.to_s[0, 64], now, d]
    )
  rescue StandardError
    nil
  end

  def self.events_for_user(uid, limit = 30)
    conn.exec_params(
      'SELECT action_id, event, tool, client_id, created_at, detail FROM ai_connect_confirmation_events WHERE uid=$1 ORDER BY id DESC LIMIT $2',
      [uid, limit]
    ).to_a
  end

  # Administrators' page: the latest events of the whole site (optionally one event type).
  def self.events_all(event: nil, limit: 50)
    if event
      conn.exec_params('SELECT * FROM ai_connect_confirmation_events WHERE event=$1 ORDER BY id DESC LIMIT $2', [event, limit]).to_a
    else
      conn.exec_params('SELECT * FROM ai_connect_confirmation_events ORDER BY id DESC LIMIT $1', [limit]).to_a
    end
  end

  # ── autonomy grants ──
  def self.autonomy?(uid, tool, client_id)
    return false if client_id.to_s.empty?

    conn.exec_params(
      'SELECT 1 FROM ai_connect_autonomy_grants WHERE uid=$1 AND tool=$2 AND client_id=$3 AND revoked_at IS NULL',
      [uid, tool, client_id]
    ).any?
  end

  def self.grant_autonomy(uid, tool, client_id)
    return false if client_id.to_s.empty?

    conn.exec_params(
      'INSERT INTO ai_connect_autonomy_grants (uid, tool, client_id, created_at) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING',
      [uid, tool, client_id, now]
    )
    true
  end

  def self.revoke_autonomy(uid, grant_id)
    conn.exec_params(
      'UPDATE ai_connect_autonomy_grants SET revoked_at=$3 WHERE id=$1 AND uid=$2 AND revoked_at IS NULL RETURNING tool, client_id',
      [grant_id.to_i, uid, now]
    ).first
  end

  def self.autonomy_for_user(uid)
    conn.exec_params(
      'SELECT id, tool, client_id, created_at FROM ai_connect_autonomy_grants WHERE uid=$1 AND revoked_at IS NULL ORDER BY id DESC',
      [uid]
    ).to_a
  end

  # ── v2 standing grants (1.3.0) ──
  GRANT_INT_COLS = %w[id uid expires_at granted_by created_at revoked_at last_used_at use_count seen_at legacy_id].freeze

  def self.grant_row(r)
    return nil unless r

    r = r.dup
    GRANT_INT_COLS.each { |k| r[k] = r[k]&.to_i }
    r
  end

  def self.create_grant(uid:, client_key:, client_id:, runtime:, scope_key:, duration:, expires_at:, token_hash:,
                        token_prefix:, granted_via:, granted_by:)
    grant_row(conn.exec_params(<<~SQL, [uid, client_key, client_id.to_s[0, 100], runtime, scope_key, duration, expires_at, token_hash, token_prefix, granted_via, granted_by, now]).first)
      INSERT INTO ai_connect_grants (uid, client_key, client_id, runtime, scope, duration, expires_at, token_hash,
                                     token_prefix, granted_via, granted_by, created_at)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING *
    SQL
  end

  def self.get_grant(id)
    grant_row(conn.exec_params('SELECT * FROM ai_connect_grants WHERE id=$1', [id.to_i]).first)
  end

  def self.grant_by_token_hash(hash)
    grant_row(conn.exec_params('SELECT * FROM ai_connect_grants WHERE token_hash=$1', [hash.to_s]).first)
  end

  def self.tokenless_grants(uid, client_key)
    conn.exec_params(
      'SELECT * FROM ai_connect_grants WHERE uid=$1 AND client_key=$2 AND token_hash IS NULL AND revoked_at IS NULL ORDER BY id ASC',
      [uid, client_key]
    ).map { |r| grant_row(r) }
  end

  # The member's grants that are not revoked and not expired.
  def self.list_grants(uid)
    t = now
    conn.exec_params('SELECT * FROM ai_connect_grants WHERE uid=$1 AND revoked_at IS NULL ORDER BY created_at DESC, id DESC', [uid])
        .map { |r| grant_row(r) }.reject { |g| g['expires_at'] && g['expires_at'] <= t }
  end

  # Administrators' page: every grant in force on the site.
  def self.all_grants(limit = 200)
    t = now
    conn.exec_params('SELECT * FROM ai_connect_grants WHERE revoked_at IS NULL ORDER BY created_at DESC, id DESC LIMIT $1', [limit])
        .map { |r| grant_row(r) }.reject { |g| g['expires_at'] && g['expires_at'] <= t }
  end

  def self.revoked_grants(uid, limit = 15)
    conn.exec_params('SELECT * FROM ai_connect_grants WHERE uid=$1 AND revoked_at IS NOT NULL ORDER BY revoked_at DESC LIMIT $2', [uid, limit])
        .map { |r| grant_row(r) }
  end

  def self.touch_grant(id)
    conn.exec_params('UPDATE ai_connect_grants SET last_used_at=$2, use_count=use_count+1 WHERE id=$1', [id.to_i, now])
  end

  def self.unseen_grants(uid)
    conn.exec_params('SELECT COUNT(*) AS n FROM ai_connect_grants WHERE uid=$1 AND seen_at IS NULL AND revoked_at IS NULL', [uid])
        .first['n'].to_i
  end

  def self.mark_grants_seen(uid)
    conn.exec_params('UPDATE ai_connect_grants SET seen_at=$2 WHERE uid=$1 AND seen_at IS NULL', [uid, now])
  end

  # Revoke; uid = the member (must own it) or nil for an administrator / the runtime. Returns the grant or nil.
  def self.revoke_grant(id, uid, by:)
    g = get_grant(id)
    return nil if g.nil? || (!uid.nil? && g['uid'] != uid.to_i)

    r = conn.exec_params('UPDATE ai_connect_grants SET revoked_at=$2, revoked_by=$3 WHERE id=$1 AND revoked_at IS NULL RETURNING id',
                         [g['id'], now, by.to_s[0, 64]])
    return nil if r.ntuples.zero?

    # a migrated v1 row is closed too, so a rollback to 1.2.x does not bring it back
    conn.exec_params('UPDATE ai_connect_autonomy_grants SET revoked_at=$2 WHERE id=$1 AND revoked_at IS NULL', [g['legacy_id'], now]) if g['legacy_id']
    g
  end

  # Administrators' page: every waiting request of the site.
  def self.pending_all(limit = 100)
    sweep!
    conn.exec_params("SELECT * FROM ai_connect_pending_actions WHERE status='pending' AND expires_at > $1 ORDER BY created_at DESC LIMIT $2",
                     [now, limit]).map { |r| decode(r) }
  end

  def self.count_pending(uid)
    conn.exec_params("SELECT COUNT(*) AS n FROM ai_connect_pending_actions WHERE uid=$1 AND status='pending' AND expires_at > $2",
                     [uid, now]).first['n'].to_i
  end

  # ── grant request codes (one-time, 5 min, PKCE S256) ──
  def self.save_grant_code(code_hash:, uid:, client_key:, client_id:, runtime:, scope_key:, duration:, code_challenge:, redirect_uri:, ttl: 300)
    t = now
    conn.exec_params(<<~SQL, [code_hash, uid, client_key, client_id, runtime, scope_key, duration, code_challenge, redirect_uri, t, t + ttl])
      INSERT INTO ai_connect_grant_codes (code_hash, uid, client_key, client_id, runtime, scope, duration, code_challenge,
                                          redirect_uri, created_at, expires_at)
      VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
    SQL
  end

  # Atomically use a grant code (single use). → the row, or nil.
  def self.claim_grant_code(code_hash)
    t = now
    r = conn.exec_params('UPDATE ai_connect_grant_codes SET used_at=$2 WHERE code_hash=$1 AND used_at IS NULL AND expires_at > $2 RETURNING *',
                         [code_hash, t]).first
    r && r.merge('uid' => r['uid'].to_i)
  end

  # OAuth clients the member is connected with (a live, not revoked token).
  def self.connections_of(uid)
    conn.exec_params('SELECT DISTINCT client_id FROM ai_tokens WHERE uid=$1 AND revoked=FALSE AND expires_at > $2', [uid, now])
        .map { |r| r['client_id'].to_s }.reject(&:empty?)
  end

  def self.redact(value)
    case value
    when Hash
      value.each_with_object({}) { |(k, v), h| h[k] = k.to_s.match?(SECRET_KEY_RE) ? '[redacted]' : redact(v) }
    when Array then value.map { |v| redact(v) }
    else value
    end
  end
end
