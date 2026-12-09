# frozen_string_literal: true

require 'json'
require 'openssl'
require 'securerandom'
require 'base64'
require 'digest'

# ConfirmPolicy — user confirmation v2 (1.3.0): settings, scopes, durations, coverage, secrets.
# CONFIRMATION-FLOW-SPEC §10–§18; same contract as XenForo 1.2.93, WordPress 1.3.0, Drupal 1.13.0, Moodle 2.3.0,
# PrestaShop 1.4.0, Ghost 1.4.0 and NodeBB 1.0.30.
#
# Settings are Discourse site settings (Admin › Settings › Plugins, filter "ai_connect"); Discourse records every
# change in its staff action log. The bridge reads them through AiConnect::SiteContext (the Discourse plugin's
# internal endpoint, shared secret), so the kill switch and the other switches act on the next call.
module AiConnect
  module ConfirmPolicy
    SCOPES = %w[tool category].freeze
    DURATIONS = %w[once 1h today conversation permanent].freeze
    PAGE_DURATIONS = %w[once 1h today permanent].freeze
    RISKS = %w[destructive financial].freeze

    # Signed runtimes this core knows. `clients` = the runtime's own OAuth client ids (grant-request redirect).
    RUNTIMES = {
      'goldnat' => { label: 'goldnat (goldnat.ai)', clients: %w[goldnat webmcp-master].freeze }.freeze
    }.freeze

    DEFAULT_SETTINGS = {
      'grants_enabled' => true,
      'kill_switch' => false,
      'category_enabled' => true,
      'permanent_enabled' => true,
      'never_tools' => [],
      'trusted_runtimes' => ['goldnat']
    }.freeze

    TOOL_RE = /\A[a-z0-9_-]+\.[A-Za-z0-9_]+\z/.freeze
    NEVER_RE = /\A[a-z0-9_-]+\.([A-Za-z0-9_]+|\*)\z/.freeze

    module_function

    def list(value)
      arr = value.is_a?(Array) ? value : value.to_s.split(/[\n,|]+/)
      arr.map { |v| v.to_s.strip }.reject(&:empty?)
    end

    def bool(value, default)
      return default if value.nil?
      return value if value == true || value == false

      !%w[0 false off no f].include?(value.to_s.strip.downcase)
    end

    def normalise_settings(raw)
      s = DEFAULT_SETTINGS.merge((raw || {}).transform_keys(&:to_s))
      {
        'grants_enabled' => bool(s['grants_enabled'], true),
        'kill_switch' => bool(s['kill_switch'], false),
        'category_enabled' => bool(s['category_enabled'], true),
        'permanent_enabled' => bool(s['permanent_enabled'], true),
        'never_tools' => list(s['never_tools']).select { |v| v.match?(NEVER_RE) }.uniq,
        # only runtimes this core knows; an empty list = trust nobody (link flow only)
        'trusted_runtimes' => list(s['trusted_runtimes']).map(&:downcase).select { |v| RUNTIMES.key?(v) }.uniq
      }
    end

    # Settings in force: the site settings + the old environment switch (AI_CONNECT_CONFIRMATION_AUTONOMY=0 = kill switch).
    def settings
      s = AiConnect::SiteContext.settings
      s = s.merge('kill_switch' => true) unless autonomy_env_allowed?
      s
    end

    def autonomy_env_allowed?
      v = ENV.fetch('AI_CONNECT_CONFIRMATION_AUTONOMY', '1').to_s.strip.downcase
      !%w[0 false off no].include?(v)
    end

    def grants_on?(set = settings)
      set['grants_enabled'] && !set['kill_switch']
    end

    # ── secrets: random values, only an HMAC is stored ──
    def hmac_key
      return @hmac_key if @hmac_key

      env = ENV['AI_CONNECT_CONFIRM_KEY'].to_s
      return (@hmac_key = env) if env.bytesize >= 32

      conn = DB.conn
      fresh = Base64.strict_encode64(SecureRandom.random_bytes(32))
      # first writer wins across processes; everyone then reads the same value
      conn.exec_params('INSERT INTO ai_connect_meta (key_name, value, updated_at) VALUES ($1,$2,$3) ON CONFLICT (key_name) DO NOTHING',
                       ['confirm_hmac_key', fresh, Time.now.to_i])
      stored = conn.exec_params('SELECT value FROM ai_connect_meta WHERE key_name=$1', ['confirm_hmac_key']).first
      @hmac_key = Base64.strict_decode64(stored['value'])
    end

    def reset_cache!
      @hmac_key = nil
    end

    def hash_secret(value)
      OpenSSL::HMAC.hexdigest('SHA256', hmac_key, "servio-secret:#{value}")
    end

    def random_token(prefix)
      "#{prefix}#{Base64.urlsafe_encode64(SecureRandom.random_bytes(32), padding: false)}"
    end

    def sha256_hex(str)
      Digest::SHA256.hexdigest(str.to_s)
    end

    def same_hash?(a, b)
      return false if a.nil? || b.nil? || a.to_s.empty? || a.bytesize != b.bytesize

      OpenSSL.fixed_length_secure_compare(a.to_s, b.to_s)
    end

    # ── coverage ──
    def on_never_list?(tool, set)
      mod = tool.to_s.split('.').first
      set['never_tools'].include?(tool.to_s) || set['never_tools'].include?("#{mod}.*")
    end

    def scope_key(scope, tool)
      scope == 'category' ? 'category:destructive' : "tool:#{tool}"
    end

    # Does a grant row cover this tool? → 'yes' | 'not_covering' | 'off'
    def covers(grant, tool, risk, set)
      return 'not_covering' if on_never_list?(tool, set)

      scope = grant['scope'].to_s
      return 'yes' if scope == "tool:#{tool}"

      if scope == 'category:destructive'
        return 'not_covering' unless risk.to_s == 'destructive' # never a financial tool
        return set['category_enabled'] ? 'yes' : 'off'
      end
      'not_covering'
    end

    # Why a new grant may not be created (nil = allowed).
    def grant_refusal(set:, may_grant:, scope:, duration:, risk:, tool:)
      return 'bad_remember' if !SCOPES.include?(scope) || !DURATIONS.include?(duration) || duration == 'once'
      return 'killed' if set['kill_switch']
      return 'grants_disabled' unless set['grants_enabled']
      return 'no_permission' unless may_grant
      return 'never_list' if tool && on_never_list?(tool, set)
      return 'financial_per_tool_only' if scope == 'category' && risk.to_s == 'financial'
      return 'category_off' if scope == 'category' && !set['category_enabled']
      return 'permanent_off' if duration == 'permanent' && !set['permanent_enabled']

      nil
    end

    # Status of an existing grant at use time (nil = usable as far as time + switches go).
    def grant_state(grant, set, now = Time.now.to_i)
      return 'revoked' if grant['revoked_at']
      return 'expired' if grant['expires_at'] && grant['expires_at'].to_i <= now
      return 'off' if set['kill_switch'] || !set['grants_enabled']
      return 'off' if grant['expires_at'].nil? && !set['permanent_enabled']

      nil
    end

    # Parse `X-Servio-Remember: scope=tool|category; duration=…` → {scope:, duration:} | {error:} | nil
    def parse_remember(header)
      return nil if header.nil? || header.to_s.strip.empty?

      out = {}
      header.to_s.split(';').each do |part|
        k, v = part.split('=', 2).map { |x| x.to_s.strip.downcase }
        out[k] = v unless k.to_s.empty?
      end
      out['scope'] = 'category' if out['scope'] == 'group' || out['scope'] == 'category:destructive'
      return { error: 'bad_remember' } unless SCOPES.include?(out['scope']) && DURATIONS.include?(out['duration'])

      { scope: out['scope'], duration: out['duration'] }
    end

    # Expiry (epoch s) of a new grant; nil = until revoked. "today" = 23:59:59 in the member's Discourse time zone.
    def expiry_for(duration, uid, now = Time.now.to_i)
      case duration
      when '1h' then now + 3600
      when 'today' then AiConnect::SiteContext.end_of_today(uid, now)
      when 'conversation' then now + 86_400
      when 'permanent' then nil
      else now
      end
    end

    # May this Discourse user give standing grants? (default: administrators only — site setting
    # ai_connect_grant_groups). Checked when a grant is created AND every time one is used. Fail closed.
    def user_may_grant?(uid)
      return false unless uid.to_i.positive?
      return false if DB.user_blocked?(uid.to_i)

      AiConnect::SiteContext.may_grant?(uid.to_i)
    rescue StandardError
      false
    end

    def runtime_label(runtime)
      r = RUNTIMES[runtime.to_s]
      r ? r[:label] : nil
    end
  end
end
