# frozen_string_literal: true

require 'net/http'
require 'json'
require 'uri'
require 'digest'
require_relative '../services/db'

# LicenseClient — resolves the Pro edition from a verified license key.
#
# Validates a key against the Servio license server and caches the verdict in
# ai_connect_meta. 1.2.12 licence hardening (audit findings #3/#5/#7, design
# 01M8YEJM9XCK8MD7739DT4R974 — same rules as Moodle core 2.2.15 and NodeBB 1.0.28):
#   - Pro only for a server answer valid|valid_no_updates for THIS product (plugin_slug).
#   - The cached verdict belongs to sha256(key); a verdict of another key is ignored.
#   - A definitive "no" (invalid_key, expired, other product, ...) ends any grace.
#   - Server unreachable (network error, non-2xx, empty or non-JSON body) -> Pro only when the
#     same key was validated for this product within the grace window (<= 72 h; env
#     AICONNECT_LICENSE_GRACE_HOURS can lower it, 0 = off, never raise). Retry after 1 h.
#   - The old blind 'error_cached' verdict is no longer honoured.
#   - AICONNECT_EDITION=pro counts only together with AICONNECT_TEST_SERVER=1 (process env only).
module AiConnect
  class LicenseClient
    API_URL        = 'https://goldnat.ai/api/licenses/public/validate'
    EXPECTED_SLUG  = 'discourse-moderator-ai-connect' # 1.2.7: the paid product (licence prefix DIS), not the free core
    CACHE_KEY      = 'license_status'
    CACHE_TTL_MS   = 24 * 60 * 60 * 1000
    RETRY_AFTER_FAILURE_MS = 60 * 60 * 1000
    GRACE_MAX_HOURS = 72
    VALID_STATUSES = %w[valid valid_no_updates].freeze
    UNREACHABLE    = 'unreachable'

    # A definitive server answer grants Pro only for a valid licence of THIS product.
    def self.grants_pro(data)
      return false unless data.is_a?(Hash)

      VALID_STATUSES.include?(data['status']) && data['plugin_slug'] == EXPECTED_SLUG
    end

    # Test servers only: AICONNECT_EDITION=pro counts only with the marker AICONNECT_TEST_SERVER=1.
    def self.test_server_override?
      ENV['AICONNECT_TEST_SERVER'] == '1' && ENV['AICONNECT_EDITION'].to_s.downcase == 'pro'
    end

    def self.grace_ms
      raw = ENV['AICONNECT_LICENSE_GRACE_HOURS']
      hours = raw.nil? || raw.strip.empty? ? GRACE_MAX_HOURS : Integer(raw.strip, exception: false)
      hours = GRACE_MAX_HOURS if hours.nil?
      hours.clamp(0, GRACE_MAX_HOURS) * 3600 * 1000
    end

    # Only a key that was validated for this product before, within the grace window, survives an outage.
    def self.in_grace?(verdict)
      at = verdict.is_a?(Hash) ? verdict['last_valid_at'].to_i : 0
      grace = grace_ms
      return false if grace.zero? || at <= 0 || verdict['last_valid_slug'] != EXPECTED_SLUG

      (now_ms - at) <= grace
    end

    def self.key_hash(key)
      Digest::SHA256.hexdigest(key.to_s)
    end

    def self.license_key
      (ENV['AICONNECT_LICENSE_KEY'] || '').strip
    end

    def self.resolve_edition
      return 'pro' if test_server_override?

      key = license_key
      return 'free' if key.empty?

      hash = key_hash(key)
      cached = read_cache
      cached = nil if cached && cached['key_hash'] != hash # a verdict belongs to the key it was given for
      if cached && cached['checked_at']
        age = now_ms - cached['checked_at'].to_i
        if cached['status'] == UNREACHABLE
          return(in_grace?(cached) ? 'pro' : 'free') if age < RETRY_AFTER_FAILURE_MS
        elsif age < CACHE_TTL_MS
          return grants_pro(cached) ? 'pro' : 'free'
        end
      end

      resp = call_server(key)
      if resp.nil?
        verdict = {
          'status' => UNREACHABLE,
          'key_hash' => hash,
          'last_valid_at' => cached ? cached['last_valid_at'] : nil,
          'last_valid_slug' => cached ? cached['last_valid_slug'] : nil
        }
        write_cache(verdict)
        return in_grace?(verdict) ? 'pro' : 'free'
      end

      verdict = resp.merge('key_hash' => hash)
      if grants_pro(resp)
        verdict['last_valid_at'] = now_ms
        verdict['last_valid_slug'] = EXPECTED_SLUG
      else
        verdict['last_valid_at'] = nil # a definitive "no" ends any grace
        verdict['last_valid_slug'] = nil
      end
      write_cache(verdict)
      grants_pro(resp) ? 'pro' : 'free'
    end

    # Delay until the next licence re-check: 1 h after an outage verdict, otherwise 24 h.
    def self.next_check_delay_ms
      c = read_cache
      c && c['status'] == UNREACHABLE ? RETRY_AFTER_FAILURE_MS : CACHE_TTL_MS
    end

    def self.read_cache
      row = DB.conn.exec_params('SELECT value FROM ai_connect_meta WHERE key_name=$1', [CACHE_KEY]).first
      row && row['value'] ? JSON.parse(row['value']) : nil
    rescue StandardError
      nil
    end

    def self.write_cache(status)
      payload = JSON.generate(status.merge('checked_at' => now_ms))
      DB.conn.exec_params(
        'INSERT INTO ai_connect_meta (key_name, value, updated_at) VALUES ($1,$2,$3) ' \
        'ON CONFLICT (key_name) DO UPDATE SET value=EXCLUDED.value, updated_at=EXCLUDED.updated_at',
        [CACHE_KEY, payload, now_ms]
      )
    rescue StandardError
      nil
    end

    # nil = unreachable (network error, non-2xx, empty or non-JSON body, not a JSON object).
    def self.call_server(key)
      url = ENV.fetch('AICONNECT_LICENSE_URL', API_URL)
      uri = URI.parse(url)
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = (uri.scheme == 'https')
      http.open_timeout = 10
      http.read_timeout = 10

      req = Net::HTTP::Post.new(uri.request_uri, 'Content-Type' => 'application/json')
      req.body = JSON.generate(
        license_key: key,
        domain: current_domain,
        addon_version: (defined?(DiscourseAiConnect::PLUGIN_VERSION) ? DiscourseAiConnect::PLUGIN_VERSION : '1.2.12')
      )

      res = http.request(req)
      return nil unless res.is_a?(Net::HTTPSuccess)

      body = res.body.to_s
      return nil if body.strip.empty?

      data = JSON.parse(body)
      data.is_a?(Hash) ? data : nil
    rescue StandardError
      nil
    end

    def self.current_domain
      base = ENV.fetch('DISCOURSE_AI_CONNECT_URL', '')
      URI.parse(base).host&.downcase || 'localhost'
    rescue StandardError
      'localhost'
    end

    def self.now_ms
      (Time.now.to_f * 1000).to_i
    end
  end
end
