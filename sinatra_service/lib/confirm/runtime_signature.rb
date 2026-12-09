# frozen_string_literal: true

require 'json'
require 'openssl'
require 'base64'
require 'digest'
require 'net/http'
require 'uri'
require 'time'

# Signed runtime (servio-runtime-v1, CONFIRMATION-FLOW-SPEC §18) — 1.3.0.
# A trusted runtime (goldnat) is recognised ONLY by a valid Ed25519 signature over the request — never by an
# OAuth client id (members connect goldnat with the token of the site's own token page, client "ai-agent-default").
#
# Canonical string (exactly as agreed with goldnat-main, agent-mail 01M9AV65ZV0KF37ZV13V3KZV3X):
#   "servio-runtime-v1\n" METHOD "\n" host "\n" path?query "\n" ts "\n" nonce "\n" sha256_hex(body) "\n" sha256_hex(Authorization)
#
# host: the Host header the bridge receives, OR host[:port] of DISCOURSE_AI_CONNECT_URL (the public base). The
#       Apache in front of the bridge does not preserve Host (it sends 127.0.0.1:3086), so the public host is the one
#       a runtime signs.
# path: the request URI as the bridge receives it, OR the base folder of DISCOURSE_AI_CONNECT_URL (a subfolder install
#       such as /discourse) + that URI, because the proxy strips the folder. Sign the URL you call:
#       https://forum.example/discourse/api/ai-connect/v1/tools/discourse.deletePost → /discourse/api/ai-connect/v1/tools/…
# body: the raw request bytes ("" for GET). Authorization: the header value exactly as sent.
#
# Keys: the goldnat key is pinned below and refreshed from the CONSTANT url RUNTIME_KEYS_URL (https, no redirect —
# Net::HTTP never follows one —, 10 s timeouts, 64 KiB cap, cached 24 h in ai_connect_meta, an unknown kid looks again
# at most every 10 min; any failure keeps the pinned key). The URL is a constant, never request data (SEC-16/16b).
# Test keys come ONLY from a file written on the command line by `bin/runtime-test-key` (kid "test-…", valid ≤ 1 h,
# not group/world-writable). No setting and no request can add a key.
# Nonces: table ai_connect_rt_nonce (only a hash, primary key) in the bridge's PostgreSQL database — an INSERT that hits
# the key is a replay, so the check holds across bridge processes and restarts.
module AiConnect
  module RuntimeSignature
    VERSION = 'servio-runtime-v1'
    MAX_SKEW = 300
    NONCE_TTL = 600
    RUNTIME_KEYS_URL = 'https://goldnat.ai/api/servio/runtime-keys.json'
    KEYS_MAX_BYTES = 64 * 1024
    KEYS_CACHE_SECONDS = 24 * 3600
    MISS_RETRY_SECONDS = 600
    SPKI_ED25519_PREFIX = ['302a300506032b6570032100'].pack('H*').freeze

    PINNED = {
      'goldnat' => [{ 'kid' => 'd441e5ef4fe2046d', 'x' => '-kFdPokO4pJA3BwzOGJvNboV7XJMZHbi5_vCEg6PJ4Q' }.freeze].freeze
    }.freeze

    NONCE_RE = /\A[A-Za-z0-9_-]{16,64}\z/.freeze
    B64URL_RE = /\A[A-Za-z0-9_-]+\z/.freeze
    TEST_KID_RE = /\Atest-[A-Za-z0-9_-]{4,40}\z/.freeze

    class << self
      attr_accessor :fetch_impl # tests: -> { [ {kid, x}, ... ] }
    end

    module_function

    def init_schema
      DB.conn.exec(<<~SQL)
        CREATE TABLE IF NOT EXISTS ai_connect_rt_nonce (
          nonce_hash CHAR(64) PRIMARY KEY,
          expires_at BIGINT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_aicrtn_expires ON ai_connect_rt_nonce(expires_at);
      SQL
    end

    def b64url_decode(s)
      str = s.to_s
      Base64.urlsafe_decode64(str + ('=' * ((4 - (str.length % 4)) % 4)))
    rescue ArgumentError
      nil
    end

    def kid_of(x)
      Digest::SHA256.hexdigest(x.to_s)[0, 16]
    end

    def public_key(x)
      raw = b64url_decode(x)
      return nil unless raw && raw.bytesize == 32

      OpenSSL::PKey.read(SPKI_ED25519_PREFIX + raw)
    rescue OpenSSL::PKey::PKeyError
      nil
    end

    def valid_key_entry?(k)
      return false unless k.is_a?(Hash) && k['x'].is_a?(String) && k['x'].match?(B64URL_RE)
      return false unless b64url_decode(k['x'])&.bytesize == 32
      return false if k['alg'] && !%w[Ed25519 EdDSA].include?(k['alg'])
      return false if k['crv'] && k['crv'] != 'Ed25519'

      k['kid'].is_a?(String) && k['kid'] == kid_of(k['x'])
    end

    # ── nonce store ──
    # Record a nonce; false = seen within NONCE_TTL (replay). Atomic through the primary key.
    def use_nonce(hash, now = Time.now.to_i)
      c = DB.conn
      c.exec_params('DELETE FROM ai_connect_rt_nonce WHERE nonce_hash=$1 AND expires_at <= $2', [hash, now])
      r = c.exec_params('INSERT INTO ai_connect_rt_nonce (nonce_hash, expires_at) VALUES ($1,$2) ON CONFLICT DO NOTHING RETURNING nonce_hash',
                        [hash, now + NONCE_TTL])
      c.exec_params('DELETE FROM ai_connect_rt_nonce WHERE expires_at <= $1', [now]) if rand < 0.02
      r.ntuples == 1
    end

    # ── test keys (CLI-written file only) ──
    def test_keys_file
      ENV['AI_CONNECT_RUNTIME_TEST_KEYS'].to_s.empty? ? File.expand_path('../../data/runtime-test-keys.json', __dir__) : ENV['AI_CONNECT_RUNTIME_TEST_KEYS']
    end

    def load_test_keys(now = Time.now.to_i)
      file = test_keys_file
      st = File.stat(file)
      return [] unless st.file?
      return [] if (st.mode & 0o022) != 0 # group/world-writable → ignored

      doc = JSON.parse(File.read(file))
      Array(doc.is_a?(Hash) ? doc['keys'] : nil).filter_map do |k|
        next unless k.is_a?(Hash) && k['kid'].to_s.match?(TEST_KID_RE)
        next unless b64url_decode(k['x'])&.bytesize == 32

        created = Time.iso8601(k['created_at'].to_s).to_i
        expires = Time.iso8601(k['expires_at'].to_s).to_i
        next if expires - created > 3600 || expires <= now || created > now + 60

        { 'runtime' => (k['runtime'] || 'goldnat').to_s, 'kid' => k['kid'], 'x' => k['x'] }
      rescue ArgumentError
        nil
      end
    rescue Errno::ENOENT, JSON::ParserError, SystemCallError
      []
    end

    # ── published keys (refresh from the constant URL) ──
    def fetch_published_keys
      return RuntimeSignature.fetch_impl.call if RuntimeSignature.fetch_impl

      uri = URI(RUNTIME_KEYS_URL)
      body = +''
      Net::HTTP.start(uri.host, uri.port, use_ssl: true, open_timeout: 10, read_timeout: 10, ssl_timeout: 10) do |http|
        req = Net::HTTP::Get.new(uri)
        req['Accept'] = 'application/json'
        http.request(req) do |res|
          raise "runtime keys: HTTP #{res.code}" unless res.code.to_i == 200 # a redirect is never followed

          res.read_body do |chunk|
            body << chunk
            raise 'runtime keys: too large' if body.bytesize > KEYS_MAX_BYTES
          end
        end
      end
      doc = JSON.parse(body)
      Array(doc.is_a?(Hash) ? doc['keys'] : nil).select { |k| valid_key_entry?(k) }.map { |k| { 'kid' => k['kid'], 'x' => k['x'] } }
    end

    def meta_get(key)
      row = DB.conn.exec_params('SELECT value FROM ai_connect_meta WHERE key_name=$1', [key]).first
      row && row['value']
    rescue StandardError
      nil
    end

    def meta_set(key, value)
      DB.conn.exec_params(
        'INSERT INTO ai_connect_meta (key_name, value, updated_at) VALUES ($1,$2,$3) ' \
        'ON CONFLICT (key_name) DO UPDATE SET value=EXCLUDED.value, updated_at=EXCLUDED.updated_at',
        [key, value.to_s, Time.now.to_i]
      )
    rescue StandardError
      nil
    end

    def cached_keys(runtime)
      raw = meta_get("rt_keys_#{runtime}")
      raw ? JSON.parse(raw) : nil
    rescue JSON::ParserError
      nil
    end

    REFRESH_MUTEX = Mutex.new

    # Refresh the published keys of a runtime (failures keep whatever we had).
    def refresh(runtime, reason)
      return nil unless runtime == 'goldnat'
      return cached_keys(runtime) unless REFRESH_MUTEX.try_lock

      begin
        now = Time.now.to_i
        keys = fetch_published_keys
        doc = { 'fetched_at' => now, 'keys' => keys }
        meta_set("rt_keys_#{runtime}", JSON.generate(doc))
        doc
      rescue StandardError => e
        warn_log("runtime keys refresh failed (#{reason}): #{e.class}; pinned keys kept")
        prev = cached_keys(runtime) || { 'keys' => [] }
        prev['failed_at'] = now
        prev['fetched_at'] ||= 0
        meta_set("rt_keys_#{runtime}", JSON.generate(prev))
        prev
      ensure
        REFRESH_MUTEX.unlock
      end
    end

    def keys_for(runtime, want_kid)
      now = Time.now.to_i
      keys = (PINNED[runtime] || []).map { |k| k.merge('source' => 'pinned') }
      doc = cached_keys(runtime)
      age = doc ? now - doc['fetched_at'].to_i : Float::INFINITY
      if age > KEYS_CACHE_SECONDS && (doc.nil? || doc['failed_at'].nil? || now - doc['failed_at'].to_i > MISS_RETRY_SECONDS)
        # stale cache: refresh in the background, never block a call on it
        Thread.new { refresh(runtime, 'stale') } unless ENV['RACK_ENV'] == 'test' && RuntimeSignature.fetch_impl.nil?
      end
      add = lambda do |list, src|
        Array(list).each { |k| keys << k.merge('source' => src) unless keys.any? { |p| p['kid'] == k['kid'] } }
      end
      add.call(doc && doc['keys'], 'published')
      load_test_keys(now).each { |k| keys << { 'kid' => k['kid'], 'x' => k['x'], 'source' => 'test' } if k['runtime'] == runtime }
      if want_kid && !want_kid.to_s.empty? && keys.none? { |k| k['kid'] == want_kid } && !want_kid.to_s.start_with?('test-')
        last_miss = meta_get("rt_keys_#{runtime}_miss").to_i
        if now - last_miss > MISS_RETRY_SECONDS
          meta_set("rt_keys_#{runtime}_miss", now)
          fresh = refresh(runtime, 'unknown_kid')
          add.call(fresh && fresh['keys'], 'published')
        end
      end
      keys
    end

    # ── canonical parts ──
    def public_parts
      base = ENV.fetch('DISCOURSE_AI_CONNECT_URL', '').to_s
      u = URI.parse(base)
      host = u.host ? u.host.downcase : ''
      host = "#{host}:#{u.port}" if !host.empty? && u.port && u.port != u.default_port
      { host: host, folder: u.path.to_s.sub(%r{/+\z}, '') }
    rescue URI::InvalidURIError
      { host: '', folder: '' }
    end

    def host_candidates(host_header)
      out = []
      h = host_header.to_s.strip.downcase
      out << h unless h.empty?
      p = public_parts[:host]
      out << p if !p.empty? && !out.include?(p)
      out
    end

    def path_candidates(uri)
      u = uri.to_s.empty? ? '/' : uri.to_s
      out = [u]
      folder = public_parts[:folder]
      out << "#{folder}#{u}" if !folder.empty? && !u.start_with?("#{folder}/") && u != folder
      out
    end

    # The path with token-like query values hidden (for the refusal log).
    def safe_path(path)
      path.to_s.gsub(/([?&](?:[^=&]*(?:code|token|secret|grant|sig|nonce)[^=&]*)=)[^&]*/i, '\1…')[0, 300]
    end

    def canonical(method:, host:, path:, ts:, nonce:, body:, authorization:)
      [VERSION, method.to_s.upcase, host, path, ts.to_s, nonce,
       Digest::SHA256.hexdigest(body.to_s.b), Digest::SHA256.hexdigest(authorization.to_s)].join("\n")
    end

    # The request URI as received (raw request-target when the server gives it).
    def request_uri(env)
      raw = env['REQUEST_URI'].to_s
      return raw unless raw.empty? || raw.start_with?('http')

      path = "#{env['SCRIPT_NAME']}#{env['PATH_INFO']}"
      q = env['QUERY_STRING'].to_s
      q.empty? ? path : "#{path}?#{q}"
    end

    # ── refusal log (rate limited, never a secret) ──
    LOG_MUTEX = Mutex.new
    @log_window = { at: 0, n: 0 }

    def log_refusal(env, reason, info = {})
      allowed = LOG_MUTEX.synchronize do
        now = Time.now.to_i
        @log_window = { at: now, n: 0 } if now != @log_window[:at]
        @log_window[:n] += 1
        @log_window[:n] <= 5
      end
      return unless allowed

      detail = {
        reason: reason,
        runtime: env['HTTP_X_SERVIO_RUNTIME'].to_s[0, 32],
        kid: env['HTTP_X_SERVIO_RUNTIME_KID'].to_s[0, 40],
        method: env['REQUEST_METHOD'],
        hosts: info[:hosts],
        paths: (info[:paths] || [request_uri(env)]).map { |p| safe_path(p) },
        body_length: info[:body_length],
        skew: info[:skew]
      }.compact
      ConfirmationStore.add_event(nil, 'signature_refused', uid: env['ai_connect.uid'], client_id: env['ai_connect.client_id'],
                                                            ip: env['ai_connect.ip'], detail: detail)
      warn_log("runtime signature refused (#{reason}); call handled as unsigned")
    rescue StandardError
      nil
    end

    def warn_log(msg)
      defined?(DiscourseAiConnect::LOGGER) ? DiscourseAiConnect::LOGGER.info(msg) : nil
    end

    # Verify the runtime signature of a request (memoised per request).
    # → { signed: true|false, runtime:, kid:, reason:, test: }
    def verify(env, body)
      env['ai_connect.runtime_sig'] ||= verify!(env, body)
    end

    def verify!(env, body)
      sig = env['HTTP_X_SERVIO_RUNTIME_SIG'].to_s.strip
      return { signed: false, reason: 'absent' } if sig.empty?

      runtime = env['HTTP_X_SERVIO_RUNTIME'].to_s.strip.downcase
      kid = env['HTTP_X_SERVIO_RUNTIME_KID'].to_s.strip
      ts_raw = env['HTTP_X_SERVIO_RUNTIME_TS'].to_s.strip
      nonce = env['HTTP_X_SERVIO_RUNTIME_NONCE'].to_s.strip
      fail_with = lambda do |reason, info = {}|
        log_refusal(env, reason, info)
        { signed: false, reason: reason }
      end

      settings = AiConnect::ConfirmPolicy.settings
      return fail_with.call('unknown_runtime') unless ConfirmPolicy::RUNTIMES.key?(runtime) && settings['trusted_runtimes'].include?(runtime)
      return fail_with.call('stale') unless ts_raw.match?(/\A\d{9,12}\z/)

      skew = Time.now.to_i - ts_raw.to_i
      return fail_with.call('stale', skew: skew) if skew.abs > MAX_SKEW
      return fail_with.call('bad_nonce') unless nonce.match?(NONCE_RE)
      return fail_with.call('bad_signature') unless sig.match?(B64URL_RE)

      sig_bytes = b64url_decode(sig)
      return fail_with.call('bad_signature') unless sig_bytes && sig_bytes.bytesize == 64

      key = keys_for(runtime, kid).find { |k| k['kid'] == kid }
      return fail_with.call('unknown_kid') unless key

      pub = public_key(key['x'])
      return fail_with.call('unknown_kid') unless pub

      hosts = host_candidates(env['HTTP_HOST'])
      paths = path_candidates(request_uri(env))
      authorization = env['HTTP_AUTHORIZATION'].to_s
      ok = hosts.any? do |host|
        paths.any? do |path|
          msg = canonical(method: env['REQUEST_METHOD'], host: host, path: path, ts: ts_raw, nonce: nonce, body: body, authorization: authorization)
          begin
            pub.verify(nil, sig_bytes, msg)
          rescue OpenSSL::PKey::PKeyError
            false
          end
        end
      end
      return fail_with.call('bad_signature', hosts: hosts, paths: paths, body_length: body.to_s.bytesize) unless ok
      return fail_with.call('replay') unless use_nonce(ConfirmPolicy.sha256_hex("#{runtime}|#{nonce}"))

      { signed: true, runtime: runtime, kid: kid, reason: 'ok', test: key['source'] == 'test' }
    end

    def manifest_block(settings)
      {
        version: VERSION, required: true,
        runtimes: settings['trusted_runtimes'].select { |r| ConfirmPolicy::RUNTIMES.key?(r) },
        max_skew_seconds: MAX_SKEW, nonce_ttl_seconds: NONCE_TTL, keys_url: RUNTIME_KEYS_URL
      }
    end

    def reset_log_limit!
      LOG_MUTEX.synchronize { @log_window = { at: 0, n: 0 } }
    end
  end
end
