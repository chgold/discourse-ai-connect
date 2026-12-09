# frozen_string_literal: true

require 'json'
require 'net/http'
require 'uri'
require 'cgi'

# SiteContext — what the bridge needs from Discourse itself for confirmation v2 (1.3.0):
#   * the AI Connect site settings (grants on/off, kill switch, "all destructive tools", "until I revoke it",
#     never-grantable tools, trusted apps),
#   * per member: may this member give standing permissions (site setting ai_connect_grant_groups, default
#     administrators), the end of "today" in the member's Discourse time zone, the member's locale.
# Source: GET {DISCOURSE_URL}/ai-connect-plugin/internal/confirm-context (Discourse plugin, shared secret
# X-AI-Connect-Proxy-Secret, loopback). The URL is the configured Discourse base — never request data.
# Cached 5 s per process. When Discourse cannot be asked (stub mode, outage): the last settings read are used
# (ai_connect_meta), else the defaults; "may grant" falls back to "is a Discourse administrator" (the default
# rule, read through the admin API); "today" ends at 23:59:59 UTC.
module AiConnect
  module SiteContext
    CACHE_SECONDS = 5
    META_KEY = 'confirm_site_settings'
    PATH = '/ai-connect-plugin/internal/confirm-context'

    @mutex = Mutex.new
    @cache = {}

    class << self
      attr_accessor :fetcher # tests: ->(uid) { { 'settings' => {...}, 'user' => {...} } | nil }
    end

    module_function

    def reset!
      @mutex.synchronize { @cache = {} }
    end

    # Page requests come THROUGH Discourse: the Discourse proxy sends the same context in a header
    # (X-AI-Connect-Context, trusted only with the proxy secret), so the bridge never calls back into a Discourse
    # worker that is busy waiting for it (single-worker installs would deadlock until the timeout).
    def with_provided(ctx)
      prev = Thread.current[:ai_connect_site_ctx]
      Thread.current[:ai_connect_site_ctx] = ctx.is_a?(Hash) ? ctx : nil
      yield
    ensure
      Thread.current[:ai_connect_site_ctx] = prev
    end

    def provided
      Thread.current[:ai_connect_site_ctx]
    end

    # Notifications raised while a page request is served are handed back to Discourse in a response header.
    def with_notify_sink(sink)
      prev = Thread.current[:ai_connect_notify_sink]
      Thread.current[:ai_connect_notify_sink] = sink
      yield
    ensure
      Thread.current[:ai_connect_notify_sink] = prev
    end

    def fetch(uid)
      if (p = provided)
        u = p['user']
        return p if uid.nil? || (u.is_a?(Hash) && u['id'].to_i == uid.to_i)
      end
      key = uid.to_i
      now = Time.now.to_f
      hit = @mutex.synchronize { @cache[key] }
      return hit[:v] if hit && now - hit[:at] < CACHE_SECONDS

      v = SiteContext.fetcher ? SiteContext.fetcher.call(uid.to_i.positive? ? uid.to_i : nil) : remote(uid)
      v = nil unless v.is_a?(Hash)
      @mutex.synchronize do
        @cache = {} if @cache.size > 5000
        @cache[key] = { at: now, v: v }
      end
      remember_settings(v['settings']) if v && v['settings'].is_a?(Hash)
      v
    end

    def remote(uid)
      return nil if defined?(DiscourseApi) && DiscourseApi.stub_mode?

      secret = ENV.fetch('AI_CONNECT_PROXY_SECRET', '').to_s
      return nil if secret.empty?

      base = DiscourseApi.base_url.to_s.sub(%r{/+\z}, '')
      uri = URI("#{base}#{PATH}")
      uri.query = "uid=#{uid.to_i}" if uid.to_i.positive?
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = uri.scheme == 'https'
      http.open_timeout = 3
      http.read_timeout = 5
      req = Net::HTTP::Get.new(uri)
      req['X-AI-Connect-Proxy-Secret'] = secret
      req['Accept'] = 'application/json'
      res = http.request(req)
      return nil unless res.code.to_i == 200

      body = res.body.to_s
      return nil if body.bytesize > 65_536

      parsed = JSON.parse(body)
      parsed.is_a?(Hash) ? parsed : nil
    rescue StandardError => e
      DiscourseApi::LOGGER.warn("confirm-context unavailable (#{e.class}); using the last known settings") if defined?(DiscourseApi)
      nil
    end

    def remember_settings(raw)
      norm = AiConnect::ConfirmPolicy.normalise_settings(raw)
      json = JSON.generate(norm)
      return if @last_saved == json

      DB.conn.exec_params(
        'INSERT INTO ai_connect_meta (key_name, value, updated_at) VALUES ($1,$2,$3) ' \
        'ON CONFLICT (key_name) DO UPDATE SET value=EXCLUDED.value, updated_at=EXCLUDED.updated_at',
        [META_KEY, json, Time.now.to_i]
      )
      @last_saved = json
    rescue StandardError
      nil
    end

    def stored_settings
      row = DB.conn.exec_params('SELECT value FROM ai_connect_meta WHERE key_name=$1', [META_KEY]).first
      row ? JSON.parse(row['value']) : nil
    rescue StandardError
      nil
    end

    def settings
      v = fetch(nil)
      raw = v && v['settings'].is_a?(Hash) ? v['settings'] : stored_settings
      AiConnect::ConfirmPolicy.normalise_settings(raw || {})
    end

    def user(uid)
      v = fetch(uid)
      u = v && v['user'].is_a?(Hash) ? v['user'] : nil
      u && u['id'].to_i == uid.to_i ? u : nil
    end

    def may_grant?(uid)
      u = user(uid)
      return u['may_grant'] == true unless u.nil?

      # fallback = the default rule (administrators only), read through the Discourse admin API
      DiscourseUsers.resolve(uid.to_i)&.dig(:admin) == true
    end

    def end_of_today(uid, now = Time.now.to_i)
      u = user(uid)
      eod = u && u['end_of_today'].to_i
      return eod if eod && eod > now && eod <= now + 86_400

      t = Time.at(now).utc
      Time.utc(t.year, t.month, t.day, 23, 59, 59).to_i
    end

    def timezone(uid)
      u = user(uid)
      tz = u && u['timezone'].to_s
      tz.nil? || tz.empty? ? 'UTC' : tz
    end

    def locale(uid)
      u = user(uid)
      u && !u['locale'].to_s.empty? ? u['locale'].to_s : nil
    end

    # Discourse notification to the member (bell, never an e-mail): POST to the Discourse plugin's internal endpoint.
    def notify(uid, label, text, path)
      payload = { uid: uid.to_i, label: label.to_s[0, 100], text: text.to_s[0, 400], path: path.to_s }
      if (sink = Thread.current[:ai_connect_notify_sink])
        sink << payload
        return true
      end
      return SiteContext.notifier.call(payload) if SiteContext.notifier
      return false if defined?(DiscourseApi) && DiscourseApi.stub_mode?

      secret = ENV.fetch('AI_CONNECT_PROXY_SECRET', '').to_s
      return false if secret.empty?

      base = DiscourseApi.base_url.to_s.sub(%r{/+\z}, '')
      uri = URI("#{base}/ai-connect-plugin/internal/grant-notification")
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = uri.scheme == 'https'
      http.open_timeout = 3
      http.read_timeout = 5
      req = Net::HTTP::Post.new(uri)
      req['X-AI-Connect-Proxy-Secret'] = secret
      req['Content-Type'] = 'application/json'
      req.body = JSON.generate(payload)
      http.request(req).code.to_i == 200
    rescue StandardError => e
      DiscourseApi::LOGGER.warn("grant notification failed (#{e.class})") if defined?(DiscourseApi)
      false
    end

    class << self
      attr_accessor :notifier # tests: ->(payload) { ... }
    end
  end
end
