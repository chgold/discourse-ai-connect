require 'sinatra/base'
require 'json'
require 'securerandom'
require 'digest'
require 'base64'
require 'pg'
require 'net/http'
require 'uri'
require 'logger'

require_relative 'services/db'
require_relative 'services/discourse_api'
require_relative 'lib/input_validator'
require_relative 'lib/module_base'
require_relative 'lib/module_registry'
require_relative 'lib/modules/core_module'
require_relative 'lib/modules/content_module'
require_relative 'lib/modules/community_module'
require_relative 'lib/pro_loader'
require_relative 'lib/confirmation'
require_relative 'controllers/manifest'
require_relative 'controllers/oauth'
require_relative 'controllers/tools'
require_relative 'controllers/info'
require_relative 'controllers/confirmations'
require_relative 'middleware/auth'
require_relative 'middleware/rate_limit'
require_relative 'lib/mcp/metadata'
require_relative 'lib/mcp/store'
require_relative 'lib/mcp/cimd'
require_relative 'lib/mcp/approved_apps'
require_relative 'lib/mcp/tool_gateway'
require_relative 'lib/mcp/server'
require_relative 'controllers/apps'

class DiscourseAiConnect < Sinatra::Base
  PLUGIN_VERSION = '1.4.0'

  LOGGER = Logger.new($stdout)
  LOGGER.progname = 'DiscourseAiConnect'

  set :port, ENV.fetch('PORT', 3086).to_i
  # Loopback by default: the only legitimate caller of the X-Discourse-Uid
  # routes is the Discourse proxy on the same host. Override with BIND only
  # behind a reverse proxy you control.
  set :bind, ENV.fetch('BIND', '127.0.0.1')
  set :show_exceptions, false
  set :raise_errors, false
  set :dump_errors, false
  set :host_authorization, permitted_hosts: []

  def self.allowed_origins
    raw = ENV.fetch('ALLOWED_ORIGINS', '')
    return [] if raw.empty?
    raw.split(',').map(&:strip).reject(&:empty?)
  end

  def self.allow_any_origin?
    ENV['RACK_ENV'] != 'production' && allowed_origins.empty?
  end

  PROXY_SECRET_HEADER = 'HTTP_X_AI_CONNECT_PROXY_SECRET'
  # Request headers of confirmation v2 (1.3.0): runtime signature, inline decision, grant token.
  SERVIO_HEADERS = %w[X-Servio-Runtime X-Servio-Runtime-Kid X-Servio-Runtime-Ts X-Servio-Runtime-Nonce X-Servio-Runtime-Sig
                      X-Servio-Confirm-Secret X-Servio-Confirm-Decision X-Servio-Remember X-Servio-Grant].freeze

  def self.proxy_secret
    ENV.fetch('AI_CONNECT_PROXY_SECRET', '').to_s
  end

  configure do
    if proxy_secret.empty?
      LOGGER.warn('SECURITY: AI_CONNECT_PROXY_SECRET is not set — OAuth consent, token generation and ' \
                  'user/admin token routes that rely on X-Discourse-Uid will refuse every request (fail closed). ' \
                  'Set the same value in the sidecar env and the Discourse site setting ai_connect_proxy_secret.')
    elsif proxy_secret.bytesize < 32
      LOGGER.warn('SECURITY: AI_CONNECT_PROXY_SECRET is shorter than 32 bytes — use a long random value.')
    end
    unless %w[127.0.0.1 localhost ::1].include?(settings.bind.to_s)
      LOGGER.warn("SECURITY: sidecar bound to #{settings.bind} — keep it reachable only by the Discourse host.")
    end
  end

  # 1.2.12 (licence audit #7): the module registry is built for one licence verdict. The licence is
  # checked again every 24 h (1 h after an outage) by a background thread and, on demand, by the first
  # request after the next check is due; when the verdict changes the registry is rebuilt, so a
  # revoked or expired licence drops the Pro tools without a restart.
  LICENCE_MUTEX = Mutex.new

  def self.build_registry
    registry = AiConnect::ModuleRegistry.new
    registry.register(AiConnect::Modules::CoreModule.new, key: 'core')
    registry.register(AiConnect::Modules::ContentModule.new, key: 'content')
    registry.register(AiConnect::Modules::CommunityModule.new, key: 'community')
    AiConnect::ProLoader.load(registry)
    AiConnect::ModuleRegistry.run_init_callbacks(registry)
    registry
  end

  # Resolve the edition now; rebuild the registry when it differs from the one in use. Returns true on a change.
  def self.licence_recheck!
    edition = AiConnect::ProLoader.edition
    changed = edition != @licence_edition || !settings.respond_to?(:module_registry)
    @licence_edition = edition
    set :module_registry, build_registry if changed
    delay_ms = begin
      AiConnect::LicenseClient.next_check_delay_ms
    rescue StandardError
      AiConnect::LicenseClient::CACHE_TTL_MS
    end
    @licence_next_check_at = Time.now + (delay_ms / 1000.0)
    changed
  end

  def self.licence_edition
    @licence_edition
  end

  def self.licence_next_check_at
    @licence_next_check_at
  end

  # Cheap when not due (one time comparison); only one thread re-checks at a time.
  def self.licence_recheck_if_due
    return false if @licence_next_check_at && Time.now < @licence_next_check_at
    return false unless LICENCE_MUTEX.try_lock

    begin
      licence_recheck!
    ensure
      LICENCE_MUTEX.unlock
    end
  rescue StandardError => e
    LOGGER.warn("licence re-check failed: #{e.class}")
    false
  end

  configure do
    licence_recheck! # first verdict + registry at start-up
  end

  configure :production, :development do
    DB.init_schema
    McpStore.init_schema # 1.4.0: tool-call audit + Approved apps / CIMD client columns
    ConfirmationStore.init_schema

    # Daily cleanup scheduler — background thread, fires once per process lifetime
    # whenever CLEANUP_INTERVAL elapses.  Errors are swallowed so the process
    # never crashes due to a cleanup failure.
    Thread.new do
      loop do
        sleep 3600 # wake every hour; DB.should_run_cleanup? guards the 24 h window
        if DB.should_run_cleanup?
          DB.run_cleanup rescue nil
          ConfirmationStore.cleanup! rescue nil # 1.3.0: old events, grant codes, runtime nonces
        end
      end
    end

    # 1.2.12: licence re-check timer (a background thread never keeps the process alive).
    Thread.new do
      loop do
        due = licence_next_check_at
        sleep(due ? [due - Time.now, 60].max : 3600)
        licence_recheck_if_due
      end
    end
  end

  before do
    self.class.licence_recheck_if_due # 1.2.12: on demand when the next licence check is due
    request.env['ai_connect.trusted_proxy'] = trusted_proxy?
    origin = request.env['HTTP_ORIGIN']
    allowed = self.class.allowed_origins
    if origin
      if allowed.include?(origin)
        response.headers['Access-Control-Allow-Origin'] = origin
        response.headers['Vary'] = 'Origin'
      elsif self.class.allow_any_origin?
        response.headers['Access-Control-Allow-Origin'] = origin
        response.headers['Vary'] = 'Origin'
      end
    elsif self.class.allow_any_origin?
      response.headers['Access-Control-Allow-Origin'] = '*'
    end
    response.headers['Access-Control-Allow-Headers'] = 'Authorization, Content-Type, X-Discourse-Uid, ' + SERVIO_HEADERS.join(', ')
    response.headers['Access-Control-Expose-Headers'] = 'X-Servio-Confirm-Secret, X-Servio-Grant, X-Servio-Grant-Expires, X-Servio-Grant-Status'
    response.headers['Access-Control-Allow-Credentials'] = 'true' if origin && allowed.include?(origin)
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer'
    content_type :json
  end

  # 1.3.0: pages proxied by Discourse carry the site context (settings + the member's rights / time zone) in a header,
  # trusted only with the proxy secret; notifications raised there go back to Discourse in a response header.
  before '/api/ai-connect/confirmations/*' do
    Thread.current[:ai_connect_site_ctx] = provided_site_context
    Thread.current[:ai_connect_notify_sink] = []
  end

  after '/api/ai-connect/confirmations/*' do
    sink = Thread.current[:ai_connect_notify_sink]
    response.headers['X-AI-Connect-Notify'] = Base64.strict_encode64(JSON.generate(sink.first(20))) if sink.is_a?(Array) && !sink.empty?
    Thread.current[:ai_connect_site_ctx] = nil
    Thread.current[:ai_connect_notify_sink] = nil
  end

  options '*' do
    response.headers['Access-Control-Allow-Methods'] = 'GET, POST, DELETE, OPTIONS'
    halt 204
  end

  get '/' do
    base = ENV.fetch('DISCOURSE_AI_CONNECT_URL', '').sub(%r{/+\z}, '')
    redirect "#{base}/ai-connect"
  end

  get '/health' do
    { status: 'ok', service: 'discourse-ai-connect', version: PLUGIN_VERSION }.to_json
  end

  # ---------------------------------------------------------------------------
  # 1.4.0: native remote MCP endpoint + OAuth discovery (servio-mcp-v1)
  # ---------------------------------------------------------------------------

  %w[get post put delete patch].each do |verb|
    send(verb, '/api/aiconnect-mcp') { mcp_endpoint }
  end

  ['/api/ai-connect/mcp/.well-known/oauth-protected-resource', '/api/aiconnect-mcp/.well-known/oauth-protected-resource',
   '/.well-known/oauth-protected-resource/api/aiconnect-mcp'].each do |path|
    get path do
      halt 404, json_error('not_found') unless McpMetadata.enabled?
      discovery_doc(McpMetadata.protected_resource)
    end
  end

  ['/api/ai-connect/oauth/.well-known/oauth-authorization-server', '/api/ai-connect/oauth/.well-known/openid-configuration',
   '/.well-known/oauth-authorization-server/api/ai-connect/oauth', '/.well-known/openid-configuration/api/ai-connect/oauth'].each do |path|
    get path do
      halt 404, json_error('not_found') unless McpMetadata.enabled?
      discovery_doc(McpMetadata.authorization_server)
    end
  end

  # No ID token is ever issued: an empty key set (OIDC discovery parsers need jwks_uri).
  get '/api/ai-connect/oauth/jwks' do
    discovery_doc({ keys: [] })
  end

  # Approved apps page (administrators, through the Discourse proxy: session + CSRF + admin re-checked here).
  get '/api/ai-connect/apps' do
    uid = page_uid!
    halt 403, json_error('admin_required') unless page_admin?(uid)
    content_type :html
    headers 'Cache-Control' => 'no-store'
    AppsController.page(uid, params, confirmation_page_opts)
  end

  post '/api/ai-connect/apps' do
    uid = page_uid!
    halt 403, json_error('admin_required') unless page_admin?(uid)
    loc = AppsController.action(uid, page_body, confirmation_page_opts)
    redirect loc, 303
  end

  get '/api/ai-connect/manifest' do
    ManifestController.get(registry: settings.module_registry).to_json
  end

  get '/api/aiconnect-manifest' do
    ManifestController.get(registry: settings.module_registry).to_json
  end

  post '/api/aiconnect-oauth' do
    alias_redirect('/api/ai-connect/token', 307)
  end

  get '/api/aiconnect-tools' do
    tool_name = params['name'] || params['tool']
    halt 400, json_error('missing_tool_name') unless tool_name
    if signed_request? # 1.3.0: see POST
      args = params['arguments'] ? (JSON.parse(params['arguments']) rescue {}) : params.to_h.reject { |k, _| %w[name tool].include?(k.to_s) }
      return rest_tool(tool_name.to_s, args.is_a?(Hash) ? args : {}, '', :get)
    end
    alias_redirect("/api/ai-connect/v1/tools/#{tool_name}?#{request.query_string}", 307)
  end

  post '/api/aiconnect-tools' do
    body_str = request.body.read
    request.body.rewind
    json_body = parse_json(body_str)
    json_body = {} unless json_body.is_a?(Hash)
    tool_name = params['name'] || params['tool'] || json_body['name'] || json_body['tool']
    halt 400, json_error('missing_tool_name') unless tool_name
    # 1.3.0: a runtime-signed call is answered here — its signature covers THIS path and its nonce is single use,
    # so a redirect would turn it into an unsigned call.
    if signed_request?
      args = json_body['arguments'].is_a?(Hash) ? json_body['arguments'].dup : json_body.reject { |k, _| %w[name tool].include?(k) }
      %w[confirmation_id confirmation_new].each { |k| args[k] = json_body[k] if json_body.key?(k) && !args.key?(k) }
      return rest_tool(tool_name.to_s, args, body_str, :post)
    end
    alias_redirect("/api/ai-connect/v1/tools/#{tool_name}?#{request.query_string}", 307)
  end

  get '/ai-connect' do
    content_type :html
    InfoController.page(request.env)
  end

  get '/oauth/authorize' do
    rate_check = RateLimitMiddleware.check_oauth(client_ip)
    halt 429, json_error('rate_limit_exceeded', window: rate_check[:window]) if rate_check[:limited]
    halt 503, json_error('proxy_secret_not_configured') if self.class.proxy_secret.empty?
    content_type :html
    page = OAuthController.authorize(params, request.env)
    # 1.2.9: a refused request is an error page with HTTP 400 (was 200).
    status 400 if page.is_a?(OAuthController::ErrorPage)
    if page.is_a?(OAuthController::LoginRequired) # 1.4.0: valid request, signed-out browser (Discourse proxy)
      status 401
      content_type :json
      return json_error('login_required')
    end
    page
  end

  post '/oauth/authorize' do
    rate_check = RateLimitMiddleware.check_oauth(client_ip)
    halt 429, json_error('rate_limit_exceeded', window: rate_check[:window]) if rate_check[:limited]
    require_trusted_proxy!
    # The Discourse proxy forwards the consent as a JSON body; Sinatra params
    # only carry form-encoded fields, so merge both (form values win).
    json_body = parse_json(request.body.read)
    request.body.rewind
    consent = json_body.is_a?(Hash) ? json_body.merge(params) : params
    result = OAuthController.handle_consent(consent, request.env)
    if result[:redirect]
      redirect result[:redirect]
    else
      status 400
      result.to_json
    end
  end

  post '/api/ai-connect/token' do
    rate_check = RateLimitMiddleware.check_token_endpoint(client_ip)
    halt 429, json_error('rate_limit_exceeded', window: rate_check[:window]) if rate_check[:limited]
    # Sinatra params omit JSON bodies (only form-encoded); agents POST JSON here.
    json_body = parse_json(request.body.read)
    request.body.rewind
    input = json_body.is_a?(Hash) ? json_body.merge(params) : params
    result = OAuthController.token(input, ip: client_ip, auth_header: request.env['HTTP_AUTHORIZATION'])
    # RFC 6749 §5.1/§5.2 (1.2.9): token responses are never cached; an error is
    # HTTP 400 (401 + WWW-Authenticate for invalid_client), never 200.
    headers 'Cache-Control' => 'no-store', 'Pragma' => 'no-cache'
    if result[:error]
      code = OAuthController.token_error_status(result[:error])
      headers 'WWW-Authenticate' => 'Basic realm="ai-connect"' if code == 401
      status code
    end
    result.to_json
  end

  # RFC 7009 token revocation (Servio SPEC §5.2). Deliberately unauthenticated:
  # possession of the token is the authorisation (public PKCE clients). Accepts
  # form-urlencoded and JSON. 200 for any well-formed request, including unknown
  # or already-revoked tokens, so the endpoint cannot be used to probe tokens.
  post '/api/ai-connect/revoke' do
    json_body = request.media_type == 'application/json' ? parse_json(request.body.read) : {}
    request.body.rewind
    input = json_body.is_a?(Hash) ? json_body.merge(params) : params
    token = input['token'].to_s.strip
    halt 400, json_error('invalid_request', error_description: 'token is required') if token.empty?

    hint = input['token_type_hint'].is_a?(String) ? input['token_type_hint'] : nil
    found = DB.revoke_pair(token, hint: hint)
    # Audit trail: never log the token value — only an 8-char prefix.
    LOGGER.info("oauth.revoke prefix=#{token[0, 8]}... found=#{found} hint=#{hint || '-'}")
    { revoked: true }.to_json
  end

  post '/api/ai-connect/generate-token' do
    require_trusted_proxy!
    uid = discourse_uid
    halt 401, json_error('not_authenticated') unless uid

    request.body.rewind
    body = JSON.parse(request.body.read) rescue {}
    body = {} unless body.is_a?(Hash)
    scope = requested_scope(body['scope'], uid)
    # Only a pre-registered client id is recorded on the token; anything else
    # (typo, made-up name) falls back to the generic generator client.
    requested_client = DB.get_client(body['client_id'].to_s.strip) unless body['client_id'].to_s.strip.empty?
    client_id = requested_client ? requested_client['client_id'] : 'ai-agent-default'

    tokens = DB.save_tokens(client_id, uid, scope,
                            source: 'generator', ip_address: client_ip)
    {
      access_token: tokens[:access],
      refresh_token: tokens[:refresh],
      token_type: 'Bearer',
      expires_in: 3600,
      scope: scope
    }.to_json
  end

  post '/api/ai-connect/generate-prompt' do
    require_trusted_proxy!
    uid = discourse_uid
    halt 401, json_error('not_authenticated') unless uid

    request.body.rewind
    body = JSON.parse(request.body.read) rescue {}
    body = {} unless body.is_a?(Hash)
    scope = requested_scope(body['scope'], uid)

    tokens = DB.save_tokens('ai-agent-default', uid, scope,
                            source: 'generator', ip_address: client_ip)
    site_name = ENV.fetch('DISCOURSE_SITE_NAME', 'Discourse Forum')
    prompt = InfoController.build_prompt(tokens[:access], tokens[:refresh], site_name, settings.module_registry)
    {
      access_token: tokens[:access],
      refresh_token: tokens[:refresh],
      expires_in: 3600,
      refresh_token_expires_in: 2592000,
      prompt: prompt
    }.to_json
  end

  # ---------------------------------------------------------------------------
  # Admin — token management. Requires a Discourse ADMIN, checked via the
  # Discourse API (cached <= AI_CONNECT_USER_CACHE_TTL s), not just a scope: either a Bearer token with `delete` scope
  # whose owner is an admin, or the trusted Discourse proxy acting for an admin.
  # ---------------------------------------------------------------------------

  # GET /api/ai-connect/admin/tokens[?filter=active|unused|inactive|expired|revoked]
  get '/api/ai-connect/admin/tokens' do
    auth = require_admin!

    filter = params['filter']
    { tokens: DB.list_tokens(filter: filter) }.to_json
  end

  # DELETE /api/ai-connect/admin/tokens/:prefix — revoke single token by prefix
  delete '/api/ai-connect/admin/tokens/:prefix' do |prefix|
    auth = require_admin!

    ok = DB.revoke_token_by_prefix(prefix, revoked_by: auth[:uid])
    halt 404, json_error('not_found') unless ok
    { success: true }.to_json
  end

  # POST /api/ai-connect/admin/tokens/bulk-revoke
  # body: { "filter": "unused|inactive|all", "days": N (optional) }
  post '/api/ai-connect/admin/tokens/bulk-revoke' do
    auth = require_admin!

    body = parse_json(request.body.read)
    filter = body['filter'].to_s
    days   = body['days']&.to_i

    count = case filter
    when 'unused'
      DB.revoke_unused(days: (days && days > 0 ? days : nil), revoked_by: auth[:uid])
    when 'inactive'
      DB.revoke_inactive(days: (days && days > 0 ? days : DB::INACTIVE_DAYS), revoked_by: auth[:uid])
    when 'all'
      DB.list_tokens(filter: 'active').reduce(0) do |n, row|
        n + (DB.revoke_token_by_prefix(row['token_prefix'], revoked_by: auth[:uid]) ? 1 : 0)
      end
    else
      halt 422, json_error('invalid_filter', message: "filter must be unused, inactive, or all")
    end

    { success: true, revoked: count }.to_json
  end

  # GET /api/ai-connect/admin/users/:uid/tokens[?filter=...]
  get '/api/ai-connect/admin/users/:uid/tokens' do |uid|
    auth = require_admin!

    filter = params['filter']
    { tokens: DB.list_tokens_for_user(uid.to_i, filter: filter) }.to_json
  end

  post '/api/ai-connect/admin/users/:uid/block' do |uid|
    auth = require_admin!

    DB.block_user(uid.to_i, auth[:uid])
    { success: true, user_id: uid.to_i, blocked: true }.to_json
  end

  delete '/api/ai-connect/admin/users/:uid/block' do |uid|
    auth = require_admin!

    DB.unblock_user(uid.to_i)
    { success: true, user_id: uid.to_i, blocked: false }.to_json
  end

  post '/api/ai-connect/admin/users/:uid/unblock' do |uid|
    auth = require_admin!

    DB.unblock_user(uid.to_i)
    { success: true, user_id: uid.to_i, blocked: false }.to_json
  end

  get '/api/ai-connect/admin/users/:uid/blocked' do |uid|
    auth = require_admin!

    { user_id: uid.to_i, blocked: DB.user_blocked?(uid.to_i) }.to_json
  end

  post '/api/ai-connect/admin/emergency-revoke-all' do
    auth = require_admin!

    count = DB.revoke_all_tokens(revoked_by: auth[:uid])
    { success: true, revoked: count }.to_json
  end

  # ---------------------------------------------------------------------------
  # User — own-token management (identified by X-Discourse-Uid header,
  # set by the Discourse proxy on behalf of the logged-in user)
  # ---------------------------------------------------------------------------

  # GET /api/ai-connect/tokens[?filter=...]
  get '/api/ai-connect/tokens' do
    require_trusted_proxy!
    uid = discourse_uid
    halt 401, json_error('not_authenticated') unless uid

    filter = params['filter']
    { tokens: DB.list_tokens_for_user(uid, filter: filter) }.to_json
  end

  # DELETE /api/ai-connect/tokens/:prefix — user revokes one of their own tokens
  delete '/api/ai-connect/tokens/:prefix' do |prefix|
    require_trusted_proxy!
    uid = discourse_uid
    halt 401, json_error('not_authenticated') unless uid

    reg = DB.list_tokens_for_user(uid).find { |r| r['token_prefix'] == prefix }
    halt 404, json_error('not_found') unless reg

    ok = DB.revoke_token_by_prefix(prefix, revoked_by: uid)
    halt 404, json_error('not_found') unless ok
    { success: true }.to_json
  end

  # POST /api/ai-connect/tokens/bulk-revoke
  # body: { "filter": "unused|inactive|all" }
  post '/api/ai-connect/tokens/bulk-revoke' do
    require_trusted_proxy!
    uid = discourse_uid
    halt 401, json_error('not_authenticated') unless uid

    body   = parse_json(request.body.read)
    filter = body['filter'].to_s
    days   = body['days']&.to_i

    unless %w[unused inactive all].include?(filter)
      halt 422, json_error('invalid_filter', message: "filter must be unused, inactive, or all")
    end

    tokens = DB.list_tokens_for_user(uid, filter: filter == 'all' ? 'active' : filter)
    count  = tokens.reduce(0) do |n, row|
      n + (DB.revoke_token_by_prefix(row['token_prefix'], revoked_by: uid) ? 1 : 0)
    end

    { success: true, revoked: count }.to_json
  end

  # ---------------------------------------------------------------------------
  # Tools proxy
  # ---------------------------------------------------------------------------

  get '/api/ai-connect/v1/tools/:tool_name' do |tool_name|
    excluded = %w[tool_name splat captures]
    args = if params['arguments']
      begin; JSON.parse(params['arguments']); rescue JSON::ParserError; {}; end
    else
      params.to_h.reject { |k, _| excluded.include?(k.to_s) }
    end
    rest_tool(tool_name, args.is_a?(Hash) ? args : {}, '', :get)
  end

  post '/api/ai-connect/v1/tools/:tool_name' do |tool_name|
    body_str = request.body.read
    request.body.rewind
    params_json = parse_json(body_str)
    params_json = {} unless params_json.is_a?(Hash)
    rest_tool(tool_name, params_json, body_str, :post)
  end

  # ---------------------------------------------------------------------------
  # user confirmation (user-confirm-v1 since 1.2.7, v2 since 1.3.0)
  # ---------------------------------------------------------------------------

  # Agent: status of a confirmation it asked for (same user only). Reading it never executes anything.
  get '/api/ai-connect/v1/confirmations/:id' do |id|
    auth = AuthMiddleware.require_bearer(request)
    halt 401, auth.to_json if auth[:error]

    headers 'Cache-Control' => 'no-store'
    action = ConfirmationStore.find(id)
    halt 404, { success: false, data: { error: 'confirmation_not_found' } }.to_json if action.nil? || action['uid'] != auth[:uid]

    ConfirmationStore.sweep!
    action = ConfirmationStore.find(id)
    ConfirmationStore.mark_delivered(id) if %w[executed failed].include?(action['status'])
    { success: true, data: AiConnect::Confirmation.status_payload(action) }.to_json
  end

  # v2 grants API — Bearer of the member + a valid runtime signature (unsigned → 403 client_not_trusted).
  # GET: this connection's grants for this member (no secrets). POST: exchange a one-time grant code (PKCE S256).
  get '/api/ai-connect/grants' do
    auth = grants_api_auth!
    sig = AiConnect::RuntimeSignature.verify(request.env, '')
    { success: true, grants: ConfirmationsController.grants_for_runtime(auth, sig) }.to_json
  end

  post '/api/ai-connect/grants' do
    body_str = request.body.read
    request.body.rewind
    auth = grants_api_auth!(body_str)
    sig = AiConnect::RuntimeSignature.verify(request.env, body_str)
    body = parse_json(body_str)
    body = {} unless body.is_a?(Hash)
    code, hdrs, payload = ConfirmationsController.exchange_grant_code(auth, sig, body, settings.module_registry, client_ip)
    headers hdrs
    status code
    payload.to_json
  end

  post '/api/ai-connect/grants/revoke' do
    body_str = request.body.read
    request.body.rewind
    auth = grants_api_auth!(body_str)
    sig = AiConnect::RuntimeSignature.verify(request.env, body_str)
    code, payload = ConfirmationsController.revoke_by_token(auth, sig, request.env['HTTP_X_SERVIO_GRANT'].to_s, client_ip)
    headers 'Cache-Control' => 'no-store'
    status code
    payload.to_json
  end

  # Human step — reached ONLY through the Discourse proxy (shared secret + the signed-in user's id).
  # The Discourse controller refuses API-key / user-API-key / Authorization requests and checks CSRF (SEC-23).
  get '/api/ai-connect/confirmations/page' do
    uid = page_uid!
    content_type :html
    ConfirmationsController.page(uid, confirmation_page_opts.merge(focus: params['confirmation_id']))
  end

  post '/api/ai-connect/confirmations/decide' do
    uid = page_uid!
    content_type :html
    status_code, html = ConfirmationsController.decide(uid, page_body, settings.module_registry, confirmation_page_opts)
    status status_code
    html
  end

  # v1 route name kept (1.2.7 forms); removes a standing grant of this member.
  post '/api/ai-connect/confirmations/autonomy/revoke' do
    uid = page_uid!
    content_type :html
    ConfirmationsController.revoke_grant(uid, page_body['grant_id'], confirmation_page_opts)
  end

  get '/api/ai-connect/confirmations/permissions' do
    uid = page_uid!
    content_type :html
    ConfirmationsController.permissions(uid, confirmation_page_opts)
  end

  post '/api/ai-connect/confirmations/permissions/revoke' do
    uid = page_uid!
    content_type :html
    ConfirmationsController.revoke_grant(uid, page_body['grant_id'], confirmation_page_opts, back: :permissions)
  end

  post '/api/ai-connect/confirmations/permissions/new' do
    uid = page_uid!
    content_type :html
    status_code, html = ConfirmationsController.new_rule(uid, page_body, settings.module_registry, confirmation_page_opts)
    status status_code
    html
  end

  get '/api/ai-connect/confirmations/grant-request' do
    uid = page_uid!
    content_type :html
    status_code, html = ConfirmationsController.grant_request_page(uid, params.to_h, settings.module_registry, confirmation_page_opts)
    status status_code
    html
  end

  post '/api/ai-connect/confirmations/grant-request' do
    uid = page_uid!
    out = ConfirmationsController.grant_request_decide(uid, page_body, settings.module_registry, confirmation_page_opts)
    headers 'Cache-Control' => 'no-store'
    redirect out[:redirect], 302 if out[:redirect]
    content_type :html
    status out[:status]
    out[:html]
  end

  # Administrators' page (Discourse admins only — checked here AND by the Discourse controller).
  get '/api/ai-connect/confirmations/admin' do
    uid = page_uid!
    halt 403, json_error('admin_required') unless page_admin?(uid)
    content_type :html
    ConfirmationsController.admin_page(uid, confirmation_page_opts)
  end

  post '/api/ai-connect/confirmations/admin' do
    uid = page_uid!
    halt 403, json_error('admin_required') unless page_admin?(uid)
    content_type :html
    status_code, html = ConfirmationsController.admin_action(uid, page_body, confirmation_page_opts)
    status status_code
    html
  end

  # ---------------------------------------------------------------------------
  # Error handlers
  # ---------------------------------------------------------------------------

  error JSON::ParserError do
    status 400
    json_error('invalid_json', message: env['sinatra.error']&.message)
  end

  error do |e|
    LOGGER.error("Unhandled error #{e.class}: #{e.message}\n#{e.backtrace&.first(5)&.join("\n")}")
    status 500
    json_error('internal_error', message: ENV['RACK_ENV'] == 'production' ? 'Internal server error' : e.message)
  end

  helpers do
    def client_ip
      request.env['HTTP_X_FORWARDED_FOR']&.split(',')&.first&.strip || request.ip || 'unknown'
    end

    # True only when the request carries the shared secret the Discourse proxy
    # sends (constant-time compare). Without it X-Discourse-Uid is ignored.
    def trusted_proxy?
      secret = self.class.proxy_secret
      return false if secret.empty?

      given = request.env[DiscourseAiConnect::PROXY_SECRET_HEADER].to_s
      return false if given.empty?

      Rack::Utils.secure_compare(Digest::SHA256.hexdigest(secret), Digest::SHA256.hexdigest(given))
    end

    def require_trusted_proxy!
      halt 503, json_error('proxy_secret_not_configured') if self.class.proxy_secret.empty?
      halt 403, json_error('untrusted_proxy') unless request.env['ai_connect.trusted_proxy'] == true
    end

    def discourse_uid
      return nil unless request.env['ai_connect.trusted_proxy'] == true

      uid = request.env['HTTP_X_DISCOURSE_UID']&.to_i
      uid && uid.positive? ? uid : nil
    end

    # Default "read write"; unknown scopes dropped; delete/admin only for admins.
    def requested_scope(raw, uid)
      raw = raw.to_s.strip.empty? ? 'read write' : raw.to_s
      OAuthController.clamp_scope(OAuthController.sanitize_scope(raw), uid)
    end

    def require_tool_scope!(auth, required_scope)
      return if AiConnect::ModuleBase.scope_grants?(auth[:scope], required_scope)

      halt 403, { success: false,
                  data: { error: 'insufficient_scope', message: "This tool requires #{required_scope} scope" } }.to_json
    end

    # SEC-00: run the tool AS the token owner. Unresolvable owner = 403; there
    # is no fallback to the system user.
    def execute_as_owner(tool_name, args, auth, http: nil, response_headers: nil)
      owner = DiscourseUsers.resolve(auth[:uid])
      unless owner
        LOGGER.warn("tool #{tool_name} refused: token owner uid=#{auth[:uid]} could not be resolved")
        halt 403, { success: false, data: { error: 'user_not_permitted',
                                            message: 'Token owner could not be resolved to an active Discourse user' } }.to_json
      end
      extra = { client_id: auth[:client_id], token_prefix: auth[:token] ? DB.token_prefix(auth[:token]) : nil, ip: client_ip,
                http: http, response_headers: response_headers, registry: settings.module_registry }
      DiscourseApi.as_user(owner[:username]) do
        ToolsController.execute(tool_name, args, auth[:uid], auth[:scope], extra: extra)
      end
    end

    def provided_site_context
      return nil unless request.env['ai_connect.trusted_proxy'] == true

      raw = request.env['HTTP_X_AI_CONNECT_CONTEXT'].to_s
      return nil if raw.empty? || raw.bytesize > 16_384

      ctx = JSON.parse(Base64.strict_decode64(raw))
      ctx.is_a?(Hash) ? ctx : nil
    rescue ArgumentError, JSON::ParserError
      nil
    end

    # Discourse already checked current_user.admin? before proxying; the context it sends says so. Without the
    # context (an older Discourse plugin) the admin API answers.
    def page_admin?(uid)
      u = AiConnect::SiteContext.provided&.dig('user')
      return u['admin'] == true if u.is_a?(Hash) && u['id'].to_i == uid

      DiscourseUsers.admin?(uid)
    end

    def signed_request?
      !request.env['HTTP_X_SERVIO_RUNTIME_SIG'].to_s.empty?
    end

    # One tool call (GET or POST, direct route or the signed /api/aiconnect-tools alias).
    # Order: Bearer → user block → tool exists → scope → rate limit → runtime signature → module (validation →
    # confirmation gate → the tool's own checks, as the token owner).
    def run_tool(tool_name, args, body_str, method:)
      auth = AuthMiddleware.require_bearer(request)
      halt 401, auth.to_json if auth[:error]

      @ai_auth = auth # 1.4.0: the audit row's member + client
      halt 403, json_error('user_blocked', message: 'User is blocked from API access') if DB.user_blocked?(auth[:uid])

      required_scope = settings.module_registry.tool_required_scope(tool_name)
      halt 404, { success: false, data: { error: 'tool_not_found' } }.to_json if required_scope.nil?
      halt 405, json_error('method_not_allowed', message: 'This tool requires POST') if method == :get && required_scope != 'read'
      require_tool_scope!(auth, required_scope)

      rate_check = RateLimitMiddleware.check_tool(auth[:token])
      halt 429, json_error('rate_limit_exceeded', window: rate_check[:window]) if rate_check[:limited]

      resp = {}
      result = execute_as_owner(tool_name, args, auth, http: servio_http(auth, body_str), response_headers: resp)
      headers resp unless resp.empty?
      if result.is_a?(Hash) && result[:error] == 'confirmation_required' && result[:confirmation_envelope]
        status 202
        return result[:confirmation_envelope].to_json
      end
      has_error = result.is_a?(Hash) && result.key?(:error)
      status tool_error_status(result[:error]) if has_error
      { success: !has_error, data: result }.to_json
    end

    # 1.4.0: one tool call with its audit row (channel rest / mcp). run_tool's halts are caught here, so the caller gets
    # [status, body string, parsed body, audit id] whichever way the call ended. Calls without a valid token write no row.
    def tool_call_outcome(tool_name, args, body_str, method, channel)
      @ai_auth = nil
      result = nil
      st = nil
      payload = catch(:halt) do
        result = run_tool(tool_name, args, body_str, method: method)
        st = response.status
        :done
      end
      unless payload == :done
        case payload
        when Array
          st = payload[0].is_a?(Integer) ? payload[0] : response.status
          headers payload[1] if payload.size == 3 && payload[1].is_a?(Hash)
          result = payload.last
        when Integer
          st = payload
          result = ''
        else
          st = response.status
          result = payload
        end
      end
      result = result.join if result.is_a?(Array)
      result = result.to_s
      parsed = begin
        JSON.parse(result)
      rescue JSON::ParserError
        {}
      end
      parsed = {} unless parsed.is_a?(Hash)
      aid = ''
      if @ai_auth
        code = parsed['error'] || (parsed['data'].is_a?(Hash) ? parsed['data']['error'] : nil) || parsed['code']
        aid = McpStore.record(uid: @ai_auth[:uid], client_id: @ai_auth[:client_id], channel: channel, tool: tool_name, status: st,
                              code: st == 202 ? nil : code, conf_id: parsed['confirmation_id'])
      end
      [st, result, parsed, aid]
    end

    def rest_tool(tool_name, args, body_str, method)
      st, out, _parsed, aid = tool_call_outcome(tool_name, args, body_str, method, 'rest')
      headers 'X-Servio-Audit-Id' => aid unless aid.empty?
      status st
      out
    end

    # ToolGateway (MCP): the REST tool path on this request, channel mcp. Never decides permissions itself.
    def gateway_tool_call(tool_name, args, channel)
      st, _out, parsed, aid = tool_call_outcome(tool_name, args, @mcp_raw_body.to_s, :post, channel)
      hdrs = response.headers.to_h.select { |k, _| k.to_s.match?(/\A(x-servio-|retry-after)/i) }
      response.status = 200
      { status: st, body: parsed, headers: hdrs, audit_id: aid }
    end

    # The MCP endpoint's token check: the REST path's own Bearer check (Authorization header only).
    def gateway_authenticate
      auth = AuthMiddleware.require_bearer(request)
      return { error: auth[:error] } if auth[:error]

      auth
    end

    def gateway_admin?(uid)
      DiscourseUsers.admin?(uid)
    rescue StandardError
      false
    end

    def mcp_endpoint
      raw = request.body.read.to_s
      request.body.rewind
      @mcp_raw_body = raw
      server = McpServer.new(app: self, registry: settings.module_registry, version: PLUGIN_VERSION)
      st, hdrs, out = server.handle(request.env, raw)
      headers hdrs
      status st
      out
    end

    def discovery_doc(doc)
      headers 'Cache-Control' => 'public, max-age=300', 'Access-Control-Allow-Origin' => '*'
      JSON.generate(doc)
    end

    # The confirmation-v2 request headers + the runtime signature (verified once per request).
    def servio_http(auth, body_str)
      env = request.env
      env['ai_connect.uid'] = auth[:uid]
      env['ai_connect.client_id'] = auth[:client_id]
      env['ai_connect.ip'] = client_ip
      sig = AiConnect::RuntimeSignature.verify(env, body_str.to_s)
      h = { sig: sig }
      h[:secret] = env['HTTP_X_SERVIO_CONFIRM_SECRET'] if env.key?('HTTP_X_SERVIO_CONFIRM_SECRET')
      h[:decision] = env['HTTP_X_SERVIO_CONFIRM_DECISION'] if env.key?('HTTP_X_SERVIO_CONFIRM_DECISION')
      h[:remember] = env['HTTP_X_SERVIO_REMEMBER'] if env.key?('HTTP_X_SERVIO_REMEMBER')
      h[:grant] = env['HTTP_X_SERVIO_GRANT'] if env.key?('HTTP_X_SERVIO_GRANT')
      h
    end

    # Grants API: a Bearer token (any scope) of the member AND a valid runtime signature.
    def grants_api_auth!(body_str = '')
      headers 'Cache-Control' => 'no-store'
      auth = AuthMiddleware.require_bearer(request)
      halt 401, auth.to_json if auth[:error]
      halt 403, json_error('user_blocked') if DB.user_blocked?(auth[:uid])

      env = request.env
      env['ai_connect.uid'] = auth[:uid]
      env['ai_connect.client_id'] = auth[:client_id]
      env['ai_connect.ip'] = client_ip
      sig = AiConnect::RuntimeSignature.verify(env, body_str.to_s)
      halt 403, { success: false, error: 'client_not_trusted', code: 'client_not_trusted',
                  message: 'Only a trusted app that signs its requests may use this endpoint.' }.to_json unless sig[:signed]
      auth
    end

    def page_uid!
      require_trusted_proxy!
      uid = discourse_uid
      halt 401, json_error('login_required') unless uid
      uid
    end

    def page_body
      b = parse_json(request.body.read)
      request.body.rewind
      b.is_a?(Hash) ? b.merge(params.to_h.reject { |k, _| b.key?(k) }) : params.to_h
    end

    # Headers the Discourse proxy adds for the confirmation page (CSRF token of the session, base path, locale).
    def confirmation_page_opts
      { csrf: request.env['HTTP_X_AI_CONNECT_CSRF'].to_s, base_path: request.env['HTTP_X_AI_CONNECT_BASE_PATH'].to_s,
        locale: request.env['HTTP_X_AI_CONNECT_LOCALE'].to_s, ip: client_ip }
    end

    # Admin routes: Discourse admin status is checked live (as system) for the
    # acting identity. Returns { uid: } for audit fields.
    def require_admin!
      header = request.env['HTTP_AUTHORIZATION'].to_s
      if header.start_with?('Bearer ')
        auth = AuthMiddleware.require_bearer(request)
        halt 401, auth.to_json if auth[:error]
        halt 403, json_error('insufficient_scope') unless AiConnect::ModuleBase.scope_grants?(auth[:scope], 'delete')
        halt 403, json_error('admin_required') unless DiscourseUsers.admin?(auth[:uid])
        return auth
      end

      if request.env['ai_connect.trusted_proxy'] == true && (uid = discourse_uid)
        halt 403, json_error('admin_required') unless DiscourseUsers.admin?(uid)
        return { uid: uid }
      end

      halt 401, { error: 'unauthorized', error_description: 'Bearer token required' }.to_json
    end

    # Tool error code -> HTTP status. A tool error must never travel as 200
    # (agents read 200 as success). Unknown codes = 400 (bad request).
    TOOL_ERROR_STATUS = {
      'tool_not_found' => 404, 'not_found' => 404, 'insufficient_scope' => 403,
      'forbidden' => 403, 'invalid_params' => 400, 'not_implemented' => 501,
      'upstream_error' => 502,
      # user-confirm-v1 (1.2.7)
      'confirmation_rejected' => 410, 'confirmation_expired' => 410, 'confirmation_mismatch' => 409,
      'confirmation_not_found' => 404, 'confirmation_unavailable' => 403, 'bridge_update_required' => 501,
      'user_blocked' => 403, 'token_revoked' => 403, 'user_not_permitted' => 403,
      # v2 (1.3.0)
      'confirmation_secret_not_allowed' => 403, 'confirmation_secret_invalid' => 403, 'confirmation_secret_used' => 409,
      'confirmation_in_progress' => 409, 'confirmation_id_required' => 400, 'invalid_decision' => 400,
      'execution_failed' => 422
    }.freeze

    def tool_error_status(code)
      TOOL_ERROR_STATUS.fetch(code.to_s, 400)
    end

    def json_error(code, **extra)
      { error: code, **extra }.to_json
    end

    def parse_json(body_str)
      return {} if body_str.nil? || body_str.strip.empty?
      JSON.parse(body_str)
    rescue JSON::ParserError => e
      LOGGER.warn("Invalid JSON body: #{e.message}")
      {}
    end

    # Redirect Location must carry the public base (e.g. .../discourse); Sinatra's
    # to() builds an app-root path that drops the reverse-proxy prefix -> 404.
    def alias_redirect(path, code)
      base = ENV.fetch('DISCOURSE_AI_CONNECT_URL', '').sub(%r{/+\z}, '')
      redirect(base.empty? ? to(path) : "#{base}#{path}", code)
    end
  end

  run! if app_file == $PROGRAM_NAME
end

DiscourseAiConnect.run! if __FILE__ == $PROGRAM_NAME
