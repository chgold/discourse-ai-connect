# frozen_string_literal: true

require 'base64'
require 'digest'
require 'json'
require 'openssl'
require_relative 'metadata'
require_relative 'tool_gateway'

# 1.4.0 — native remote MCP endpoint (servio-mcp-v1): {forum}/api/aiconnect-mcp.
#
# - Streamable HTTP, JSON responses only, stateless; dual-era: MCP 2026-07-28 (server/discover, per-request _meta,
#   MCP-Protocol-Version / Mcp-Method / Mcp-Name validated) and the legacy initialize handshake (2025-11-25, 2025-06-18,
#   2025-03-26). No sessions (never an Mcp-Session-Id), no SSE.
# - Bearer token from the Authorization header only (never ?token=); no or a bad token answers 401 with
#   WWW-Authenticate resource_metadata (RFC 9728).
# - tools/list = the tools this token may call (the manifest's list for its scope; Pro write tools only with write).
# - tools/call goes through ToolGateway.call — exactly the REST tool path (token, user block, scope, rate limit, runtime
#   signature, validation, the confirmation gate + grants, the tool's own Discourse checks as the member) with the audit
#   row on channel "mcp". Nothing here decides permissions on its own.
# - A tool that needs the member's confirmation never runs from MCP: the 202 envelope becomes a tool result (or an MRTR
#   URL elicitation to the confirmation page); the retry only passes confirmation_id to the gate.
class McpServer
  MODERN_VERSION = '2026-07-28'
  LEGACY_VERSIONS = %w[2025-11-25 2025-06-18 2025-03-26].freeze
  MAX_BODY = 1_048_576
  META_VERSION = 'io.modelcontextprotocol/protocolVersion'
  META_CLIENT_CAPS = 'io.modelcontextprotocol/clientCapabilities'
  META_SERVER_INFO = 'io.modelcontextprotocol/serverInfo'
  META_AUDIT_ID = 'ai.goldnat/auditId'
  ELICIT_KEY = 'goldnat_confirm'
  STATE_HMAC_PREFIX = 'servio-mcp-state:'
  # Audit channel of every call made here (the REST path writes 'rest').
  AUDIT_CHANNEL = 'mcp'

  attr_accessor :auth

  def initialize(app:, registry:, version:)
    @app = app
    @registry = registry
    @version = version
    @auth = nil
  end

  # HMAC key of the MRTR state: derived from the bridge's proxy secret (+ DB password as a fallback).
  def self.state_key
    @state_key ||= begin
      secret = ENV['AI_CONNECT_PROXY_SECRET'].to_s
      secret = ENV['DB_PASSWORD'].to_s if secret.empty?
      secret = SecureRandom.hex(32) if secret.empty?
      Digest::SHA256.digest("aiconnect-mcp-state|#{secret}")
    end
  end

  def self.b64u(bin) = Base64.urlsafe_encode64(bin, padding: false)

  def self.hash_hmac(data, key) = OpenSSL::HMAC.digest('SHA256', key, data)

  def self.hash_equals(a, b)
    a = a.to_s
    b = b.to_s
    a.bytesize == b.bytesize && OpenSSL.fixed_length_secure_compare(a, b)
  end

  def self.rpc_result(id, result) = { jsonrpc: '2.0', id: id, result: result }

  def self.rpc_error(id, code, message, data = nil)
    body = { jsonrpc: '2.0' }
    body[:id] = id unless id.nil?
    body[:error] = { code: code, message: message }
    body[:error][:data] = data unless data.nil?
    body
  end

  def self.unsupported_version(id, requested)
    rpc_error(id, -32_022, 'Unsupported protocol version', { supported: [MODERN_VERSION, *LEGACY_VERSIONS], requested: requested })
  end

  def self.decode_header_value(value)
    v = value.to_s
    return nil if v.empty?
    if v.start_with?('=?base64?') && v.end_with?('?=')
      inner = v[9...-2]
      return nil unless inner.match?(%r{\A[A-Za-z0-9+/]*={0,2}\z})

      return Base64.strict_decode64(inner).force_encoding('UTF-8') rescue nil
    end
    v.match?(/[\x00-\x1F\x7F]/) ? nil : v
  end

  def self.title_of(name)
    short = name.include?('.') ? name[(name.index('.') + 1)..] : name
    s = short.gsub(/([a-z0-9])(?=[A-Z])/, '\1 ').gsub(/[_\-.]+/, ' ').strip.downcase
    s.empty? ? s : s[0].upcase + s[1..]
  end

  def self.input_schema(schema, gated)
    s = JSON.parse(JSON.generate(schema.is_a?(Hash) ? schema : {}))
    s['type'] ||= 'object'
    s['properties'] = {} unless s['properties'].is_a?(Hash)
    if gated
      s['properties'].delete('confirm')
      s['properties'].delete('confirmed')
      s['properties']['confirmation_id'] ||= { 'type' => 'string', 'pattern' => '^conf_[a-z0-9]{32}$',
                                               'description' => 'Only after the user says they confirmed on the forum: the confirmation_id you got with pending_confirmation. It reports the result; it never runs the action by itself.' }
      s['properties']['confirmation_new'] ||= { 'type' => 'boolean', 'description' => 'true only when the user explicitly asks to do the very same thing again.' }
    end
    s
  end

  def self.tool_definition(t)
    scope = (t[:required_scope] || t['required_scope'] || 'read').to_s
    name = (t[:name] || t['name']).to_s
    conf = t[:confirmation] || t['confirmation']
    read = scope == 'read'
    gated = !conf.nil? && conf != false
    title = title_of(name)
    ann = { title: title, readOnlyHint: read, destructiveHint: !read && (gated || %w[delete admin].include?(scope)), openWorldHint: false }
    ann[:idempotentHint] = true if read
    meta = { 'ai.goldnat/scope' => scope }
    if gated
      meta['ai.goldnat/confirmation'] = conf.is_a?(Hash) ? (conf[:mode] || conf['mode'] || 'required').to_s : conf.to_s
      meta['ai.goldnat/risk'] = (t[:risk] || t['risk'] || (conf.is_a?(Hash) && (conf[:risk] || conf['risk'])) || 'destructive').to_s
    end
    { name: name, title: title, description: (t[:description] || t['description']).to_s,
      inputSchema: input_schema(t[:input_schema] || t['input_schema'], gated), annotations: ann, _meta: meta }
  end

  def self.args_hash(args)
    a = args.reject { |k, _| %w[confirmation_id confirmation_new].include?(k.to_s) }
    sorter = lambda do |v|
      case v
      when Hash then v.keys.map(&:to_s).sort.each_with_object({}) { |k, o| o[k] = sorter.call(v[k] || v[k.to_sym]) }
      when Array then v.map { |x| sorter.call(x) }
      else v
      end
    end
    Digest::SHA256.hexdigest(JSON.generate(sorter.call(a)))
  end

  def server_info = { name: 'goldnat-ai-connect-discourse', title: "Goldnat AI Connect — #{McpMetadata.site_name}", version: @version }

  def instructions
    "You are connected to the Discourse forum \"#{McpMetadata.site_name}\" through Goldnat AI Connect. " \
      "Every tool acts as the signed-in member, with exactly that member's forum permissions; the forum checks each call. " \
      'Some actions (deleting, moderation and similar) never run from your call alone: the tool answers pending_confirmation with a sentence for the user and a link to the forum\'s confirmation page. ' \
      'Then nothing was done — show the user that sentence and the link, never say the action happened, and after the user says they confirmed call the same tool with the same arguments plus confirmation_id.'
  end

  def finish(result, modern)
    return result unless modern

    out = result.key?(:resultType) ? result : { resultType: 'complete' }.merge(result)
    out[:_meta] = (out[:_meta] || {}).merge(META_SERVER_INFO => server_info)
    out
  end

  def http(status, headers, body)
    h = headers.merge('Cache-Control' => 'no-store')
    h['Content-Type'] = 'application/json' unless body.nil?
    [status, h, body.nil? ? '' : JSON.generate(body)]
  end

  # Tools this token may call now (the manifest list for its scope), by name.
  def list_tools
    scopes = @auth[:scope].to_s.split(/\s+/)
    tools = @registry.all_tools.select do |t|
      required = (t[:required_scope] || 'read').to_s
      scopes.include?(required) && (!t[:pro_only] || scopes.include?('write'))
    end
    confirm = @registry.respond_to?(:confirmation_tools) ? @registry.confirmation_tools : {}
    tools.map do |t|
      d = t.dup
      c = confirm[t[:name]] || confirm[t[:name].to_s]
      d[:confirmation] ||= c if c
      self.class.tool_definition(d)
    end.sort_by { |d| d[:name] }
  end

  # Handles one HTTP request. Returns [status, headers, body_string].
  def handle(env, raw)
    method = env['REQUEST_METHOD'].to_s.upcase
    origin = env['HTTP_ORIGIN'].to_s
    cors = {}
    if !origin.empty? && McpMetadata.origin_allowed?(origin)
      cors = { 'Access-Control-Allow-Origin' => origin.sub(%r{/+\z}, ''), 'Vary' => 'Origin',
               'Access-Control-Expose-Headers' => 'WWW-Authenticate, X-Servio-Audit-Id, Retry-After' }
    end
    return http(405, cors.merge('Allow' => 'POST'), self.class.rpc_error(nil, -32_000, 'Method not allowed: this MCP endpoint accepts POST only (no SSE stream).')) unless method == 'POST'
    return http(403, {}, self.class.rpc_error(nil, -32_000, 'Origin not allowed.')) if !origin.empty? && cors.empty?
    return http(404, cors, self.class.rpc_error(nil, -32_601, 'The MCP endpoint is switched off on this forum.')) unless McpMetadata.enabled?

    # Auth: the Authorization header only — ?token= is never read here.
    a = @app.gateway_authenticate
    if a[:error]
      challenge = %(Bearer resource_metadata="#{McpMetadata.prm_url}", scope="#{McpMetadata::SCOPES.join(' ')}")
      challenge += ', error="invalid_token"' if a[:error] == 'invalid_token'
      return http(401, cors.merge('WWW-Authenticate' => challenge), self.class.rpc_error(nil, -32_000, 'Authorization required.'))
    end
    @auth = a

    return http(413, cors, self.class.rpc_error(nil, -32_600, 'Request body too large.')) if raw.bytesize > MAX_BODY

    msg = begin
      JSON.parse(raw)
    rescue JSON::ParserError
      :bad
    end
    return http(400, cors, self.class.rpc_error(nil, -32_700, 'Parse error.')) if msg == :bad || !(msg.is_a?(Hash) || msg.is_a?(Array))
    return http(400, cors, self.class.rpc_error(nil, -32_600, 'Batch requests are not supported.')) if msg.is_a?(Array)

    has_id = msg.key?('id')
    id = has_id && (msg['id'].is_a?(String) || msg['id'].is_a?(Integer)) ? msg['id'] : nil
    unless msg.key?('method')
      return http(202, cors, nil) if !id.nil? && (msg.key?('result') || msg.key?('error'))

      return http(400, cors, self.class.rpc_error(id, -32_600, 'Invalid request.'))
    end
    return http(400, cors, self.class.rpc_error(id, -32_600, 'Invalid request.')) if !msg['method'].is_a?(String) || (msg.key?('jsonrpc') && msg['jsonrpc'] != '2.0')
    return http(202, cors, nil) unless has_id
    return http(400, cors, self.class.rpc_error(nil, -32_600, 'Invalid request id.')) if id.nil?

    rpc = msg['method']
    params = msg['params'].is_a?(Hash) ? msg['params'] : {}
    meta = params['_meta'].is_a?(Hash) ? params['_meta'] : {}
    h_version = env['HTTP_MCP_PROTOCOL_VERSION'].to_s.strip
    modern = meta.key?(META_VERSION) && rpc != 'initialize'

    if modern
      m_version = meta[META_VERSION].to_s
      return http(400, cors, self.class.rpc_error(id, -32_020, 'Header mismatch: the MCP-Protocol-Version header is required.')) if h_version.empty?
      return http(400, cors, self.class.rpc_error(id, -32_020, 'Header mismatch: MCP-Protocol-Version header does not match _meta protocolVersion.')) if h_version != m_version
      return http(400, cors, self.class.unsupported_version(id, m_version)) if m_version != MODERN_VERSION

      h_method = env['HTTP_MCP_METHOD'].to_s
      if h_method != rpc
        return http(400, cors, self.class.rpc_error(id, -32_020, h_method.empty? ? 'Header mismatch: the Mcp-Method header is required.' : 'Header mismatch: Mcp-Method header does not match the body method.'))
      end
      if rpc == 'tools/call'
        h_name = self.class.decode_header_value(env['HTTP_MCP_NAME'].to_s)
        return http(400, cors, self.class.rpc_error(id, -32_020, 'Header mismatch: Mcp-Name header is missing or does not match params.name.')) if h_name.nil? || !params['name'].is_a?(String) || h_name != params['name']
      end
    elsif !h_version.empty? && !LEGACY_VERSIONS.include?(h_version) && rpc != 'initialize'
      return http(400, cors, self.class.unsupported_version(id, h_version))
    end
    caps = meta[META_CLIENT_CAPS].is_a?(Hash) ? meta[META_CLIENT_CAPS] : {}

    case rpc
    when 'initialize'
      requested = params['protocolVersion'].to_s
      http(200, cors, self.class.rpc_result(id, { protocolVersion: LEGACY_VERSIONS.include?(requested) ? requested : LEGACY_VERSIONS[0],
                                                  capabilities: { tools: { listChanged: false } }, serverInfo: server_info, instructions: instructions }))
    when 'server/discover'
      http(200, cors, self.class.rpc_result(id, finish({ supportedVersions: [MODERN_VERSION, *LEGACY_VERSIONS], capabilities: { tools: { listChanged: false } },
                                                         instructions: instructions, ttlMs: 300_000, cacheScope: 'private' }, modern)))
    when 'ping'
      http(200, cors, self.class.rpc_result(id, finish({}, modern)))
    when 'tools/list'
      result = { tools: list_tools }
      result.merge!(ttlMs: 60_000, cacheScope: 'private') if modern
      http(200, cors, self.class.rpc_result(id, finish(result, modern)))
    when 'tools/call'
      call_tool(id, params, modern, caps, cors)
    else
      http(modern ? 404 : 200, cors, self.class.rpc_error(id, -32_601, "Method not found: #{rpc}"))
    end
  end

  def call_tool(id, params, modern, caps, cors)
    name = params['name'].is_a?(String) ? params['name'] : ''
    return http(200, cors, self.class.rpc_error(id, -32_602, 'Missing tool name (params.name).')) if name.empty?

    args = params.key?('arguments') ? params['arguments'] : {}
    return http(200, cors, self.class.rpc_error(id, -32_602, 'params.arguments must be an object.')) unless args.is_a?(Hash)

    # MRTR retry of a confirmation: the state must be ours, this user's, this client's, this call's.
    retry_call = false
    decision = ''
    call_args = args.dup
    if params.key?('requestState')
      cid = verify_state(params['requestState'].to_s, name, args)
      return http(200, cors, self.class.rpc_error(id, -32_602, 'Invalid or expired requestState.')) if cid.empty?

      retry_call = true
      # Asks the gate for the status: it never executes by itself.
      call_args['confirmation_id'] = cid
      answer = params['inputResponses'].is_a?(Hash) ? params['inputResponses'][ELICIT_KEY] : nil
      decision = answer.is_a?(Hash) ? answer['action'].to_s : ''
    end

    res = ToolGateway.call(@app, name, call_args, AUDIT_CHANNEL)
    status = res[:status].to_i
    body = res[:body].is_a?(Hash) ? res[:body] : {}
    headers = cors.dup
    res[:headers].each { |k, v| headers[k] = v.to_s.delete("\r\n") if k.to_s.match?(/\A(x-servio-|retry-after)/i) }
    audit_id = res[:audit_id].to_s
    headers['X-Servio-Audit-Id'] = audit_id unless audit_id.empty?

    if status == 429
      return http(429, headers, self.class.rpc_error(id, -32_000, 'Rate limit exceeded', { code: 'rate_limited' }))
    end
    if status == 401
      return http(401, headers.merge('WWW-Authenticate' => %(Bearer resource_metadata="#{McpMetadata.prm_url}", error="invalid_token")), self.class.rpc_error(id, -32_000, 'Authorization required.'))
    end
    if status.between?(200, 299) && status != 202 && body['success'] != false
      return http(200, headers, self.class.rpc_result(id, finish(success_result(body.key?('data') ? body['data'] : {}, audit_id, modern), modern)))
    end
    if status == 202 && body['status'] == 'pending_confirmation'
      url_elicitation = modern && caps['elicitation'].is_a?(Hash) && caps['elicitation'].key?('url')
      if url_elicitation && !(retry_call && %w[decline cancel].include?(decision))
        return http(200, headers, self.class.rpc_result(id, finish(input_required(name, args, body), modern)))
      end

      return http(200, headers, self.class.rpc_result(id, finish(pending_result(body, audit_id, retry_call ? decision : ''), modern)))
    end
    err = body['data'].is_a?(Hash) ? body['data'] : body
    code = (err['error'] || body['code'] || body['error'] || 'tool_error').to_s
    message = (err['message'] || body['message'] || body['error_description'] || 'Tool execution failed').to_s
    return http(200, headers, self.class.rpc_error(id, -32_602, "Unknown tool: #{name}")) if code == 'tool_not_found' && status == 404

    if code == 'insufficient_scope' && status == 403
      # Step-up: only for a scope this member could hold (delete / admin = Discourse administrators).
      required = @registry.tool_required_scope(name).to_s
      required = 'write' if required.empty?
      can_hold = %w[delete admin].include?(required) ? @app.gateway_admin?(@auth[:uid]) : true
      if can_hold
        headers['WWW-Authenticate'] = %(Bearer error="insufficient_scope", scope="#{required}", resource_metadata="#{McpMetadata.prm_url}", error_description="This tool needs the #{required} permission")
        return http(403, headers, self.class.rpc_error(id, -32_000, message, { code: 'insufficient_scope' }))
      end
    end
    http(200, headers, self.class.rpc_result(id, finish(error_result(code, message, status, audit_id), modern)))
  end

  def success_result(result, audit_id, modern)
    out = { content: [{ type: 'text', text: JSON.generate(result) }], isError: false }
    if result.is_a?(Hash) && !result.empty?
      out[:structuredContent] = result
    elsif result.is_a?(Array) && modern && !result.empty?
      out[:structuredContent] = { items: result }
    end
    out[:_meta] = { META_AUDIT_ID => audit_id } unless audit_id.empty?
    out
  end

  def error_result(code, message, status, audit_id)
    out = { content: [{ type: 'text', text: "Error #{code}: #{message}" }], structuredContent: { error: { code: code, message: message, status: status } }, isError: true }
    out[:_meta] = { META_AUDIT_ID => audit_id } unless audit_id.empty?
    out
  end

  def pending_result(envelope, audit_id, decision)
    env = envelope.reject { |k, _| k == 'data' }
    user_text = (env['user_message'] || env['summary']).to_s
    lead = if %w[decline cancel].include?(decision)
             'Not done. The user did not open the confirmation page. The request stays waiting there until it expires; nothing runs unless the user approves it on the forum.'
           else
             "NOT DONE YET — this action needs the user's own confirmation on the forum."
           end
    text = "#{lead}\n\nFor the user: #{user_text}\nConfirmation page: #{env['confirm_url']}\n\n" \
           'Instructions for you (the AI): show the user the sentence and the link above, and never say the action was done. ' \
           "After the user says they confirmed, call this tool again with the same arguments plus confirmation_id=\"#{env['confirmation_id']}\" to get the result. Do not call it again on your own."
    out = { content: [{ type: 'text', text: text }], structuredContent: env, isError: false }
    out[:_meta] = { META_AUDIT_ID => audit_id } unless audit_id.empty?
    out
  end

  def input_required(tool, args, envelope)
    summary = envelope['summary'].to_s.sub(/[.\s]+\z/, '')
    ttl = envelope['expires_in'].to_i
    ttl = 900 if ttl <= 0
    ttl = ttl.clamp(60, 900)
    {
      resultType: 'input_required',
      inputRequests: {
        ELICIT_KEY => { method: 'elicitation/create',
                        params: { mode: 'url', url: envelope['confirm_url'].to_s,
                                  message: "#{summary} — nothing has been done yet. Open the page on #{McpMetadata.site_name} (signed in), check the details and approve or decline." } }
      },
      requestState: make_state(envelope['confirmation_id'].to_s, tool, args, ttl)
    }
  end

  def principal = "u:#{@auth[:uid].to_i}"

  # Signed MRTR state: confirmation id + user + client + tool + args + expiry (HMAC-SHA256).
  def make_state(cid, tool, args, ttl)
    payload = self.class.b64u(JSON.generate({ v: 1, cid: cid, uid: principal, client: @auth[:client_id].to_s, tool: tool,
                                              ah: self.class.args_hash(args), exp: Time.now.to_i + ttl }))
    "#{payload}.#{self.class.b64u(self.class.hash_hmac(STATE_HMAC_PREFIX + payload, self.class.state_key))}"
  end

  # Verifies an MRTR state; returns its confirmation id or ''.
  def verify_state(state, tool, args)
    parts = state.split('.')
    return '' if parts.size != 2 || state.length > 2048

    expect = self.class.b64u(self.class.hash_hmac(STATE_HMAC_PREFIX + parts[0], self.class.state_key))
    return '' unless self.class.hash_equals(expect, parts[1])

    data = JSON.parse(Base64.urlsafe_decode64(parts[0])) rescue nil
    return '' unless data.is_a?(Hash) && data['v'] == 1
    return '' if data['exp'].to_i < Time.now.to_i || data['uid'].to_s != principal || data['client'].to_s != @auth[:client_id].to_s ||
                 data['tool'].to_s != tool || !self.class.hash_equals(data['ah'].to_s, self.class.args_hash(args))

    cid = data['cid'].to_s
    cid.match?(/\Aconf_[a-z0-9]{32}\z/) ? cid : ''
  end
end
