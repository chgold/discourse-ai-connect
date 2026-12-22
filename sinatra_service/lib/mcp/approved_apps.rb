# frozen_string_literal: true

require 'base64'
require 'cgi'
require 'digest'
require 'json'
require 'openssl'
require 'securerandom'

# 1.4.0 — Approved apps: OAuth clients a forum administrator registers by hand (n8n and other automation tools).
#
# Such apps sign in with OAuth but cannot introduce themselves (no Client ID Metadata Document), and a request never
# registers a client or a redirect URI (no Dynamic Client Registration — SEC-22). The administrator types the app's
# exact callback URL(s); the app uses authorization code + PKCE S256, gets a refresh token and acts only as the member
# who approved it (permissions, confirmation, audit unchanged). Client id "app-" + 24 hex; optional client secret
# (confidential client) shown once, stored as SHA-256 only. Token endpoint client authentication: client_secret_basic or
# client_secret_post (also on refresh).
module McpApprovedApps
  PREFIX = 'app-'
  SECRET_PREFIX = 'dcs_'
  MAX_URIS = 5

  module_function

  def app_id?(id) = id.to_s.match?(/\Aapp-[a-f0-9]{24}\z/)
  def hash_secret(secret) = Digest::SHA256.hexdigest(secret.to_s)

  def redirect_uri_valid?(uri)
    s = uri.to_s
    return false if s.empty? || s.length > 500 || s.match?(/[\s*<>"'\\]/)

    McpCimd.redirect_uri_acceptable?(s)
  end

  def parse_uris(text)
    uris = []
    invalid = []
    text.to_s.split(/\r\n|\r|\n/).map(&:strip).reject(&:empty?).each do |l|
      redirect_uri_valid?(l) ? (uris << l unless uris.include?(l)) : invalid << l
    end
    { uris: uris, invalid: invalid }
  end

  def create(name, uris, scopes, confidential, created_by)
    n = name.to_s.gsub(/<[^>]*>/, '').strip[0, 100]
    return { error: 'Give the app a name.' } if n.empty?

    u = Array(uris).select { |x| redirect_uri_valid?(x) }
    return { error: 'Enter at least one callback URL (https, or http on 127.0.0.1 / localhost).' } if u.empty?
    return { error: "At most #{MAX_URIS} callback URLs." } if u.size > MAX_URIS

    s = McpMetadata::SCOPES & Array(scopes)
    return { error: 'Choose at least one permission level.' } if s.empty?

    client_id = PREFIX + SecureRandom.hex(12)
    secret = confidential ? SECRET_PREFIX + SecureRandom.hex(24) : ''
    DB.conn.exec_params(
      'INSERT INTO ai_clients (client_id, client_name, redirect_uris, scopes, client_type, client_secret_hash, created_by, updated_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)',
      [client_id, n, JSON.generate(u), s.join(' '), confidential ? 'confidential' : 'public', confidential ? hash_secret(secret) : nil, created_by.to_i, Time.now.to_i]
    )
    { client_id: client_id, client_secret: secret }
  end

  def all
    now = Time.now.to_i
    DB.conn.exec("SELECT * FROM ai_clients WHERE client_id LIKE 'app-%' ORDER BY id DESC").to_a.select { |r| app_id?(r['client_id']) }.map do |r|
      live = DB.conn.exec_params("SELECT COUNT(*) AS n FROM ai_tokens WHERE client_id=$1 AND token_type='refresh' AND revoked=FALSE AND expires_at > $2",
                                 [r['client_id'], now]).first['n'].to_i
      r.merge('redirect_uris' => (JSON.parse(r['redirect_uris'].to_s) rescue []), 'live' => live)
    end
  end

  # Delete an app: every live token pair revoked (registry too), unused codes burned, the row removed. -1 = no such app.
  def delete(client_id, by_uid)
    return -1 unless app_id?(client_id)
    return -1 unless McpStore.client_exact(client_id)

    tokens = DB.conn.exec_params("SELECT token FROM ai_tokens WHERE client_id=$1 AND revoked=FALSE AND token_type='access'", [client_id]).map { |r| r['token'] }
    n = DB.conn.exec_params('UPDATE ai_tokens SET revoked=TRUE WHERE client_id=$1 AND revoked=FALSE', [client_id]).cmd_tuples
    DB.conn.exec_params('UPDATE ai_codes SET used=TRUE WHERE client_id=$1', [client_id])
    DB.conn.exec_params('DELETE FROM ai_clients WHERE client_id=$1', [client_id])
    tokens.each do |t|
      DB.conn.exec_params('UPDATE ai_connect_token_registry SET revoked_at=NOW(), revoked_by=$2 WHERE token_prefix=$1 AND revoked_at IS NULL',
                          [DB.token_prefix(t), by_uid])
    end
    n
  end

  # Client credentials of a token request: HTTP Basic (both parts form-urlencoded, RFC 6749 §2.3.1) or the body.
  def credentials(auth_header, input)
    body_id = input['client_id'].is_a?(String) ? input['client_id'] : ''
    body_secret = input['client_secret'].is_a?(String) ? input['client_secret'] : ''
    h = auth_header.to_s.strip
    return { client_id: body_id, client_secret: body_secret, basic: false } unless h.match?(/\Abasic\s+/i)

    decoded = Base64.decode64(h.sub(/\Abasic\s+/i, ''))
    i = decoded.index(':')
    return { client_id: body_id, client_secret: body_secret, basic: false } unless i

    user = CGI.unescape(decoded[0...i])
    pass = CGI.unescape(decoded[(i + 1)..])
    return { error: 'invalid_request', error_description: 'client_id in the body does not match the Authorization header.' } if !body_id.empty? && body_id != user

    { client_id: user, client_secret: pass, basic: true }
  end

  # A confidential client must present its secret (401 invalid_client); public clients need none.
  def client_auth_error(client_id, secret)
    return nil unless app_id?(client_id)

    row = McpStore.client_exact(client_id)
    hash = row && row['client_secret_hash']
    return nil if hash.nil? || hash.empty?
    return { error: 'invalid_client', error_description: 'Client authentication required (client_secret_basic or client_secret_post).' } if secret.to_s.empty?
    return { error: 'invalid_client', error_description: 'Client authentication failed.' } unless OpenSSL.fixed_length_secure_compare(hash, hash_secret(secret))

    nil
  end
end
