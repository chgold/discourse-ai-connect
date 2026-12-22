# frozen_string_literal: true

require 'digest'
require 'ipaddr'
require 'json'
require 'net/http'
require 'resolv'
require 'uri'

# 1.4.0 — OAuth Client ID Metadata Documents (CIMD) for the native MCP endpoint.
#
# An MCP client (Claude, Claude Code, …) may send the https URL of a JSON document it publishes itself as its client_id.
# The document IS the client's registration: its redirect_uris are the only ones accepted (exact match, SEC-22); an
# authorization request never adds one. The document is read SSRF-safely (SEC-16 / 16b): https on port 443 only, every
# address of the host must be public (no private / reserved / loopback range) and the connection goes to that checked
# address (Net::HTTP#ipaddr), no redirect is followed, 5 s, at most 64 KiB. It is stored as a client row
# "cimd-{first 32 hex of sha256(url)}" (the URL in metadata_url; updated_at = when it was read).
# Spec: NATIVE-MCP-ENDPOINT-SPEC.md §4.5.
module McpCimd
  PREFIX = 'cimd-'
  FRESH_S = 3600
  STALE_OK_S = 86_400
  MAX_BYTES = 65_536
  TIMEOUT_S = 5
  BLOCKED = %w[0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24
               192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/3
               ::/127 fc00::/7 fe80::/10 ff00::/8 2001:db8::/32 64:ff9b::/96].map { |c| IPAddr.new(c) }.freeze

  module_function

  def url?(client_id)
    s = client_id.to_s
    return false if s.length > 255 || !s.start_with?('https://') || s.match?(/[\s<>"\\#]/)

    u = URI.parse(s)
    return false unless u.host && !u.host.empty? && u.userinfo.nil? && u.fragment.nil?
    return false if u.path.to_s.empty? || u.path == '/'

    u.path.split('/').none? { |seg| %w[. ..].include?(seg) }
  rescue URI::Error
    false
  end

  def internal_id(url) = PREFIX + Digest::SHA256.hexdigest(url.to_s)[0, 32]

  def token_client_id(client_id) = url?(client_id) ? internal_id(client_id) : client_id.to_s

  # Ids a request may never create or name directly: CIMD rows, Approved apps' look-alikes, URLs.
  def reserved_id?(client_id)
    s = client_id.to_s
    s.start_with?(PREFIX) || s.match?(%r{\Ahttps?://}i)
  end

  def public_ip?(ip)
    a = IPAddr.new(ip.to_s)
    a = a.native if a.ipv6? && a.ipv4_mapped?
    BLOCKED.none? { |net| net.family == a.family && net.include?(a) }
  rescue IPAddr::Error
    false
  end

  def redirect_uri_acceptable?(uri)
    s = uri.to_s
    return false if s.include?('#')

    u = URI.parse(s)
    return false if u.userinfo
    return true if u.scheme == 'https' && u.host

    u.scheme == 'http' && %w[127.0.0.1 [::1] ::1 localhost].include?(u.host.to_s.downcase)
  rescue URI::Error
    false
  end

  # SSRF-safe read of the document.
  def fetch_document(url)
    u = URI.parse(url)
    return { ok: false, error: "The app's client metadata document must be served over https on port 443." } unless u.scheme == 'https' && u.port == 443

    addrs = Resolv.getaddresses(u.host)
    return { ok: false, error: "The app's client metadata document could not be read." } if addrs.empty?
    return { ok: false, error: "The app's client metadata document is on a private or reserved address (refused)." } unless addrs.all? { |a| public_ip?(a) }

    http = Net::HTTP.new(u.host, 443)
    http.use_ssl = true
    http.ipaddr = addrs.first # pinned to the address checked above
    http.open_timeout = TIMEOUT_S
    http.read_timeout = TIMEOUT_S
    http.ssl_timeout = TIMEOUT_S
    body = +''
    too_big = false
    code = nil
    http.start do |h|
      req = Net::HTTP::Get.new(u.request_uri, 'Accept' => 'application/json')
      h.request(req) do |res|
        code = res.code.to_i
        next unless code == 200

        res.read_body do |chunk|
          body << chunk
          if body.bytesize > MAX_BYTES
            too_big = true
            break
          end
        end
      end
    end
    return { ok: false, error: "The app's client metadata document redirected (not allowed)." } if code && code.between?(300, 399)
    return { ok: false, error: "The app's client metadata document answered HTTP #{code}." } unless code == 200
    return { ok: false, error: "The app's client metadata document is too large." } if too_big

    doc = JSON.parse(body) rescue nil
    return { ok: false, error: "The app's client metadata document is not a JSON object." } unless doc.is_a?(Hash)

    { ok: true, doc: doc }
  rescue StandardError
    { ok: false, error: "The app's client metadata document could not be read." }
  end

  # Validate a document (spec §4.5 step 2).
  def validate_document(url, doc)
    return { ok: false, error: 'The client metadata document does not name itself (client_id differs from its URL).' } unless doc.is_a?(Hash) && doc['client_id'] == url

    name = doc['client_name'].is_a?(String) ? doc['client_name'].gsub(/<[^>]*>/, '').gsub(/\s+/, ' ').strip[0, 100] : ''
    return { ok: false, error: 'The client metadata document has no client_name.' } if name.empty?

    uris = doc['redirect_uris']
    return { ok: false, error: 'The client metadata document must list 1-20 redirect_uris.' } unless uris.is_a?(Array) && !uris.empty? && uris.size <= 20
    return { ok: false, error: 'The client metadata document lists an unacceptable redirect URI.' } unless uris.all? { |r| r.is_a?(String) && redirect_uri_acceptable?(r) }
    return { ok: false, error: 'Only public clients (token_endpoint_auth_method "none") are supported.' } unless (doc['token_endpoint_auth_method'] || 'none') == 'none'
    if doc.key?('grant_types') && !(doc['grant_types'].is_a?(Array) && doc['grant_types'].include?('authorization_code'))
      return { ok: false, error: 'The client metadata document does not use the authorization_code grant.' }
    end

    { ok: true, client_name: name, redirect_uris: uris.uniq }
  end

  # Read (or reuse) the document, validate it, store / refresh the client row.
  def resolve(url)
    return { ok: false, error: 'This forum does not accept apps identified by a client metadata document.' } unless McpMetadata.cimd_enabled?
    return { ok: false, error: 'Invalid client_id.' } unless url?(url)

    host = URI.parse(url).host.downcase
    hosts = McpMetadata.list('AICONNECT_MCP_CIMD_HOSTS')
    return { ok: false, error: "This forum does not accept apps published by #{host}." } if !hosts.empty? && !hosts.include?(host)

    id = internal_id(url)
    row = McpStore.client_exact(id)
    age = row ? Time.now.to_i - row['updated_at'].to_i : Float::INFINITY
    return { ok: true, id: id } if row && age < FRESH_S

    got = fetch_document(url)
    got = validate_document(url, got[:doc]) if got[:ok]
    unless got[:ok]
      return { ok: true, id: id } if row && age < STALE_OK_S

      return got
    end
    DB.conn.exec_params(
      "INSERT INTO ai_clients (client_id, client_name, redirect_uris, scopes, client_type, metadata_url, updated_at) VALUES ($1,$2,$3,$4,'public',$5,$6) " \
      'ON CONFLICT (client_id) DO UPDATE SET client_name=EXCLUDED.client_name, redirect_uris=EXCLUDED.redirect_uris, scopes=EXCLUDED.scopes, ' \
      'metadata_url=EXCLUDED.metadata_url, updated_at=EXCLUDED.updated_at',
      [id, "#{got[:client_name]} (#{host})"[0, 200], JSON.generate(got[:redirect_uris]), McpMetadata::SCOPES.join(' '), url, Time.now.to_i]
    )
    { ok: true, id: id }
  end
end
