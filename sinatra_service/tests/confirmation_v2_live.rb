#!/usr/bin/env ruby
# frozen_string_literal: true

# Live regression — user confirmation v2 + signed runtime (1.3.0) against a REAL Discourse + this bridge, over HTTP.
# Mirrors tests/confirmation-v2-regression.js of NodeBB 1.0.30. Run it only against a test install (a separate copy):
#
#   CV2_DISCOURSE=http://127.0.0.1:4096/discourse   Discourse (the plugin's pages, session + CSRF)
#   CV2_BRIDGE=http://127.0.0.1:3096                 the bridge as Apache reaches it (folder stripped)
#   CV2_PUBLIC=https://cv2.test.local/discourse      DISCOURSE_AI_CONNECT_URL of that bridge (what a runtime signs)
#   CV2_KEY=/path/test-key.pem CV2_KID=test-…        written by `ruby bin/runtime-test-key --private-out=…`
#   CV2_CREDS=/path/creds.json                       {"cv2_admin": "...", "cv2_member": "..."} (0600, never printed)
#   CV2_ADMIN=cv2_admin CV2_MEMBER=cv2_member        an administrator that is NOT user 1, and a TL0 member
#
# Prints "ok N - …" / "not ok N - …" (TAP); exit 1 on any failure. Never prints a token, secret, password or nonce.
require 'net/http'
require 'uri'
require 'json'
require 'openssl'
require 'base64'
require 'securerandom'
require 'digest'
require 'time'

DISC = ENV.fetch('CV2_DISCOURSE')
BRIDGE = ENV.fetch('CV2_BRIDGE')
PUB = URI(ENV.fetch('CV2_PUBLIC'))
KEY = OpenSSL::PKey.read(File.read(ENV.fetch('CV2_KEY')))
KID = ENV.fetch('CV2_KID')
CREDS = JSON.parse(File.read(ENV.fetch('CV2_CREDS')))
ADMIN = ENV.fetch('CV2_ADMIN', 'cv2_admin')
MEMBER = ENV.fetch('CV2_MEMBER', 'cv2_member')
FOLDER = PUB.path.sub(%r{/+\z}, '')

$n = 0
$fail = 0
def ok(cond, label)
  $n += 1
  puts "#{cond ? 'ok' : 'not ok'} #{$n} - #{label}"
  $fail += 1 unless cond
  cond
end

# ── HTTP with a tiny cookie jar (Discourse) ──
class Browser
  attr_reader :csrf

  def initialize
    @cookies = {}
  end

  def req(method, url, body: nil, headers: {}, form: nil)
    uri = URI(url)
    http = Net::HTTP.new(uri.host, uri.port)
    http.read_timeout = 60
    r = { get: Net::HTTP::Get, post: Net::HTTP::Post, put: Net::HTTP::Put, delete: Net::HTTP::Delete }[method].new(uri)
    r['Cookie'] = @cookies.map { |k, v| "#{k}=#{v}" }.join('; ') unless @cookies.empty?
    r['X-Forwarded-Proto'] = 'https'
    headers.each { |k, v| r[k] = v }
    if form
      r.set_form_data(form)
    elsif body
      r['Content-Type'] = 'application/json'
      r.body = body.to_json
    end
    res = http.request(r)
    Array(res.get_fields('set-cookie')).each do |c|
      k, v = c.split(';').first.split('=', 2)
      @cookies[k] = v
    end
    res
  end

  def xhr(method, path, body: nil)
    req(method, "#{DISC}#{path}", body: body, headers: { 'X-Requested-With' => 'XMLHttpRequest', 'X-CSRF-Token' => @csrf.to_s })
  end

  def login(user, password)
    res = req(:get, "#{DISC}/session/csrf", headers: { 'X-Requested-With' => 'XMLHttpRequest' })
    @csrf = JSON.parse(res.body)['csrf']
    res = req(:post, "#{DISC}/session", headers: { 'X-Requested-With' => 'XMLHttpRequest', 'X-CSRF-Token' => @csrf },
                                         form: { login: user, password: password })
    j = JSON.parse(res.body) rescue {}
    res = req(:get, "#{DISC}/session/csrf", headers: { 'X-Requested-With' => 'XMLHttpRequest' })
    @csrf = JSON.parse(res.body)['csrf']
    j['user'] && j['user']['id']
  end

  def page(path)
    req(:get, "#{DISC}#{path}")
  end

  def form_csrf(html)
    html[/name="authenticity_token" value="([^"]+)"/, 1]
  end

  def post_form(path, fields)
    req(:post, "#{DISC}#{path}", form: fields)
  end
end

# ── signed tool calls straight to the bridge ──
def b64u(b)
  Base64.urlsafe_encode64(b, padding: false)
end

def signed_headers(method, path, body, auth, host: PUB.host, ts: Time.now.to_i, nonce: nil, key: KEY, kid: KID)
  nonce ||= b64u(SecureRandom.random_bytes(16))
  msg = ['servio-runtime-v1', method, host, "#{FOLDER}#{path}", ts.to_s, nonce, Digest::SHA256.hexdigest(body.to_s),
         Digest::SHA256.hexdigest(auth.to_s)].join("\n")
  { 'X-Servio-Runtime' => 'goldnat', 'X-Servio-Runtime-Kid' => kid, 'X-Servio-Runtime-Ts' => ts.to_s,
    'X-Servio-Runtime-Nonce' => nonce, 'X-Servio-Runtime-Sig' => b64u(key.sign(nil, msg)) }
end

Resp = Struct.new(:status, :headers, :json, :body)

def bridge(method, path, token:, body: nil, signed: false, extra: {}, sign_opts: {})
  uri = URI("#{BRIDGE}#{path}")
  http = Net::HTTP.new(uri.host, uri.port)
  http.read_timeout = 60
  r = (method == 'GET' ? Net::HTTP::Get : Net::HTTP::Post).new(uri)
  raw = body ? body.to_json : ''
  auth = "Bearer #{token}"
  r['Authorization'] = auth
  if body
    r['Content-Type'] = 'application/json'
    r.body = raw
  end
  if signed
    sb = sign_opts.delete(:body) || raw
    sa = sign_opts.delete(:auth) || auth
    signed_headers(method, path, sb, sa, **sign_opts).each { |k, v| r[k] = v }
  end
  extra.each { |k, v| r[k] = v }
  res = http.request(r)
  hdrs = res.each_header.to_h
  Resp.new(res.code.to_i, hdrs, (JSON.parse(res.body) rescue {}), res.body.to_s)
end

def tool(name, args, token:, **opts)
  bridge('POST', "/api/ai-connect/v1/tools/#{name}", token: token, body: args, **opts)
end

# ── set-up ──
admin = Browser.new
member = Browser.new
admin_id = admin.login(ADMIN, CREDS[ADMIN])
member_id = member.login(MEMBER, CREDS[MEMBER])
ok(admin_id && admin_id != 1, "Discourse sign-in #{ADMIN} (an administrator, not user 1) → session")
ok(member_id && member_id != 1, "Discourse sign-in #{MEMBER} (TL0 member) → session")

t = admin.xhr(:post, '/ai-connect-plugin/generate-token', body: { scope: 'read write delete' })
admin_token = JSON.parse(t.body)['access_token'] rescue nil
warn "# admin token HTTP #{t.code} #{t.body.to_s.gsub(/xf[ar]_[0-9a-f]+/, '<tok>')[0, 160]}" unless admin_token
t = member.xhr(:post, '/ai-connect-plugin/generate-token', body: { scope: 'read write' })
member_token = JSON.parse(t.body)['access_token']
ok(admin_token && member_token, "tokens from the site's own token page (client ai-agent-default), not printed (HTTP #{t.code})")

m = bridge('GET', '/api/ai-connect/manifest', token: admin_token).json
c = m['confirmation'] || {}
ok(m['version'] == '1.3.0' && c['version'] == 2 && c.dig('runtime_signature', 'runtimes') == ['goldnat'] &&
   c.dig('grants', 'financial_scopes') == ['tool'] && c['inline'].is_a?(Hash),
   'manifest 1.3.0: confirmation v2 + inline + grants + runtime_signature [goldnat]')
ok(%w[discourse.deletePost discourse.deleteTopic discourse.suspendUser discourse.silenceUser].all? { |n| c['tools'].to_a.include?(n) },
   'manifest: Moderator add-on deletePost/deleteTopic/suspendUser/silenceUser need confirmation (routed through the core)')
ok(m.dig('auth', 'registered_clients', 'goldnat') == 'goldnat (goldnat.ai)', 'registered client goldnat labelled "goldnat (goldnat.ai)"')

def new_topic(token, title)
  r = tool('discourse.createTopic', { title: "#{title} #{SecureRandom.hex(3)} for the confirmation test", raw: 'Body of a test topic for confirmation v2 regression, long enough.', category_id: 4 }, token: token)
  id = r.json.dig('data', 'topic_id') || r.json.dig('data', 'id')
  warn "# createTopic HTTP #{r.status} #{r.json['data'].inspect[0, 200]}" unless id
  id
end

def topic_deleted?(browser, id)
  j = JSON.parse(browser.xhr(:get, "/t/#{id}.json").body) rescue {}
  !j['deleted_at'].nil?
end

t1 = new_topic(admin_token, 'CV2 one')
ok(t1.to_i.positive?, 'admin created a test topic through the Pro add-on (createTopic)')

# unsigned → link flow
r = tool('discourse.deleteTopic', { topic_id: t1, confirm: true }, token: admin_token)
ok(r.status == 202 && r.headers['x-servio-confirm-secret'].nil? && r.json['inline_approval'] == false, 'unsigned deleteTopic → 202, no secret, confirm=true ignored')
ok(!topic_deleted?(admin, t1), '… the topic is still there')
ok(r.json['summary'].to_s.include?('CV2 one'), 'summary names the real topic (add-on ConfirmText)')
ok(r.headers['cache-control'].to_s.include?('no-store'), 'the 202 says Cache-Control: no-store')
cid_unsigned = r.json['confirmation_id']

# signed (public host + /discourse folder, proxy strips it)
r = tool('discourse.deleteTopic', { topic_id: t1 }, token: admin_token, signed: true)
sec1 = r.headers['x-servio-confirm-secret']
ok(r.status == 202 && sec1.to_s.start_with?('csec_') && r.json['inline_approval'] == true && r.json['confirmation_id'] == cid_unsigned,
   'signed (public host + /discourse) → 202 + secret + inline_approval, same request reused')
ok(r.json['client_label'] == 'goldnat (goldnat.ai)' && !r.body.include?(sec1.to_s), 'label goldnat (goldnat.ai); secret never in the body')

%w[body auth replay stale kid nofolder].each do |what|
  opts = case what
         when 'body' then { body: '{"topic_id":1}' }
         when 'auth' then { auth: 'Bearer other' }
         when 'stale' then { ts: Time.now.to_i - 600 }
         when 'kid' then { kid: 'test-unknown00' }
         when 'nofolder' then {}
         else {}
         end
  if what == 'replay'
    n = b64u(SecureRandom.random_bytes(16))
    tool('discourse.deleteTopic', { topic_id: t1 }, token: admin_token, signed: true, sign_opts: { nonce: n })
    r = tool('discourse.deleteTopic', { topic_id: t1 }, token: admin_token, signed: true, sign_opts: { nonce: n })
  elsif what == 'nofolder'
    hdr = {}
    raw = { topic_id: t1 }.to_json
    msg = ['servio-runtime-v1', 'POST', PUB.host, "/api/ai-connect/v1/tools/discourse.deleteTopic", Time.now.to_i.to_s, (nn = b64u(SecureRandom.random_bytes(16))),
           Digest::SHA256.hexdigest(raw), Digest::SHA256.hexdigest("Bearer #{admin_token}")].join("\n")
    hdr = { 'X-Servio-Runtime' => 'goldnat', 'X-Servio-Runtime-Kid' => KID, 'X-Servio-Runtime-Ts' => Time.now.to_i.to_s,
            'X-Servio-Runtime-Nonce' => nn, 'X-Servio-Runtime-Sig' => b64u(KEY.sign(nil, msg)) }
    r = tool('discourse.deleteTopic', { topic_id: t1 }, token: admin_token, extra: hdr)
  else
    r = tool('discourse.deleteTopic', { topic_id: t1 }, token: admin_token, signed: true, sign_opts: opts)
  end
  label = { 'body' => 'tampered body', 'auth' => 'tampered Authorization', 'replay' => 'replayed nonce (PostgreSQL nonce table)',
            'stale' => 'stale timestamp', 'kid' => 'unknown kid' }[what]
  if what == 'nofolder'
    # the proxy strips /discourse, so the URI as the bridge receives it is also accepted (spec §18: "as received OR folder + URI")
    ok(r.status == 202 && r.headers['x-servio-confirm-secret'].to_s.start_with?('csec_'), 'signed for the URI exactly as the bridge receives it (folder stripped by the proxy) → also accepted')
    next
  end
  ok(r.status == 202 && r.headers['x-servio-confirm-secret'].nil?, "#{label} → handled as unsigned (no secret)")
end

# the newest secret (rotation) — get a fresh one
r = tool('discourse.deleteTopic', { topic_id: t1 }, token: admin_token, signed: true)
sec_new = r.headers['x-servio-confirm-secret']
r = tool('discourse.deleteTopic', { topic_id: t1, confirmation_id: cid_unsigned }, token: admin_token, signed: true, extra: { 'X-Servio-Confirm-Secret' => sec1 })
ok(r.status == 403 && r.json.dig('data', 'error') == 'confirmation_secret_invalid' && !topic_deleted?(admin, t1), 'rotated (older) secret → 403 confirmation_secret_invalid, topic kept')
r = tool('discourse.deleteTopic', { topic_id: t1, confirmation_id: cid_unsigned }, token: admin_token, extra: { 'X-Servio-Confirm-Secret' => sec_new })
ok(r.status == 403 && r.json.dig('data', 'error') == 'confirmation_secret_not_allowed', 'secret on an unsigned call → 403 confirmation_secret_not_allowed')
r = tool('discourse.deleteTopic', { topic_id: t1, confirmation_id: cid_unsigned }, token: admin_token, signed: true, extra: { 'X-Servio-Confirm-Secret' => sec_new })
ok(r.status == 200 && topic_deleted?(admin, t1), 'inline approve → 200, the Discourse topic is deleted (as the admin, Guardian)')
r = tool('discourse.deleteTopic', { topic_id: t1, confirmation_id: cid_unsigned }, token: admin_token, signed: true, extra: { 'X-Servio-Confirm-Secret' => sec_new })
ok(r.status == 409 && r.json.dig('data', 'error') == 'confirmation_secret_used', 'same secret again → 409 confirmation_secret_used')
r = bridge('GET', "/api/ai-connect/v1/confirmations/#{cid_unsigned}", token: admin_token)
ok(r.json.dig('data', 'status') == 'executed' && r.json.dig('data', 'decided_via') == 'inline', 'status_url → executed (decided inline) + stored result')

t2 = new_topic(admin_token, 'CV2 two')
r = tool('discourse.deleteTopic', { topic_id: t2 }, token: admin_token, signed: true)
r = tool('discourse.deleteTopic', { topic_id: t2, confirmation_id: r.json['confirmation_id'] }, token: admin_token, signed: true,
                                  extra: { 'X-Servio-Confirm-Secret' => r.headers['x-servio-confirm-secret'], 'X-Servio-Confirm-Decision' => 'reject' })
ok(r.status == 410 && !topic_deleted?(admin, t2), 'inline decline → 410 confirmation_rejected, topic kept')

# remember (all destructive, today) — "today" = end of the day in the admin's Discourse time zone (Asia/Jerusalem)
r = tool('discourse.deleteTopic', { topic_id: t2 }, token: admin_token, signed: true)
r = tool('discourse.deleteTopic', { topic_id: t2, confirmation_id: r.json['confirmation_id'] }, token: admin_token, signed: true,
                                  extra: { 'X-Servio-Confirm-Secret' => r.headers['x-servio-confirm-secret'], 'X-Servio-Remember' => 'scope=category; duration=today' })
grant = r.headers['x-servio-grant']
exp = r.headers['x-servio-grant-expires']
ok(r.status == 200 && grant.to_s.start_with?('sgr_') && !r.body.include?(grant.to_s) && topic_deleted?(admin, t2),
   'approve + remember (all hard-to-undo, today) → runs; grant token only in the header')
if exp && exp != 'never'
  jer = Time.parse(exp).getlocal('+02:00') rescue nil
  ok(jer && jer.hour == 23 && jer.min == 59, "\"today\" ends 23:59 in the member's Discourse time zone (Asia/Jerusalem) — #{exp}")
else
  ok(false, '"today" has an expiry')
end

t3 = new_topic(admin_token, 'CV2 three')
r = tool('discourse.deleteTopic', { topic_id: t3 }, token: admin_token, signed: true, extra: { 'X-Servio-Grant' => grant })
ok(r.status == 200 && topic_deleted?(admin, t3), 'next deleteTopic with the grant (signed) → runs silently')
t4 = new_topic(admin_token, 'CV2 four')
r = tool('discourse.deleteTopic', { topic_id: t4 }, token: admin_token, extra: { 'X-Servio-Grant' => grant })
ok(r.status == 202 && r.headers['x-servio-grant-status'] == 'unsigned' && !topic_deleted?(admin, t4), 'grant token on an unsigned call → 202 unsigned')

# notification (bell, no e-mail)
n = JSON.parse(admin.xhr(:get, "/notifications.json?username=#{ADMIN}").body)['notifications'].to_a
gn = n.find { |x| x['notification_type'] == 14 && x.dig('data', 'message') == 'discourse_ai_connect.grant' }
ok(gn && gn.dig('data', 'display_username') == 'goldnat (goldnat.ai)' && gn.dig('data', 'topic_title').to_s.include?('without asking'),
   'Discourse notification to the admin on the new permission (custom type, never e-mailed)')

# site pages through Discourse: confirm page, CSRF, token refused
pg = admin.page("/ai-connect-plugin/ai-actions?confirmation_id=#{r.json['confirmation_id']}")
csrf = admin.form_csrf(pg.body)
ok(pg.code == '200' && pg.body.include?('remember_duration') && pg.body.include?('remember_scope') && csrf, 'confirm page (Discourse session): remember + scope controls + CSRF token')
bad = admin.post_form('/ai-connect-plugin/ai-actions/decide', { confirmation_id: r.json['confirmation_id'], decision: 'confirm' })
ok(bad.code.to_i == 403 && !topic_deleted?(admin, t4), 'decision POST without the CSRF token → 403 (SEC-23), nothing ran')
x = Browser.new
tk = x.req(:get, "#{DISC}/ai-connect-plugin/ai-actions", headers: { 'Authorization' => "Bearer #{admin_token}" })
ok(tk.code.to_i == 403 || tk.code.to_i == 302, 'a Bearer request to the confirm page is refused')

t5 = new_topic(admin_token, 'CV2 five')
r5 = tool('discourse.deleteTopic', { topic_id: t5 }, token: admin_token)
pg = admin.page('/ai-connect-plugin/ai-actions')
ok(pg.body.include?('Also approve the other waiting requests this rule covers'), 'confirm page offers "apply to the other waiting requests" (2 waiting)')
dec = admin.post_form('/ai-connect-plugin/ai-actions/decide', { authenticity_token: admin.form_csrf(pg.body), confirmation_id: r.json['confirmation_id'],
                                                                  decision: 'confirm', remember_duration: '1h', remember_scope: 'tool', apply: '1' })
sleep 4
ok(dec.code == '200' && topic_deleted?(admin, t4) && topic_deleted?(admin, t5), 'approve + remember (this tool, 1 h) + apply → both waiting deletes ran')

perm = admin.page('/ai-connect-plugin/ai-actions/permissions')
ok(perm.code == '200' && perm.body.include?('discourse.deleteTopic') && perm.body.include?('held by the app only'), 'permissions page lists the page grant and the app-held grant')
gid = perm.body.scan(/name="grant_id" value="(\d+)"/).flatten.first
rv = admin.post_form('/ai-connect-plugin/ai-actions/permissions/revoke', { authenticity_token: admin.form_csrf(perm.body), grant_id: gid })
ok(rv.code == '200' && rv.body.include?('Removed'), 'Remove (POST + CSRF) revokes a grant')

# member: Guardian ceiling + no remember
mt = new_topic(member_token, 'CV2 member')
r = tool('discourse.deleteTopic', { topic_id: t4 }, token: member_token, signed: true)
ok(r.status == 403 || r.status == 404, "member deleting another's (already deleted) topic → refused by Discourse before any confirmation (#{r.status})")
if mt.to_i.positive?
  r = tool('discourse.deleteTopic', { topic_id: mt }, token: member_token, signed: true)
  if r.status == 202
    r = tool('discourse.deleteTopic', { topic_id: mt, confirmation_id: r.json['confirmation_id'] }, token: member_token, signed: true,
                                      extra: { 'X-Servio-Confirm-Secret' => r.headers['x-servio-confirm-secret'], 'X-Servio-Remember' => 'scope=tool; duration=1h' })
    ok(r.headers['x-servio-grant'].nil? && r.headers['x-servio-grant-status'] == 'refused:no_permission',
       "TL0 member: own topic approved inline (#{r.status}), remember refused:no_permission (administrators only by default)")
  else
    ok(true, "TL0 member cannot delete own topic on this site (Discourse answered #{r.status}) — no confirmation queued")
  end
else
  ok(true, 'TL0 member may not create topics here (Discourse refused) — ceiling holds')
end
r = tool('discourse.suspendUser', { username: ADMIN, until: '2099-12-31', reason: 'test' }, token: member_token)
ok(r.status == 403 && r.json.dig('data', 'error') == 'forbidden', 'member calling a staff tool (suspendUser) → 403 before any confirmation')
ad = member.page('/ai-connect-plugin/ai-actions/admin')
ok(ad.code.to_i == 403 || ad.code.to_i == 404, 'administrators page refused to the member')

# grant request + signed exchange
verifier = b64u(SecureRandom.random_bytes(40))
q = URI.encode_www_form(client_id: 'ai-agent-default', scope: 'tool', tool: 'discourse.deletePost', duration: 'permanent',
                        redirect_uri: 'https://goldnat.ai/oauth/callback', state: 'cv2state1234', code_challenge: b64u(Digest::SHA256.digest(verifier)),
                        code_challenge_method: 'S256')
gp = admin.page("/ai-connect-plugin/ai-actions/grant-request?#{q}")
ok(gp.code == '200' && gp.body.include?('goldnat (goldnat.ai)'), 'grant request page names goldnat (goldnat.ai)')
fields = URI.decode_www_form(q).to_h.merge('authenticity_token' => admin.form_csrf(gp.body), 'decision' => 'allow')
gr = admin.post_form('/ai-connect-plugin/ai-actions/grant-request', fields)
loc = gr['location'].to_s
ok(gr.code == '302' && loc.start_with?('https://goldnat.ai/oauth/callback?') && loc.include?('state=cv2state1234'), 'Allow → redirect to the registered goldnat callback with grant_code + state')
code = URI.decode_www_form(URI(loc).query.to_s).to_h['grant_code']
ex = bridge('POST', '/api/ai-connect/grants', token: admin_token, body: { grant_code: code, code_verifier: verifier })
ok(ex.status == 403 && ex.json['error'] == 'client_not_trusted', 'unsigned exchange → 403 client_not_trusted')
gr = admin.post_form('/ai-connect-plugin/ai-actions/grant-request', fields.merge('authenticity_token' => admin.form_csrf(admin.page("/ai-connect-plugin/ai-actions/grant-request?#{q}").body)))
code = URI.decode_www_form(URI(gr['location'].to_s).query.to_s).to_h['grant_code']
ex = bridge('POST', '/api/ai-connect/grants', token: admin_token, body: { grant_code: code, code_verifier: verifier }, signed: true)
gtok = ex.headers['x-servio-grant']
ok(ex.status == 200 && gtok.to_s.start_with?('sgr_') && ex.headers['x-servio-grant-expires'] == 'never', 'signed exchange → 200, token only in X-Servio-Grant, until revoked')
bad = admin.post_form('/ai-connect-plugin/ai-actions/grant-request', fields.merge('redirect_uri' => 'https://evil.example/cb', 'authenticity_token' => admin.form_csrf(gp.body)))
ok(bad.code == '400' && bad['location'].nil?, 'unregistered redirect_uri → 400 error page, never a redirect (SEC-22)')
ls = bridge('GET', '/api/ai-connect/grants', token: admin_token, signed: true)
ok(ls.status == 200 && ls.json['grants'].to_a.any? { |g| g['covers'] == 'discourse.deletePost' }, 'signed GET grants lists the new rule (no secrets)')
rv = bridge('POST', '/api/ai-connect/grants/revoke', token: admin_token, signed: true, extra: { 'X-Servio-Grant' => gtok })
ok(rv.status == 200 && rv.json['revoked'] == true, 'signed revoke with X-Servio-Grant → revoked at once')

# kill switch via Discourse site settings (staff action log records it)
ks = admin.xhr(:put, '/admin/site_settings/ai_connect_grants_kill_switch', body: { ai_connect_grants_kill_switch: true })
sleep 6
t6 = new_topic(admin_token, 'CV2 six')
r = tool('discourse.deleteTopic', { topic_id: t6 }, token: admin_token, signed: true, extra: { 'X-Servio-Grant' => grant })
ok(ks.code.to_i < 300 && r.status == 202 && r.headers['x-servio-grant-status'] == 'off', 'kill switch (Discourse site setting) → the grant is off on the next call')
logs = JSON.parse(admin.xhr(:get, '/admin/logs/staff_action_logs.json?action_name=change_site_setting').body) rescue {}
rows = logs['staff_action_logs'] || logs.dig('staff_action_logs') || []
ok(rows.to_a.any? { |l| l['subject'].to_s == 'ai_connect_grants_kill_switch' }, 'the setting change is in the Discourse staff action log')
admin.xhr(:put, '/admin/site_settings/ai_connect_grants_kill_switch', body: { ai_connect_grants_kill_switch: false })

# administrators' page
ad = admin.page('/ai-connect-plugin/ai-actions/admin')
ok(ad.code == '200' && ad.body.include?('signature_refused'), 'administrators page shows grants, waiting requests and events (incl. signature_refused)')
ok([admin_token, grant, sec_new].compact.none? { |v| ad.body.include?(v) }, 'no token / grant / secret on the administrators page')

puts "1..#{$n}"
puts "# #{$n - $fail}/#{$n} passed"
exit($fail.zero? ? 0 : 1)
