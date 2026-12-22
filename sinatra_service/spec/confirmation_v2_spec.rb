require_relative 'spec_helper'
require 'openssl'
require 'tmpdir'

# User confirmation v2 + signed runtime (1.3.0) — CONFIRMATION-FLOW-SPEC §10–§18.
# Stub users: 1 admin · 2 alice (member) · 3 bob (moderator). The test key comes from a file written like
# bin/runtime-test-key does (env AI_CONNECT_RUNTIME_TEST_KEYS) — never from a request or a setting.
module ConfirmV2Support
  class RiskModule < AiConnect::ModuleBase
    class << self
      attr_accessor :runs
    end
    self.runs = []

    def module_name
      'qa2'
    end

    def register_tools
      register_tool :wipe, {
        description: 'Delete a thing', input_schema: { type: 'object', properties: { id: { type: 'integer' } } },
        required_scope: 'write', validation_schema: { required: { id: :integer }, optional: {} },
        confirmation: { required: true, risk: 'destructive', summary: 'Delete thing {id}' }
      }
      register_tool :purge, {
        description: 'Purge a thing', input_schema: { type: 'object', properties: { id: { type: 'integer' } } },
        required_scope: 'write', validation_schema: { required: { id: :integer }, optional: {} },
        confirmation: { required: true, risk: 'destructive', summary: 'Purge thing {id}' }
      }
      register_tool :refund, {
        description: 'Refund money', input_schema: { type: 'object', properties: { id: { type: 'integer' } } },
        required_scope: 'write', validation_schema: { required: { id: :integer }, optional: {} },
        confirmation: { required: true, risk: 'financial', summary: 'Refund order {id}' }
      }
      register_tool :peek, {
        description: 'Read a thing', input_schema: { type: 'object', properties: {} }, required_scope: 'read',
        validation_schema: { required: {}, optional: {} }
      }
    end

    %w[wipe purge refund].each do |t|
      define_method("execute_#{t}") do |params, ctx|
        self.class.runs << [t, params[:id], ctx[:confirmation] && ctx[:confirmation][:mode]]
        { done: t, id: params[:id] }
      end
    end

    def execute_peek(_params, _ctx)
      { ok: true }
    end
  end
end

RSpec.describe 'user confirmation v2 + signed runtime' do
  KEY = OpenSSL::PKey.generate_key('ED25519')
  KID = 'test-specv2key'

  before(:all) do
    DiscourseAiConnect.settings.module_registry.register(ConfirmV2Support::RiskModule.new, key: 'qa2-risk')
    @dir = Dir.mktmpdir('cv2')
    @keys_file = File.join(@dir, 'runtime-test-keys.json')
    now = Time.now.utc
    File.write(@keys_file, JSON.generate(keys: [{ runtime: 'goldnat', kid: KID,
                                                  x: Base64.urlsafe_encode64(KEY.public_to_der[-32, 32], padding: false),
                                                  created_at: (now - 60).iso8601, expires_at: (now + 3000).iso8601 }]))
    File.chmod(0o600, @keys_file)
    ENV['AI_CONNECT_RUNTIME_TEST_KEYS'] = @keys_file
  end

  after(:all) do
    DiscourseAiConnect.settings.module_registry.instance_variable_get(:@modules).reject! { |e| e[:key] == 'qa2-risk' }
    ENV.delete('AI_CONNECT_RUNTIME_TEST_KEYS')
    FileUtils.rm_rf(@dir)
  end

  # Site settings + who may grant, as the Discourse plugin's context endpoint would answer.
  let(:site) { { 'settings' => {}, 'grant_uids' => [1] } }

  before(:each) do
    ConfirmationStore.init_schema
    DB.conn.exec('TRUNCATE ai_connect_pending_actions, ai_connect_confirmation_events, ai_connect_autonomy_grants RESTART IDENTITY')
    DB.conn.exec('TRUNCATE ai_blocked_users') rescue nil
    ConfirmV2Support::RiskModule.runs = []
    @notes = []
    s = site
    AiConnect::SiteContext.fetcher = lambda do |uid|
      { 'settings' => s['settings'], 'user' => uid ? { 'id' => uid, 'may_grant' => s['grant_uids'].include?(uid), 'end_of_today' => Time.now.to_i + 3600, 'locale' => 'en' } : nil }
    end
    AiConnect::SiteContext.notifier = ->(p) { @notes << p; true }
    AiConnect::SiteContext.reset!
    AiConnect::RuntimeSignature.reset_log_limit!
    ENV.delete('DISCOURSE_AI_CONNECT_URL')
  end

  after(:each) do
    AiConnect::SiteContext.fetcher = nil
    AiConnect::SiteContext.notifier = nil
    AiConnect::SiteContext.reset!
  end

  let(:runs) { ConfirmV2Support::RiskModule.runs }
  let(:admin_token) { DB.save_tokens('ai-agent-default', 1, 'read write')[:access] }
  let(:member_token) { DB.save_tokens('ai-agent-default', 2, 'read write')[:access] }

  def b64u(bytes)
    Base64.urlsafe_encode64(bytes, padding: false)
  end

  def sign_headers(method, path, body, auth, host: 'example.org', ts: Time.now.to_i, nonce: nil, kid: KID, key: KEY)
    nonce ||= b64u(SecureRandom.random_bytes(16))
    msg = AiConnect::RuntimeSignature.canonical(method: method, host: host, path: path, ts: ts, nonce: nonce, body: body, authorization: auth)
    { 'X-Servio-Runtime' => 'goldnat', 'X-Servio-Runtime-Kid' => kid, 'X-Servio-Runtime-Ts' => ts.to_s,
      'X-Servio-Runtime-Nonce' => nonce, 'X-Servio-Runtime-Sig' => b64u(key.sign(nil, msg)) }
  end

  def clear_headers
    %w[Authorization X-Servio-Runtime X-Servio-Runtime-Kid X-Servio-Runtime-Ts X-Servio-Runtime-Nonce X-Servio-Runtime-Sig
       X-Servio-Confirm-Secret X-Servio-Confirm-Decision X-Servio-Remember X-Servio-Grant X-Discourse-Uid X-AI-Connect-Context].each { |h| header h, nil }
  end

  # A tool call; signed: true adds a valid signature. extra = more request headers. sign_body / sign_auth tamper.
  def call(name, args, token: member_token, signed: false, extra: {}, sign_body: nil, sign_auth: nil, sign_path: nil, sign_host: 'example.org', ts: Time.now.to_i, nonce: nil, kid: KID)
    clear_headers
    body = args.to_json
    path = "/api/ai-connect/v1/tools/#{name}"
    auth = "Bearer #{token}"
    header 'Authorization', auth
    header 'Content-Type', 'application/json'
    if signed
      sign_headers('POST', sign_path || path, sign_body || body, sign_auth || auth, host: sign_host, ts: ts, nonce: nonce, kid: kid).each { |k, v| header k, v }
    end
    extra.each { |k, v| header k, v }
    post path, body
    JSON.parse(last_response.body)
  end

  def events(name)
    DB.conn.exec_params('SELECT * FROM ai_connect_confirmation_events WHERE event=$1 ORDER BY id', [name]).to_a
  end

  def secret
    last_response.headers['X-Servio-Confirm-Secret']
  end

  def page_post(path, body, uid:, ctx: nil)
    clear_headers
    header 'X-Discourse-Uid', uid.to_s
    header 'Content-Type', 'application/json'
    header 'X-AI-Connect-Context', Base64.strict_encode64(JSON.generate(ctx)) if ctx
    post path, body.to_json
    last_response
  end

  describe 'manifest' do
    it 'advertises confirmation v2: inline, grants, runtime_signature (goldnat) and the goldnat label' do
      get '/api/ai-connect/manifest'
      m = JSON.parse(last_response.body)
      c = m['confirmation']
      expect(m['version']).to eq(DiscourseAiConnect::PLUGIN_VERSION) # 1.4.0: the bridge's own version
      expect(c['version']).to eq(2)
      expect(c['inline']['secret_header']).to eq('X-Servio-Confirm-Secret')
      expect(c['grants']['financial_scopes']).to eq(['tool'])
      expect(c['grants']['durations']).to eq(%w[once 1h today conversation permanent])
      expect(c['grants']['scopes']).to eq(['tool', 'category:destructive'])
      expect(c['grants']['request_url']).to end_with('/ai-connect-plugin/ai-actions/grant-request')
      expect(c['grants']['exchange_url']).to end_with('/api/ai-connect/grants')
      expect(c['runtime_signature']).to include('version' => 'servio-runtime-v1', 'required' => true, 'runtimes' => ['goldnat'],
                                                'max_skew_seconds' => 300, 'nonce_ttl_seconds' => 600)
      expect(c['client_labels']['goldnat']).to eq('goldnat (goldnat.ai)')
      expect(m['auth']['registered_clients']['goldnat']).to eq('goldnat (goldnat.ai)')
      expect(m['tools'].find { |t| t['name'] == 'qa2.refund' }['risk']).to eq('financial')
    end

    it 'trusted apps empty → runtimes [] ; permanent off → no "permanent" duration' do
      site['settings'] = { 'trusted_runtimes' => '', 'permanent_enabled' => false }
      get '/api/ai-connect/manifest'
      c = JSON.parse(last_response.body)['confirmation']
      expect(c['runtime_signature']['runtimes']).to eq([])
      expect(c['grants']['durations']).not_to include('permanent')
    end
  end

  describe 'runtime signature' do
    it 'unsigned call → 202, no secret, confirm=true ignored, nothing ran' do
      j = call('qa2.wipe', { id: 1, confirm: true })
      expect(last_response.status).to eq(202)
      expect(secret).to be_nil
      expect(j['inline_approval']).to be(false)
      expect(last_response.headers['Cache-Control']).to eq('no-store')
      expect(runs).to be_empty
    end

    it 'signed call → 202 + one-time secret in the header (never in the body), label goldnat (goldnat.ai)' do
      j = call('qa2.wipe', { id: 1 }, signed: true)
      expect(last_response.status).to eq(202)
      expect(secret).to match(/\Acsec_[A-Za-z0-9_-]{43}\z/)
      expect(last_response.body).not_to include(secret)
      expect(j['inline_approval']).to be(true)
      expect(j['client_label']).to eq('goldnat (goldnat.ai)')
      row = ConfirmationStore.find(j['confirmation_id'])
      expect(row['runtime']).to eq('goldnat')
      expect(row['secret_hash']).to eq(AiConnect::ConfirmPolicy.hash_secret(secret))
    end

    { 'tampered body' => { sign_body: '{"id":2}' }, 'tampered Authorization' => { sign_auth: 'Bearer other' },
      'stale timestamp' => { ts: Time.now.to_i - 400 }, 'unknown kid' => { kid: 'test-nokey0000' } }.each do |label, opt|
      it "#{label} → handled as unsigned (no secret) + one signature_refused log without secrets" do
        call('qa2.wipe', { id: 1 }, signed: true, **opt)
        expect(last_response.status).to eq(202)
        expect(secret).to be_nil
        ev = events('signature_refused')
        expect(ev.size).to eq(1)
        expect(ev.first['detail']).not_to include('Bearer')
      end
    end

    it 'replayed nonce → the second call is unsigned (nonce table)' do
      n = b64u(SecureRandom.random_bytes(16))
      call('qa2.wipe', { id: 1 }, signed: true, nonce: n)
      expect(secret).not_to be_nil
      call('qa2.wipe', { id: 1 }, signed: true, nonce: n)
      expect(secret).to be_nil
      expect(JSON.parse(events('signature_refused').last['detail'])['reason']).to eq('replay')
    end

    it 'subfolder install behind a proxy: signed for the public host + /discourse path is accepted' do
      ENV['DISCOURSE_AI_CONNECT_URL'] = 'https://forum.example/discourse'
      call('qa2.wipe', { id: 1 }, signed: true, sign_host: 'forum.example', sign_path: '/discourse/api/ai-connect/v1/tools/qa2.wipe')
      expect(secret).not_to be_nil
      call('qa2.wipe', { id: 1 }, signed: true, sign_host: 'evil.example', sign_path: '/discourse/api/ai-connect/v1/tools/qa2.wipe')
      expect(secret).to be_nil
    ensure
      ENV.delete('DISCOURSE_AI_CONNECT_URL')
    end

    it 'goldnat removed from trusted apps → a valid signature is not trusted' do
      site['settings'] = { 'trusted_runtimes' => '' }
      call('qa2.wipe', { id: 1 }, signed: true)
      expect(secret).to be_nil
    end

    it 'a test key file that is group/world-writable is ignored' do
      File.chmod(0o666, ENV['AI_CONNECT_RUNTIME_TEST_KEYS'])
      call('qa2.wipe', { id: 1 }, signed: true)
      expect(secret).to be_nil
    ensure
      File.chmod(0o600, ENV['AI_CONNECT_RUNTIME_TEST_KEYS'])
    end

    it 'the pinned goldnat production key is shipped (kid = first 16 hex of sha256(x))' do
      k = AiConnect::RuntimeSignature::PINNED['goldnat'].first
      expect(k['kid']).to eq('d441e5ef4fe2046d')
      expect(AiConnect::RuntimeSignature.kid_of(k['x'])).to eq(k['kid'])
      expect(AiConnect::RuntimeSignature.public_key(k['x'])).not_to be_nil
    end

    it 'key refresh: published keys are validated (kid must match x) and a failure keeps the pinned key' do
      good = AiConnect::RuntimeSignature::PINNED['goldnat'].first
      AiConnect::RuntimeSignature.fetch_impl = -> { [good] }
      doc = AiConnect::RuntimeSignature.refresh('goldnat', 'spec')
      expect(doc['keys'].map { |k| k['kid'] }).to eq(['d441e5ef4fe2046d'])
      expect(AiConnect::RuntimeSignature.valid_key_entry?('kid' => 'abcd', 'x' => good['x'])).to be(false)
      AiConnect::RuntimeSignature.fetch_impl = -> { raise 'down' }
      doc = AiConnect::RuntimeSignature.refresh('goldnat', 'spec')
      expect(doc['failed_at']).to be_a(Integer)
      expect(AiConnect::RuntimeSignature.keys_for('goldnat', nil).map { |k| k['kid'] }).to include('d441e5ef4fe2046d')
    ensure
      AiConnect::RuntimeSignature.fetch_impl = nil
    end
  end

  describe 'inline decision' do
    def pending_signed(tool = 'qa2.wipe', args = { id: 1 }, token: member_token)
      j = call(tool, args, token: token, signed: true)
      [j['confirmation_id'], secret]
    end

    def decide_inline(tool, args, cid, sec, decision: nil, remember: nil, token: member_token, signed: true)
      extra = { 'X-Servio-Confirm-Secret' => sec }
      extra['X-Servio-Confirm-Decision'] = decision if decision
      extra['X-Servio-Remember'] = remember if remember
      call(tool, args.merge(confirmation_id: cid), token: token, signed: signed, extra: extra)
    end

    it 'approve → 200, runs exactly once; the same secret again → 409 confirmation_secret_used' do
      cid, sec = pending_signed
      j = decide_inline('qa2.wipe', { id: 1 }, cid, sec)
      expect(last_response.status).to eq(200)
      expect(j['data']['done']).to eq('wipe')
      expect(j['data']['confirmation']['decided']).to eq('inline')
      expect(runs).to eq([['wipe', 1, 'confirmed']])
      decide_inline('qa2.wipe', { id: 1 }, cid, sec)
      expect(last_response.status).to eq(409)
      expect(JSON.parse(last_response.body)['data']['error']).to eq('confirmation_secret_used')
      expect(runs.size).to eq(1)
      expect(ConfirmationStore.find(cid)['decided_via']).to eq('inline')
    end

    it 'decline → 410 confirmation_rejected, nothing ran' do
      cid, sec = pending_signed
      decide_inline('qa2.wipe', { id: 1 }, cid, sec, decision: 'reject')
      expect(last_response.status).to eq(410)
      expect(runs).to be_empty
    end

    it 'rotated secret: a new 202 for the same request replaces the old one (403 confirmation_secret_invalid)' do
      cid, old = pending_signed
      cid2, fresh = pending_signed
      expect(cid2).to eq(cid)
      decide_inline('qa2.wipe', { id: 1 }, cid, old)
      expect(last_response.status).to eq(403)
      expect(runs).to be_empty
      decide_inline('qa2.wipe', { id: 1 }, cid, fresh)
      expect(last_response.status).to eq(200)
    end

    it 'secret on an unsigned call → 403 confirmation_secret_not_allowed' do
      cid, sec = pending_signed
      decide_inline('qa2.wipe', { id: 1 }, cid, sec, signed: false)
      expect(last_response.status).to eq(403)
      expect(JSON.parse(last_response.body)['data']['error']).to eq('confirmation_secret_not_allowed')
      expect(runs).to be_empty
    end

    it 'other arguments → 409 confirmation_mismatch; other user → 404' do
      cid, sec = pending_signed
      decide_inline('qa2.wipe', { id: 2 }, cid, sec)
      expect(last_response.status).to eq(409)
      decide_inline('qa2.wipe', { id: 1 }, cid, sec, token: admin_token)
      expect(last_response.status).to eq(404)
      expect(runs).to be_empty
    end

    it 'approve + remember (tool, 1h) → grant token ONLY in X-Servio-Grant; next signed call with it runs silently' do
      cid, sec = pending_signed('qa2.wipe', { id: 1 }, token: admin_token)
      j = decide_inline('qa2.wipe', { id: 1 }, cid, sec, remember: 'scope=tool; duration=1h', token: admin_token)
      expect(last_response.status).to eq(200)
      tok = last_response.headers['X-Servio-Grant']
      expect(tok).to match(/\Asgr_[A-Za-z0-9_-]{43}\z/)
      expect(last_response.body).not_to include(tok)
      expect(last_response.headers['X-Servio-Grant-Expires']).not_to eq('never')
      expect(j['data']['confirmation']['grant']['scope']).to eq('tool')
      g = ConfirmationStore.list_grants(1).first
      expect(g['token_hash']).to eq(AiConnect::ConfirmPolicy.hash_secret(tok))
      expect(g['runtime']).to eq('goldnat')
      expect(@notes.map { |n| n[:uid] }).to eq([1])
      expect(@notes.first[:text]).to include('goldnat (goldnat.ai)')
      call('qa2.wipe', { id: 5 }, token: admin_token, signed: true, extra: { 'X-Servio-Grant' => tok })
      expect(last_response.status).to eq(200)
      expect(runs.last).to eq(['wipe', 5, 'autonomous'])
      # unsigned call with the token → 202 + X-Servio-Grant-Status: unsigned
      call('qa2.wipe', { id: 6 }, token: admin_token, extra: { 'X-Servio-Grant' => tok })
      expect(last_response.status).to eq(202)
      expect(last_response.headers['X-Servio-Grant-Status']).to eq('unsigned')
      # another tool → not_covering
      call('qa2.purge', { id: 6 }, token: admin_token, signed: true, extra: { 'X-Servio-Grant' => tok })
      expect(last_response.status).to eq(202)
      expect(last_response.headers['X-Servio-Grant-Status']).to eq('not_covering')
      # another connection → other_client
      other = DB.save_tokens('chatgpt', 1, 'read write')[:access]
      call('qa2.wipe', { id: 7 }, token: other, signed: true, extra: { 'X-Servio-Grant' => tok })
      expect(last_response.headers['X-Servio-Grant-Status']).to eq('other_client')
      expect(events('grant_token_refused').size).to eq(1)
    end

    it 'category scope covers another destructive tool, never a financial one; financial by category is refused' do
      cid, sec = pending_signed('qa2.wipe', { id: 1 }, token: admin_token)
      decide_inline('qa2.wipe', { id: 1 }, cid, sec, remember: 'scope=category; duration=1h', token: admin_token)
      tok = last_response.headers['X-Servio-Grant']
      call('qa2.purge', { id: 2 }, token: admin_token, signed: true, extra: { 'X-Servio-Grant' => tok })
      expect(last_response.status).to eq(200)
      call('qa2.refund', { id: 3 }, token: admin_token, signed: true, extra: { 'X-Servio-Grant' => tok })
      expect(last_response.status).to eq(202)
      expect(last_response.headers['X-Servio-Grant-Status']).to eq('not_covering')
      cid, sec = [JSON.parse(last_response.body)['confirmation_id'], secret]
      decide_inline('qa2.refund', { id: 3 }, cid, sec, remember: 'scope=category; duration=1h', token: admin_token)
      expect(last_response.status).to eq(200)
      expect(last_response.headers['X-Servio-Grant-Status']).to eq('refused:financial_per_tool_only')
      expect(runs.map(&:first)).to eq(%w[wipe purge refund])
    end

    it 'permanent: "until I revoke it" off → existing permanent grants stop (off) and new ones are refused' do
      cid, sec = pending_signed('qa2.wipe', { id: 1 }, token: admin_token)
      decide_inline('qa2.wipe', { id: 1 }, cid, sec, remember: 'scope=tool; duration=permanent', token: admin_token)
      tok = last_response.headers['X-Servio-Grant']
      expect(last_response.headers['X-Servio-Grant-Expires']).to eq('never')
      site['settings'] = { 'permanent_enabled' => false }
      AiConnect::SiteContext.reset!
      call('qa2.wipe', { id: 2 }, token: admin_token, signed: true, extra: { 'X-Servio-Grant' => tok })
      expect(last_response.status).to eq(202)
      expect(last_response.headers['X-Servio-Grant-Status']).to eq('off')
      cid, sec = [JSON.parse(last_response.body)['confirmation_id'], secret]
      decide_inline('qa2.wipe', { id: 2 }, cid, sec, remember: 'scope=tool; duration=permanent', token: admin_token)
      expect(last_response.headers['X-Servio-Grant-Status']).to eq('refused:permanent_off')
    end

    it 'kill switch → grants off, nothing runs without asking; never-list → remember refused' do
      cid, sec = pending_signed('qa2.wipe', { id: 1 }, token: admin_token)
      decide_inline('qa2.wipe', { id: 1 }, cid, sec, remember: 'scope=tool; duration=1h', token: admin_token)
      tok = last_response.headers['X-Servio-Grant']
      site['settings'] = { 'kill_switch' => true }
      AiConnect::SiteContext.reset!
      call('qa2.wipe', { id: 2 }, token: admin_token, signed: true, extra: { 'X-Servio-Grant' => tok })
      expect(last_response.headers['X-Servio-Grant-Status']).to eq('off')
      site['settings'] = { 'never_tools' => 'qa2.*' }
      AiConnect::SiteContext.reset!
      cid, sec = [JSON.parse(last_response.body)['confirmation_id'], secret]
      decide_inline('qa2.wipe', { id: 2 }, cid, sec, remember: 'scope=tool; duration=1h', token: admin_token)
      expect(last_response.status).to eq(200)
      expect(last_response.headers['X-Servio-Grant-Status']).to eq('refused:never_list')
    end

    it 'a member (not in the allowed groups) may approve inline, but "remember" is refused (no_permission)' do
      cid, sec = pending_signed
      decide_inline('qa2.wipe', { id: 1 }, cid, sec, remember: 'scope=tool; duration=1h')
      expect(last_response.status).to eq(200)
      expect(last_response.headers['X-Servio-Grant']).to be_nil
      expect(last_response.headers['X-Servio-Grant-Status']).to eq('refused:no_permission')
      expect(runs).to eq([['wipe', 1, 'confirmed']])
    end

    it 'a grant stops at once when the member leaves the allowed groups (off)' do
      site['grant_uids'] = [1, 2]
      cid, sec = pending_signed
      decide_inline('qa2.wipe', { id: 1 }, cid, sec, remember: 'scope=tool; duration=1h')
      tok = last_response.headers['X-Servio-Grant']
      expect(tok).not_to be_nil
      site['grant_uids'] = [1]
      AiConnect::SiteContext.reset!
      call('qa2.wipe', { id: 9 }, signed: true, extra: { 'X-Servio-Grant' => tok })
      expect(last_response.headers['X-Servio-Grant-Status']).to eq('off')
    end
  end

  describe 'permission ceiling' do
    it 'a read-only token never reaches the gate (insufficient_scope), nothing queued' do
      ro = DB.save_tokens('ai-agent-default', 2, 'read')[:access]
      call('qa2.wipe', { id: 1 }, token: ro, signed: true)
      expect(last_response.status).to eq(403)
      expect(ConfirmationStore.pending_for_user(2)).to be_empty
    end

    it 'a blocked member is refused before any confirmation' do
      DB.block_user(2, 1)
      call('qa2.wipe', { id: 1 }, signed: true)
      expect(last_response.status).to eq(403)
      expect(ConfirmationStore.pending_for_user(2)).to be_empty
    end

    it 'a forged admission (hand-made confirmed_execution) is refused by the gate' do
      out = DiscourseApi.as_user('alice') do
        DiscourseAiConnect.settings.module_registry.execute('qa2.wipe', { 'id' => 3 },
                                                            uid: 2, scope: 'read write', client_id: 'x',
                                                            confirmed_execution: { tool: 'qa2.wipe', args_hash: AiConnect::Confirmation.args_hash('qa2.wipe', { id: 3 }) })
      end
      expect(out[:error]).to eq('confirmation_mismatch')
      expect(runs).to be_empty
    end
  end

  describe 'site pages' do
    let(:ctx_admin) { { 'settings' => {}, 'user' => { 'id' => 1, 'may_grant' => true, 'admin' => true, 'end_of_today' => Time.now.to_i + 600 } } }

    it 'confirm page: remember controls + scope (hidden for money) + apply count; approve and remember + apply runs the others' do
      call('qa2.wipe', { id: 1 }, token: admin_token)
      a = JSON.parse(last_response.body)['confirmation_id']
      call('qa2.purge', { id: 2 }, token: admin_token)
      call('qa2.refund', { id: 3 }, token: admin_token)
      clear_headers
      header 'X-Discourse-Uid', '1'
      header 'X-AI-Connect-CSRF', 'csrf-xyz'
      get '/api/ai-connect/confirmations/page', confirmation_id: a
      html = last_response.body
      expect(html).to include('name="remember_duration"', 'value="permanent"', 'name="remember_scope"', 'csrf-xyz')
      expect(html).to include('Also approve the other waiting requests this rule covers (1)')
      r = page_post('/api/ai-connect/confirmations/decide', { confirmation_id: a, decision: 'confirm', remember_duration: '1h',
                                                              remember_scope: 'category', apply: '1' }, uid: 1, ctx: ctx_admin)
      expect(r.status).to eq(200)
      expect(r.body).to include('Also approved 1 other waiting request')
      expect(runs.map(&:first).sort).to eq(%w[purge wipe])
      expect(ConfirmationStore.pending_for_user(1).map { |x| x['tool'] }).to eq(['qa2.refund'])
      g = ConfirmationStore.list_grants(1).first
      expect([g['scope'], g['token_hash'], g['granted_via']]).to eq(['category:destructive', nil, 'confirm_page'])
      # notification handed back to Discourse in a response header (the bridge never calls into a busy Discourse)
      notes = JSON.parse(Base64.strict_decode64(r.headers['X-AI-Connect-Notify']))
      expect(notes.first['uid']).to eq(1)
    end

    it 'permissions page lists the grant; Remove revokes it (CSRF form); the next call asks again' do
      site['grant_uids'] = [1, 2]
      call('qa2.wipe', { id: 1 })
      a = JSON.parse(last_response.body)['confirmation_id']
      page_post('/api/ai-connect/confirmations/decide', { confirmation_id: a, decision: 'confirm', remember_duration: 'permanent' }, uid: 2)
      call('qa2.wipe', { id: 2 })
      expect(last_response.status).to eq(200)
      clear_headers
      header 'X-Discourse-Uid', '2'
      get '/api/ai-connect/confirmations/permissions'
      expect(last_response.body).to include('qa2.wipe', 'permissions/revoke')
      g = ConfirmationStore.list_grants(2).first
      page_post('/api/ai-connect/confirmations/permissions/revoke', { grant_id: g['id'] }, uid: 2)
      expect(last_response.body).to include('Removed')
      call('qa2.wipe', { id: 3 })
      expect(last_response.status).to eq(202)
    end

    it 'pages need the Discourse proxy (shared secret) — a direct request is refused' do
      clear_headers
      header PROXY_SECRET_HEADER_NAME, nil
      header 'X-Discourse-Uid', '1'
      post '/api/ai-connect/confirmations/decide', { confirmation_id: 'conf_x', decision: 'confirm' }.to_json
      expect(last_response.status).to eq(403)
    end

    it 'v1 "do not ask again" rows of members are migrated but not in force (administrators only by default)' do
      DB.conn.exec_params('INSERT INTO ai_connect_autonomy_grants (uid, tool, client_id, created_at) VALUES (2, $1, $2, $3)',
                          ['qa2.wipe', 'ai-agent-default', Time.now.to_i])
      ConfirmationStore.init_schema
      expect(ConfirmationStore.list_grants(2).first['granted_via']).to eq('v1_confirm_page')
      call('qa2.wipe', { id: 1 })
      expect(last_response.status).to eq(202)
      site['grant_uids'] = [1, 2]
      AiConnect::SiteContext.reset!
      call('qa2.wipe', { id: 1 })
      expect(last_response.status).to eq(200)
    end

    it 'administrators page: admins only; revoke any grant' do
      cid, sec = [call('qa2.wipe', { id: 1 }, token: admin_token, signed: true)['confirmation_id'], secret]
      call('qa2.wipe', { id: 1, confirmation_id: cid }, token: admin_token, signed: true,
                                                        extra: { 'X-Servio-Confirm-Secret' => sec, 'X-Servio-Remember' => 'scope=tool; duration=1h' })
      clear_headers
      header 'X-Discourse-Uid', '2'
      get '/api/ai-connect/confirmations/admin'
      expect(last_response.status).to eq(403)
      g = ConfirmationStore.list_grants(1).first
      r = page_post('/api/ai-connect/confirmations/admin', { op: 'revoke_grant', grant_id: g['id'] }, uid: 1, ctx: ctx_admin)
      expect(r.status).to eq(200)
      expect(ConfirmationStore.list_grants(1)).to be_empty
    end
  end

  describe 'grant request + grants API' do
    let(:verifier) { b64u(SecureRandom.random_bytes(40)) }
    let(:challenge) { b64u(Digest::SHA256.digest(verifier)) }

    def gr_query(extra = {})
      { client_id: 'ai-agent-default', scope: 'tool', tool: 'qa2.wipe', duration: '1h', redirect_uri: 'https://goldnat.ai/oauth/callback',
        state: 'state-12345678', code_challenge: challenge, code_challenge_method: 'S256' }.merge(extra)
    end

    def signed_api(method, path, body, token:, signed: true, extra: {})
      clear_headers
      auth = "Bearer #{token}"
      header 'Authorization', auth
      header 'Content-Type', 'application/json'
      raw = body ? body.to_json : ''
      sign_headers(method, path, raw, auth).each { |k, v| header k, v } if signed
      extra.each { |k, v| header k, v }
      method == 'GET' ? get(path) : post(path, raw)
      last_response
    end

    it 'request page → Allow → redirect with grant_code; signed exchange → token only in the header; list; revoke' do
      admin_token
      clear_headers
      header 'X-Discourse-Uid', '1'
      get '/api/ai-connect/confirmations/grant-request', gr_query
      expect(last_response.status).to eq(200)
      expect(last_response.body).to include('goldnat (goldnat.ai)', 'value="allow"')
      r = page_post('/api/ai-connect/confirmations/grant-request', gr_query(decision: 'allow'), uid: 1)
      expect(r.status).to eq(302)
      loc = URI(r.headers['Location'])
      expect("#{loc.scheme}://#{loc.host}#{loc.path}").to eq('https://goldnat.ai/oauth/callback')
      q = URI.decode_www_form(loc.query).to_h
      expect(q['state']).to eq('state-12345678')
      code = q['grant_code']

      unsigned = signed_api('POST', '/api/ai-connect/grants', { grant_code: code, code_verifier: verifier }, token: admin_token, signed: false)
      expect(unsigned.status).to eq(403)
      expect(JSON.parse(unsigned.body)['error']).to eq('client_not_trusted')

      bad = signed_api('POST', '/api/ai-connect/grants', { grant_code: code, code_verifier: b64u(SecureRandom.random_bytes(40)) }, token: admin_token)
      expect(bad.status).to eq(400)
      # the code was used by the failed attempt (single use) → make a new one
      r = page_post('/api/ai-connect/confirmations/grant-request', gr_query(decision: 'allow'), uid: 1)
      code = URI.decode_www_form(URI(r.headers['Location']).query).to_h['grant_code']
      ok = signed_api('POST', '/api/ai-connect/grants', { grant_code: code, code_verifier: verifier }, token: admin_token)
      expect(ok.status).to eq(200)
      tok = ok.headers['X-Servio-Grant']
      expect(tok).to start_with('sgr_')
      expect(ok.body).not_to include(tok)
      again = signed_api('POST', '/api/ai-connect/grants', { grant_code: code, code_verifier: verifier }, token: admin_token)
      expect(again.status).to eq(400)

      list = signed_api('GET', '/api/ai-connect/grants', nil, token: admin_token)
      expect(JSON.parse(list.body)['grants'].map { |g| g['covers'] }).to eq(['qa2.wipe'])

      call('qa2.wipe', { id: 4 }, token: admin_token, signed: true, extra: { 'X-Servio-Grant' => tok })
      expect(last_response.status).to eq(200)
      rv = signed_api('POST', '/api/ai-connect/grants/revoke', nil, token: admin_token, extra: { 'X-Servio-Grant' => tok })
      expect(rv.status).to eq(200)
      call('qa2.wipe', { id: 4 }, token: admin_token, signed: true, extra: { 'X-Servio-Grant' => tok })
      expect(last_response.status).to eq(202)
      expect(last_response.headers['X-Servio-Grant-Status']).to eq('revoked')
    end

    it 'an unregistered redirect_uri → 400 error page, never a redirect; Don\'t allow → error=access_denied' do
      admin_token
      r = page_post('/api/ai-connect/confirmations/grant-request', gr_query(redirect_uri: 'https://evil.example/cb', decision: 'allow'), uid: 1)
      expect(r.status).to eq(400)
      expect(r.headers['Location']).to be_nil
      r = page_post('/api/ai-connect/confirmations/grant-request', gr_query(decision: 'deny'), uid: 1)
      expect(r.status).to eq(302)
      expect(r.headers['Location']).to include('error=access_denied', 'state=state-12345678')
    end

    it 'a member without the grant right sees the refusal and cannot get a code' do
      member_token
      r = page_post('/api/ai-connect/confirmations/grant-request', gr_query(decision: 'allow'), uid: 2)
      expect(r.status).to eq(403)
      expect(r.headers['Location']).to be_nil
    end
  end
end
