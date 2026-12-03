# frozen_string_literal: true

require_relative 'spec_helper'
require_relative '../lib/license_client'
require_relative '../lib/pro_loader'

# 1.2.12 licence hardening (audit findings #3 / #5 / #7, design 01M8YEJM9XCK8MD7739DT4R974 — same rules
# as Moodle core 2.2.15 and NodeBB 1.0.28): bounded fail-open (grace <= 72 h, same key + same product
# only), AICONNECT_EDITION only with AICONNECT_TEST_SERVER=1, periodic re-check rebuilds the registry.
RSpec.describe 'licence hardening 1.2.12' do
  lic = AiConnect::LicenseClient
  slug = 'discourse-moderator-ai-connect'
  h = 3600 * 1000
  env_keys = %w[AICONNECT_EDITION AICONNECT_TEST_SERVER AICONNECT_LICENSE_KEY AICONNECT_LICENSE_GRACE_HOURS]

  let(:store) { {} }
  let(:server) { { answer: nil, calls: 0 } } # answer nil = unreachable

  before do
    @saved_env = env_keys.to_h { |k| [k, ENV[k]] }
    env_keys.each { |k| ENV.delete(k) }
    allow(lic).to receive(:read_cache) { store['license_status'] && JSON.parse(store['license_status']) }
    allow(lic).to receive(:write_cache) do |status|
      store['license_status'] = JSON.generate(status.merge('checked_at' => lic.now_ms))
    end
    allow(lic).to receive(:call_server) do
      server[:calls] += 1
      server[:answer]
    end
  end

  after { @saved_env.each { |k, v| v.nil? ? ENV.delete(k) : ENV[k] = v } }

  def cache
    JSON.parse(store['license_status'])
  end

  def age(field, ms)
    c = cache
    c[field] = c[field].to_i - ms
    store['license_status'] = JSON.generate(c)
  end

  it 'licensed key for this product -> pro, success remembered' do
    ENV['AICONNECT_LICENSE_KEY'] = 'KEY-A'
    server[:answer] = { 'status' => 'valid', 'plugin_slug' => slug }
    expect(lic.resolve_edition).to eq('pro')
    expect(cache['last_valid_at']).to be > 0
    expect(cache['key_hash']).to eq(lic.key_hash('KEY-A'))
  end

  it 'no key -> free; invalid / other product -> free' do
    expect(lic.resolve_edition).to eq('free')
    ENV['AICONNECT_LICENSE_KEY'] = 'KEY-A'
    server[:answer] = { 'status' => 'invalid_key' }
    expect(lic.resolve_edition).to eq('free')
    store.clear
    server[:answer] = { 'status' => 'valid', 'plugin_slug' => 'nodebb-admin-ai-connect' }
    expect(lic.resolve_edition).to eq('free')
  end

  it 'fabricated key + server down, never validated -> free (was pro: error_cached)' do
    ENV['AICONNECT_LICENSE_KEY'] = 'FAKE-KEY'
    expect(lic.resolve_edition).to eq('free')
    expect(cache['status']).to eq('unreachable')
  end

  it 'an old error_cached verdict is not honoured' do
    ENV['AICONNECT_LICENSE_KEY'] = 'FAKE-KEY'
    store['license_status'] = JSON.generate('valid' => true, 'status' => 'error_cached', 'checked_at' => lic.now_ms,
                                            'key_hash' => lic.key_hash('FAKE-KEY'))
    expect(lic.resolve_edition).to eq('free')
  end

  it 'server down after a success of the same key -> pro inside 72 h, free after' do
    ENV['AICONNECT_LICENSE_KEY'] = 'KEY-A'
    server[:answer] = { 'status' => 'valid', 'plugin_slug' => slug }
    lic.resolve_edition
    age('checked_at', 25 * h)
    server[:answer] = nil
    expect(lic.resolve_edition).to eq('pro')
    age('last_valid_at', 73 * h)
    age('checked_at', 2 * h)
    expect(lic.resolve_edition).to eq('free')
  end

  it 'grace hours setting can lower (0 = off) but never raise above 72' do
    ENV['AICONNECT_LICENSE_KEY'] = 'KEY-A'
    server[:answer] = { 'status' => 'valid', 'plugin_slug' => slug }
    lic.resolve_edition
    age('checked_at', 25 * h)
    server[:answer] = nil
    ENV['AICONNECT_LICENSE_GRACE_HOURS'] = '0'
    expect(lic.resolve_edition).to eq('free')
    ENV['AICONNECT_LICENSE_GRACE_HOURS'] = '500'
    age('last_valid_at', 100 * h)
    age('checked_at', 2 * h)
    expect(lic.resolve_edition).to eq('free')
    ENV['AICONNECT_LICENSE_GRACE_HOURS'] = 'junk'
    expect(lic.grace_ms).to eq(72 * h)
  end

  it 'a definitive "no" ends the grace; another key starts from nothing' do
    ENV['AICONNECT_LICENSE_KEY'] = 'KEY-A'
    server[:answer] = { 'status' => 'valid', 'plugin_slug' => slug }
    lic.resolve_edition
    age('checked_at', 25 * h)
    server[:answer] = { 'status' => 'expired' }
    expect(lic.resolve_edition).to eq('free')
    age('checked_at', 25 * h)
    server[:answer] = nil
    expect(lic.resolve_edition).to eq('free')

    store.clear
    server[:answer] = { 'status' => 'valid', 'plugin_slug' => slug }
    lic.resolve_edition
    ENV['AICONNECT_LICENSE_KEY'] = 'KEY-B'
    server[:answer] = nil
    expect(lic.resolve_edition).to eq('free')
  end

  it 'after an outage the server is asked again after 1 h, not 24 h' do
    ENV['AICONNECT_LICENSE_KEY'] = 'KEY-A'
    lic.resolve_edition
    expect(lic.next_check_delay_ms).to eq(h)
    before_calls = server[:calls]
    lic.resolve_edition
    expect(server[:calls]).to eq(before_calls)
    age('checked_at', h + 1000)
    lic.resolve_edition
    expect(server[:calls]).to eq(before_calls + 1)
  end

  it 'AICONNECT_EDITION=pro counts only with AICONNECT_TEST_SERVER=1 (any other value -> licence decides)' do
    ENV['AICONNECT_EDITION'] = 'pro'
    expect(AiConnect::ProLoader.edition).to eq('free')
    ENV['AICONNECT_TEST_SERVER'] = 'true'
    expect(AiConnect::ProLoader.edition).to eq('free')
    ENV['AICONNECT_TEST_SERVER'] = '1'
    ENV['AICONNECT_EDITION'] = 'enterprise'
    expect(AiConnect::ProLoader.edition).to eq('free')
    ENV['AICONNECT_EDITION'] = 'PRO'
    expect(AiConnect::ProLoader.edition).to eq('pro')
    ENV.delete('AICONNECT_EDITION')
    expect(AiConnect::ProLoader.edition).to eq('free')
  end

  it 're-check: a revoked licence drops the Pro tools without a restart' do
    require_relative '../app'
    app = DiscourseAiConnect
    ENV['AICONNECT_LICENSE_KEY'] = 'KEY-A'
    server[:answer] = { 'status' => 'valid', 'plugin_slug' => slug }
    app.licence_recheck!
    expect(app.licence_edition).to eq('pro')
    pro_count = app.settings.module_registry.all_modules.size
    age('checked_at', 25 * h)
    server[:answer] = { 'status' => 'invalid_key' }
    app.instance_variable_set(:@licence_next_check_at, Time.now - 1)
    expect(app.licence_recheck_if_due).to be true
    expect(app.licence_edition).to eq('free')
    expect(app.settings.module_registry.all_modules.size).to eq(pro_count - 1)
    expect(app.licence_next_check_at).to be > Time.now + 3600
    # outage after the "no": still free, next check in 1 h
    age('checked_at', 25 * h)
    server[:answer] = nil
    app.instance_variable_set(:@licence_next_check_at, Time.now - 1)
    expect(app.licence_recheck_if_due).to be false
    expect(app.licence_edition).to eq('free')
    expect(app.licence_next_check_at).to be < Time.now + 3601
  ensure
    ENV['AICONNECT_EDITION'] = 'pro'
    ENV['AICONNECT_TEST_SERVER'] = '1'
    app&.licence_recheck!
  end
end
