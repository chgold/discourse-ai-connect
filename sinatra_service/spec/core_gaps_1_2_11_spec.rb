require_relative 'spec_helper'

# 1.2.11 — gaps found while building the Goldnat AI Assistant for Discourse
# (AgentLog WORK-DISCOURSE-CORE-GAPS-FROM-ASSISTANT-2026-12-03).
RSpec.describe 'core gaps 1.2.11' do
  around { |ex| DiscourseApi.as_user('member') { ex.run } }

  let(:ctx) { { scope: 'read', uid: 2 } }
  let(:stream) { (101..145).to_a } # 45 posts the member may see
  let(:topic) do
    { 'id' => 9, 'title' => 'Long', 'posts_count' => 45, 'archetype' => 'regular',
      'post_stream' => { 'stream' => stream,
                         'posts' => stream.first(20).map { |id| { 'id' => id, 'post_number' => id - 100, 'created_at' => "t#{id}", 'cooked' => "p#{id}", 'username' => 'u' } } } }
  end
  let(:asked) { [] }

  before do
    allow(DiscourseApi).to receive(:get) do |path|
      asked << path
      if path == '/t/9.json' then topic
      elsif path.start_with?('/t/9/posts.json?')
        ids = path.scan(/post_ids\[\]=(\d+)/).flatten.map(&:to_i)
        { 'post_stream' => { 'posts' => ids.map { |id| { 'id' => id, 'post_number' => id - 100, 'created_at' => "t#{id}", 'cooked' => "p#{id}", 'username' => 'u' } } } }
      elsif path == '/t/7.json' then { 'id' => 7, 'title' => 'PM', 'posts_count' => 1, 'archetype' => 'private_message', 'post_stream' => { 'stream' => [1], 'posts' => [{ 'id' => 1 }] } }
      elsif path.start_with?('/search.json')
        { 'topics' => [{ 'id' => 7, 'title' => 'PM', 'archetype' => 'private_message' }, { 'id' => 9, 'title' => 'Long', 'archetype' => 'regular' }],
          'posts' => [{ 'id' => 1, 'topic_id' => 7, 'blurb' => 'b' }, { 'id' => 120, 'topic_id' => 9, 'blurb' => 'c' }] }
      else {}
      end
    end
  end

  describe 'G3 getTopic / getTopicPostsRange page through the whole stream' do
    it 'getTopic default = first 20 from the loaded page, next_offset 20, no extra call' do
      r = AiConnect::Modules::CoreModule.new.execute_tool('getTopic', { topic_id: 9 }, ctx)
      expect(r[:posts].length).to eq(20)
      expect(r[:next_offset]).to eq(20)
      expect(r[:posts].first).to include(post_number: 1, created_at: 't101')
      expect(asked.grep(%r{/posts\.json})).to be_empty
    end

    it 'getTopic offset 40 loads posts 41-45 with /t/{id}/posts.json?post_ids[]' do
      r = AiConnect::Modules::CoreModule.new.execute_tool('getTopic', { topic_id: 9, offset: 40, limit: 10 }, ctx)
      expect(r[:posts].map { |p| p[:id] }).to eq((141..145).to_a)
      expect(r[:next_offset]).to be_nil
      expect(asked.grep(%r{/t/9/posts\.json})).not_to be_empty
    end

    it 'getTopicPostsRange beyond the first page returns posts (it returned nothing before)' do
      r = AiConnect::Modules::ContentModule.new.execute_tool('getTopicPostsRange', { topic_id: 9, offset: 25, limit: 5 }, ctx)
      expect(r[:returned]).to eq(5)
      expect(r[:posts].first[:post_number]).to eq(26)
    end
  end

  describe 'G5 private messages are flagged' do
    it 'getTopic says is_private_message' do
      r = AiConnect::Modules::CoreModule.new.execute_tool('getTopic', { topic_id: 7 }, ctx)
      expect(r).to include(archetype: 'private_message', is_private_message: true)
    end

    it 'search topics and posts carry the flag' do
      r = AiConnect::Modules::ContentModule.new.execute_tool('searchPosts', { query: 'x' }, ctx)
      expect(r[:topics].find { |t| t[:id] == 7 }[:is_private_message]).to be true
      expect(r[:posts].find { |p| p[:id] == 1 }[:is_private_message]).to be true
      expect(r[:posts].find { |p| p[:id] == 120 }[:is_private_message]).to be false
    end
  end

  describe 'G2 manifest entries say required_scope / read_only' do
    it 'every tool entry has required_scope and read_only' do
      entries = AiConnect::Modules::CoreModule.new.manifest_tools(scope: 'read')
      expect(entries).to all(include(:required_scope, :read_only))
      expect(entries.first[:read_only]).to be true
    end
  end
end
