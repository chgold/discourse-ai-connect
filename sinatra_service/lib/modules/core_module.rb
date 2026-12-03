# frozen_string_literal: true

module AiConnect
  module Modules
    class CoreModule < AiConnect::ModuleBase
      def module_name
        'discourse'
      end

      def register_tools
        register_tool :searchTopics, {
          description: 'Search forum topics by keyword',
          input_schema: { type: 'object', required: ['query'], properties: { query: { type: 'string' }, page: { type: 'integer' } } },
          required_scope: 'read',
          validation_schema: { required: { query: :string }, optional: { page: :integer } }
        }

        register_tool :getTopic, {
          description: 'Get a topic and its posts, oldest first, one page at a time (offset = index of the first post, ' \
                       'limit 1-100, default 20). The answer gives posts_count, next_offset and is_private_message.',
          input_schema: { type: 'object', required: ['topic_id'],
                          properties: { topic_id: { type: 'integer' },
                                        offset: { type: 'integer', description: 'Index of the first post (0 = opening post). Default 0.' },
                                        limit: { type: 'integer', description: 'Posts per page, 1-100. Default 20.' } } },
          required_scope: 'read',
          validation_schema: { required: { topic_id: :integer }, optional: { offset: :integer, limit: :integer } }
        }

        register_tool :getPost, {
          description: 'Get a single post by ID',
          input_schema: { type: 'object', required: ['post_id'], properties: { post_id: { type: 'integer' } } },
          required_scope: 'read',
          validation_schema: { required: { post_id: :integer }, optional: {} }
        }

        register_tool :getCategories, {
          description: 'List all forum categories',
          input_schema: { type: 'object', properties: {} },
          required_scope: 'read',
          validation_schema: { required: {}, optional: {} }
        }

        register_tool :getUserProfile, {
          description: 'Get a user profile by username',
          input_schema: { type: 'object', required: ['username'], properties: { username: { type: 'string' } } },
          required_scope: 'read',
          validation_schema: { required: { username: :string }, optional: {} }
        }

        register_tool :getLatestTopics, {
          description: 'Get latest topics with optional category',
          input_schema: { type: 'object', properties: { category_id: { type: 'integer' }, page: { type: 'integer' } } },
          required_scope: 'read',
          validation_schema: { required: {}, optional: { category_id: :integer, page: :integer } }
        }

        register_tool :getForumStats, {
          description: 'Return community stats — currently `unanswered_count` (visible topics with only the opening post, no replies), with scanned_topics and complete. from/to/timezone are accepted for the uniform brief-collector shape but the count is a live snapshot at query time.',
          input_schema: {
            type: 'object',
            properties: {
              from:     { type: 'string' },
              to:       { type: 'string' },
              timezone: { type: 'string' }
            }
          },
          required_scope: 'read',
          validation_schema: { required: {}, optional: { from: :string, to: :string, timezone: :string } }
        }
      end

      def brief_metrics
        [{
          key: 'community.unanswered.count',
          tool: "#{module_name}.getForumStats",
          args: { from: '{{periodStart}}', to: '{{periodEnd}}', timezone: '{{timezone}}' },
          valuePath: 'unanswered_count',
          granularity: 'day'
        }]
      end

      private

      # Unanswered = visible topic with only its opening post. /latest.json is
      # paged (30 per page); scan up to FORUM_STATS_MAX_PAGES pages and say
      # whether the count is complete, instead of silently counting page 1.
      FORUM_STATS_MAX_PAGES = 10

      def execute_getForumStats(params, _context)
        unanswered = 0
        scanned = 0
        complete = false
        FORUM_STATS_MAX_PAGES.times do |page|
          result = DiscourseApi.get("/latest.json?no_definitions=true&page=#{page}")
          topics = result.dig('topic_list', 'topics') || []
          scanned += topics.size
          unanswered += topics.count { |t| (t['posts_count'] || 0).to_i == 1 && t['visible'] != false }
          more = result.dig('topic_list', 'more_topics_url')
          if topics.empty? || more.to_s.empty?
            complete = true
            break
          end
        end
        {
          unanswered_count: unanswered,
          scanned_topics: scanned,
          complete: complete,
          definition: {
            posts_count: 1,
            note: 'Visible topic with posts_count=1 (opening post only, no replies) that the connected user can see. ' \
                  "Snapshot at query time — not filtered by from/to. complete=false means more than #{FORUM_STATS_MAX_PAGES * 30} topics; the count covers the newest ones."
          },
          from:     params[:from],
          to:       params[:to],
          timezone: params[:timezone]
        }
      end

      def execute_searchTopics(params, _context)
        result = DiscourseApi.get("/search.json?q=#{URI.encode_www_form_component(params[:query])}&page=#{params[:page] || 1}")
        (result['topics'] || []).map do |t|
          { id: t['id'], title: t['title'], slug: t['slug'], posts_count: t['posts_count'] }.merge(ModuleBase.pm_fields(t))
        end
      end

      def execute_getTopic(params, _context)
        result = DiscourseApi.get("/t/#{params[:topic_id]}.json")
        return { error: 'not_found' } if result['error_type']

        page = topic_posts_page(result, params[:offset], params[:limit])
        {
          id: result['id'],
          title: result['title'],
          posts_count: result['posts_count'],
          offset: page[:offset],
          next_offset: page[:next_offset],
          posts: page[:posts].map do |p|
            { id: p['id'], post_number: p['post_number'], created_at: p['created_at'], cooked: p['cooked'], username: p['username'] }
          end
        }.merge(ModuleBase.pm_fields(result))
      end

      def execute_getPost(params, _context)
        result = DiscourseApi.get("/posts/#{params[:post_id]}.json")
        return { error: 'not_found' } if result['error_type']

        { id: result['id'], topic_id: result['topic_id'], raw: result['raw'], username: result['username'] }
      end

      def execute_getCategories(_params, _context)
        result = DiscourseApi.get('/categories.json')
        (result.dig('category_list', 'categories') || []).map do |c|
          { id: c['id'], name: c['name'], description: c['description'], topic_count: c['topic_count'] }
        end
      end

      def execute_getUserProfile(params, _context)
        result = DiscourseApi.get("/users/#{URI.encode_www_form_component(params[:username])}.json")
        return { error: 'not_found' } if result['error_type']

        u = result['user']
        { id: u['id'], username: u['username'], name: u['name'], trust_level: u['trust_level'], post_count: u['post_count'] }
      end

      def execute_getLatestTopics(params, _context)
        path = params[:category_id] ? "/c/#{params[:category_id]}.json" : '/latest.json'
        result = DiscourseApi.get("#{path}?page=#{params[:page] || 0}")
        (result.dig('topic_list', 'topics') || []).map do |t|
          { id: t['id'], title: t['title'], slug: t['slug'], posts_count: t['posts_count'], last_posted_at: t['last_posted_at'] }
        end
      end
    end
  end
end
