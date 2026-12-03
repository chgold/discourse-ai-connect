# frozen_string_literal: true

module AiConnect
  class ModuleBase
    attr_reader :tools

    def initialize
      @tools = {}
      register_tools
    end

    def register_tools
      raise NotImplementedError, "#{self.class} must implement #register_tools"
    end

    def module_name
      raise NotImplementedError, "#{self.class} must implement #module_name"
    end

    def register_tool(name, config)
      full_name = "#{module_name}.#{name}"
      @tools[name.to_s] = {
        name: full_name,
        short_name: name.to_s,
        description: config[:description],
        input_schema: config[:input_schema],
        required_scope: config[:required_scope] || 'read',
        pro_only: config[:pro_only] || false,
        validation_schema: config[:validation_schema] || { required: {}, optional: {} },
        # user-confirm-v1 (1.2.7): { required: true | ->(args) { bool }, risk:, summary:, preview: :method }
        confirmation: config[:confirmation]
      }
    end

    # Exact scope-token match: "read write" grants read and write; "rewrite"
    # or "readonly" grant nothing. Never use substring matching here.
    def self.scope_tokens(scope)
      scope.to_s.split(/\s+/).reject(&:empty?)
    end

    def self.scope_grants?(scope, required)
      scope_tokens(scope).include?(required.to_s)
    end

    def execute_tool(tool_name, params, context = {})
      tool = @tools[tool_name.to_s]
      return { error: 'tool_not_found' } unless tool

      unless ModuleBase.scope_grants?(context[:scope], tool[:required_scope])
        return { error: 'insufficient_scope', message: "This tool requires #{tool[:required_scope]} scope" }
      end

      if tool[:pro_only] && !ModuleBase.scope_grants?(context[:scope], 'write')
        return { error: 'insufficient_scope', message: 'This tool requires write scope (Pro tier)' }
      end

      validated, err = InputValidator.validate(params, tool[:validation_schema])
      return { error: 'invalid_params', message: err } if err

      method_name = "execute_#{tool[:short_name]}"
      unless respond_to?(method_name, true)
        return { error: 'not_implemented', message: "Tool #{tool_name} not implemented" }
      end

      DiscourseApi.reset_upstream_failure! if defined?(DiscourseApi)
      # Confirmation gate (1.2.7): order = scope -> validation -> confirmation -> the tool's own checks.
      gated = tool[:confirmation] && defined?(AiConnect::Confirmation) ? AiConnect::Confirmation.gate(self, tool, validated, params, context) : nil
      result = gated || send(method_name, validated, context)
      failure = defined?(DiscourseApi) ? DiscourseApi.upstream_failure : nil
      if failure
        return { error: 'upstream_error', message: "Discourse did not answer correctly (#{failure}); try again later" }
      end

      result
    end

    def manifest_tools(scope: 'read')
      @tools.values.select do |tool|
        ModuleBase.scope_grants?(scope, tool[:required_scope])
      end.map do |tool|
        # 1.2.11 (G2): what a caller needs, so a consumer can tell read from write tools before calling.
        entry = { name: tool[:name], description: tool[:description], input_schema: tool[:input_schema],
                  required_scope: tool[:required_scope], read_only: tool[:required_scope].to_s == 'read' }
        if tool[:confirmation] && defined?(AiConnect::Confirmation)
          entry[:confirmation] = AiConnect::Confirmation.mode(tool)
          entry[:risk] = AiConnect::Confirmation.risk(tool)
          lead = entry[:confirmation] == 'conditional' ? 'Some of its actions need' : 'Needs'
          entry[:description] = "#{tool[:description]} #{lead} the user's confirmation: the call returns 202 with a " \
                                'link for the user; nothing happens until the user confirms.'
        end
        entry
      end
    end

    # 1.2.11 (G3): one page of a topic's posts, read beyond the first page of the post stream.
    # +topic+ is the /t/{id}.json answer (made as the acting user); its post_stream.stream lists every post
    # id that user may see, oldest first. The page is loaded with /t/{id}/posts.json?post_ids[]=... — the same
    # call Discourse's own topic view uses when scrolling — again as the acting user (Guardian applies).
    # Returns { posts: [...raw posts in stream order], total:, offset:, next_offset: }.
    def topic_posts_page(topic, offset, limit)
      stream = Array(topic.dig('post_stream', 'stream'))
      loaded = Array(topic.dig('post_stream', 'posts'))
      stream = loaded.map { |p| p['id'] } if stream.empty?
      offset = [offset.to_i, 0].max
      limit = limit.to_i
      limit = 20 if limit <= 0
      limit = 100 if limit > 100
      ids = stream.slice(offset, limit) || []
      by_id = loaded.each_with_object({}) { |p, h| h[p['id']] = p }
      missing = ids.reject { |id| by_id.key?(id) }
      missing.each_slice(50) do |chunk|
        query = chunk.map { |id| "post_ids[]=#{id.to_i}" }.join('&')
        more = DiscourseApi.get("/t/#{topic['id'].to_i}/posts.json?#{query}")
        Array(more.dig('post_stream', 'posts')).each { |p| by_id[p['id']] = p }
      end
      nxt = offset + ids.length
      { posts: ids.map { |id| by_id[id] }.compact, total: stream.length, offset: offset,
        next_offset: nxt < stream.length ? nxt : nil }
    end

    # 1.2.11 (G5): private messages are flagged on every topic answer, so a consumer can refuse to forward them.
    def self.pm_fields(topic)
      archetype = topic['archetype'] || 'regular'
      { archetype: archetype, is_private_message: archetype == 'private_message' }
    end

    # Optional hook: return an array of brief-metric definitions this module
    # publishes to goldnat.ai. The registry calls this on register() and forwards
    # each entry to register_brief_metric. Default is [] — most modules override
    # only when they have declarative metrics to publish.
    def brief_metrics
      []
    end
  end
end
