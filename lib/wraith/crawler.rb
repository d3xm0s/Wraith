# frozen_string_literal: true

require "set"
require "uri"

module Wraith
  # Pulls paths out of HTML and inline JS (href/src, plus bare /paths left in
  # JS bundles) and probes the in-scope ones. Shallow by default - we want the
  # surface, not a full mirror.
  class Crawler
    LINK_PATTERNS = [
      /\bhref\s*=\s*["']([^"'#?]+)/i,
      /\bsrc\s*=\s*["']([^"'#?]+)/i,
      /["'](\/[A-Za-z0-9._~\-\/]{2,})["']/ # absolute paths inside JS/JSON
    ].freeze

    SKIP_EXTENSIONS = %w[.png .jpg .jpeg .gif .svg .ico .woff .woff2 .ttf .css].freeze

    def initialize(client:, base_url:, max_depth: 1, max_pages: 250, on_hit: nil)
      @client    = client
      @base      = URI(base_url)
      @max_depth = max_depth
      @max_pages = max_pages
      @on_hit    = on_hit
      @seen      = Set.new
    end

    # seed_body: reuse the landing page we already fetched, skip a request
    def run(seed_body: nil)
      results  = []
      frontier = [[@base.to_s, 0]]
      @seen << canonical(@base.to_s)

      until frontier.empty? || results.size >= @max_pages
        url, depth = frontier.shift
        body = page_body(url, depth, seed_body, results)
        next if body.nil?
        next if depth >= @max_depth

        enqueue_links(body, frontier, depth)
      end

      results
    end

    private

    def page_body(url, depth, seed_body, results)
      return seed_body if depth.zero? && seed_body

      res = @client.get(url)
      return nil if res.status.zero?

      results << res
      @on_hit&.call(res)
      res.body
    end

    def enqueue_links(body, frontier, depth)
      extract(body).each do |link|
        absolute = absolutize(link)
        next unless absolute && same_host?(absolute) && interesting?(absolute)

        key = canonical(absolute)
        next if @seen.include?(key)

        @seen << key
        frontier << [absolute, depth + 1]
      end
    end

    def extract(body)
      return [] if body.nil? || body.empty?

      LINK_PATTERNS.flat_map { |pattern| body.scan(pattern).flatten }.uniq
    end

    def absolutize(link)
      URI.join(@base.to_s, link).to_s
    rescue URI::Error, ArgumentError
      nil
    end

    def same_host?(url)
      URI(url).host == @base.host
    rescue URI::Error
      false
    end

    def interesting?(url)
      path = URI(url).path.to_s.downcase
      SKIP_EXTENSIONS.none? { |ext| path.end_with?(ext) }
    rescue URI::Error
      false
    end

    def canonical(url)
      uri = URI(url)
      "#{uri.scheme}://#{uri.host}#{uri.path}".chomp("/")
    rescue URI::Error
      url
    end
  end
end
