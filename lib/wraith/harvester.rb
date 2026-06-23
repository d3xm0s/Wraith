# frozen_string_literal: true

require "uri"

module Wraith
  # robots.txt + sitemap.xml leads. robots often points straight at the
  # things someone tried to hide.
  class Harvester
    def initialize(client:, base_url:)
      @client = client
      @base   = base_url.chomp("/")
      @host   = URI(@base).host
    end

    def urls
      (from_robots + from_sitemap).uniq.select { |url| same_host?(url) }
    end

    private

    def from_robots
      res = @client.get("#{@base}/robots.txt")
      return [] unless res.status == 200

      res.body.to_s.each_line.filter_map do |line|
        match = line.match(/\A\s*(?:dis)?allow\s*:\s*(\S+)/i)
        next unless match

        path = match[1]
        next if path.empty? || path == "/" || path.include?("*")

        absolutize(path)
      end
    end

    def from_sitemap
      res = @client.get("#{@base}/sitemap.xml")
      return [] unless res.status == 200

      res.body.to_s.scan(%r{<loc>\s*([^<\s]+)\s*</loc>}i).flatten
    end

    def absolutize(path)
      URI.join("#{@base}/", path.sub(%r{\A/}, "")).to_s
    rescue URI::Error
      nil
    end

    def same_host?(url)
      URI(url).host == @host
    rescue URI::Error
      false
    end
  end
end
