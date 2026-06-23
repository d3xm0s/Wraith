# frozen_string_literal: true

require "set"

module Wraith
  # Greps bodies for keys, tokens, private keys, JWTs and emails. Stateful so
  # it dedupes across pages. Candidates, not confirmed leaks - eyeball them.
  class SecretScanner
    PATTERNS = {
      "AWS access key"   => /\bAKIA[0-9A-Z]{16}\b/,
      "Google API key"   => /\bAIza[0-9A-Za-z_\-]{35}\b/,
      "Slack token"      => /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/,
      "GitHub token"     => /\bgh[pousr]_[0-9A-Za-z]{36}\b/,
      "Private key"      => /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/,
      "JWT"              => /\beyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]+/,
      "Bearer token"     => /\bbearer\s+[A-Za-z0-9._\-]{20,}/i,
      "Email address"    => /\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b/
    }.freeze

    # keep noisy patterns (emails) from drowning everything else
    MAX_PER_KIND = 25

    Hit = Struct.new(:kind, :sample, :source, keyword_init: true)

    def initialize
      @seen   = Set.new
      @counts = Hash.new(0)
      @hits   = []
    end

    def scan(source, body)
      return self if body.nil? || body.empty?

      PATTERNS.each do |kind, pattern|
        body.scan(pattern).each do |found|
          record(kind, normalize(found), source)
        end
      end
      self
    end

    def hits
      @hits
    end

    private

    def record(kind, sample, source)
      return if @counts[kind] >= MAX_PER_KIND

      key = "#{kind}:#{sample}"
      return if @seen.include?(key)

      @seen << key
      @counts[kind] += 1
      @hits << Hit.new(kind: kind, sample: truncate(sample), source: source)
    end

    def normalize(match)
      match.is_a?(Array) ? match.first.to_s : match.to_s
    end

    def truncate(value, limit = 70)
      value.length > limit ? "#{value[0, limit]}..." : value
    end
  end
end
