# frozen_string_literal: true

require "base64"
require "json"
require "time"

module Wraith
  # Decodes and audits a JWT without checking the signature (we rarely have
  # the key). The header and claims alone say plenty about how to attack it.
  class JwtAnalyzer
    Result  = Struct.new(:header, :claims, :findings, :error, keyword_init: true)
    Finding = Struct.new(:severity, :title, :detail, keyword_init: true)

    def initialize(token)
      @token = token.to_s.strip
    end

    def analyze
      parts = @token.split(".")
      return Result.new(error: "not a three-part JWT") unless parts.size == 3

      header = parse_segment(parts[0])
      claims = parse_segment(parts[1])
      return Result.new(error: "could not decode token segments") if header.nil? || claims.nil?

      Result.new(header: header, claims: claims, findings: audit(header, claims))
    end

    private

    def parse_segment(segment)
      JSON.parse(decode(segment))
    rescue JSON::ParserError, ArgumentError
      nil
    end

    # base64url, no padding: swap the alphabet and re-pad to a multiple of 4
    def decode(segment)
      normalized = segment.tr("-_", "+/")
      normalized += "=" * ((4 - (normalized.length % 4)) % 4)
      Base64.strict_decode64(normalized)
    end

    def audit(header, claims)
      algorithm_findings(header) + lifetime_findings(claims)
    end

    def algorithm_findings(header)
      alg = header["alg"].to_s

      case alg
      when /\Anone\z/i
        [Finding.new(
          severity: :high,
          title:    "alg: none",
          detail:   "The token carries no signature. If the server accepts it, any token can be forged."
        )]
      when /\AHS/i
        [Finding.new(
          severity: :low,
          title:    "Symmetric algorithm (#{alg})",
          detail:   "HMAC tokens are open to offline secret brute force, and to RS-to-HS key confusion when the server is misconfigured."
        )]
      else
        []
      end
    end

    def lifetime_findings(claims)
      findings = []
      now = Time.now.to_i

      if claims["exp"].nil?
        findings << Finding.new(
          severity: :medium,
          title:    "No expiry (exp)",
          detail:   "The token has no expiry claim and stays valid indefinitely."
        )
      elsif claims["exp"].to_i < now
        findings << Finding.new(
          severity: :low,
          title:    "Already expired",
          detail:   "exp is in the past (#{format_time(claims['exp'])})."
        )
      end

      findings
    end

    def format_time(value)
      Time.at(Integer(value)).utc.iso8601
    rescue ArgumentError, TypeError
      value.to_s
    end
  end
end
