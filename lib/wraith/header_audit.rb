# frozen_string_literal: true

module Wraith
  # Header findings: missing hardening headers + ones that leak the stack.
  class HeaderAudit
    SECURITY_HEADERS = {
      "content-security-policy"   => "Content-Security-Policy",
      "strict-transport-security" => "Strict-Transport-Security (HSTS)",
      "x-frame-options"           => "X-Frame-Options",
      "x-content-type-options"    => "X-Content-Type-Options",
      "referrer-policy"           => "Referrer-Policy",
      "permissions-policy"        => "Permissions-Policy"
    }.freeze

    LEAKY_HEADERS = %w[
      server x-powered-by x-aspnet-version x-aspnetmvc-version
      x-runtime x-generator x-drupal-cache
    ].freeze

    Finding = Struct.new(:severity, :title, :detail, keyword_init: true)

    def initialize(headers)
      @headers = headers || {}
    end

    def findings
      missing_controls + disclosures + cookie_flags
    end

    private

    def cookie_flags
      cookie = @headers["set-cookie"]
      return [] if cookie.nil? || cookie.empty?

      # Net::HTTP joins multiple Set-Cookie into one string, so this is a
      # presence check across all cookies, not per-cookie. good enough.
      %w[HttpOnly Secure SameSite].filter_map do |attribute|
        next if cookie.match?(/#{attribute}/i)

        Finding.new(
          severity: :low,
          title:    "Cookie without #{attribute}",
          detail:   "A Set-Cookie response does not set the #{attribute} attribute."
        )
      end
    end

    def missing_controls
      SECURITY_HEADERS.filter_map do |key, label|
        next if @headers.key?(key)

        Finding.new(
          severity: :medium,
          title:    "Missing #{label}",
          detail:   "The response does not set #{label}."
        )
      end
    end

    def disclosures
      LEAKY_HEADERS.filter_map do |key|
        value = @headers[key]
        next if value.nil? || value.empty?

        Finding.new(
          severity: :low,
          title:    "Stack disclosure via #{key}",
          detail:   "#{key}: #{value}"
        )
      end
    end
  end
end
