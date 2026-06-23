# frozen_string_literal: true

module Wraith
  # Sends an untrusted Origin and sees if it gets reflected back. Reflection
  # plus allow-credentials is the combo that actually bites.
  class CorsCheck
    PROBE_ORIGIN = "https://wraith-probe.example"
    Finding = Struct.new(:severity, :title, :detail, keyword_init: true)

    def initialize(client:, url:)
      @client = client
      @url    = url
    end

    def findings
      res = @client.get(@url, headers: { "Origin" => PROBE_ORIGIN })
      allow_origin      = res.headers["access-control-allow-origin"]
      allow_credentials = res.headers["access-control-allow-credentials"]&.downcase == "true"

      evaluate(allow_origin, allow_credentials)
    rescue StandardError
      []
    end

    private

    def evaluate(allow_origin, allow_credentials)
      if allow_origin == PROBE_ORIGIN
        severity = allow_credentials ? :high : :medium
        detail = "The server reflected an arbitrary Origin"
        detail += " and allows credentials" if allow_credentials
        [Finding.new(severity: severity, title: "Origin reflection in CORS", detail: "#{detail}.")]
      elsif allow_origin == "*" && allow_credentials
        [Finding.new(severity: :high, title: "Wildcard CORS with credentials",
                     detail: "Access-Control-Allow-Origin is * while credentials are allowed.")]
      else
        []
      end
    end
  end
end
