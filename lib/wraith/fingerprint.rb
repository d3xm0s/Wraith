# frozen_string_literal: true

module Wraith
  # Tech fingerprint from header/body signatures. Stays conservative -
  # rather miss a stack than report the wrong one.
  class Fingerprint
    # each rule matches a header value or the body
    SIGNATURES = [
      { name: "Next.js",     header: "x-powered-by", pattern: /next\.js/i },
      { name: "Next.js",     body:   /__NEXT_DATA__|\/_next\// },
      { name: "Nuxt",        body:   /__NUXT__/ },
      { name: "React",       body:   /data-reactroot|react-dom/i },
      { name: "Vue.js",      body:   /\bdata-v-[0-9a-f]{8}\b/i },
      { name: "Nginx",       header: "server", pattern: /nginx/i },
      { name: "Apache",      header: "server", pattern: /apache/i },
      { name: "IIS",         header: "server", pattern: /iis|microsoft-httpapi/i },
      { name: "ASP.NET",     header: "x-powered-by", pattern: /asp\.net/i },
      { name: "PHP",         header: "x-powered-by", pattern: /php/i },
      { name: "Express",     header: "x-powered-by", pattern: /express/i },
      { name: "WordPress",   body:   /wp-content|wp-includes/i },
      { name: "WebSoft HCM", body:   /websoft|wss_|wt\.share|\/company\/personal/i },
      { name: "Cloudflare",  header: "server", pattern: /cloudflare/i }
    ].freeze

    def initialize(headers:, body:)
      @headers = headers || {}
      @body    = body.to_s
    end

    def detect
      SIGNATURES.select { |signature| matches?(signature) }
                .map { |signature| signature[:name] }
                .uniq
    end

    private

    def matches?(signature)
      if signature[:header]
        value = @headers[signature[:header]]
        !value.nil? && value.match?(signature[:pattern])
      else
        @body.match?(signature[:body])
      end
    end
  end
end
