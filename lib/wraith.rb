# frozen_string_literal: true

require_relative "wraith/version"
require_relative "wraith/colors"
require_relative "wraith/banner"
require_relative "wraith/http_client"
require_relative "wraith/dns_recon"
require_relative "wraith/tls_inspector"
require_relative "wraith/port_scan"
require_relative "wraith/crawler"
require_relative "wraith/harvester"
require_relative "wraith/calibrator"
require_relative "wraith/content_scan"
require_relative "wraith/header_audit"
require_relative "wraith/cors_check"
require_relative "wraith/fingerprint"
require_relative "wraith/secret_scanner"
require_relative "wraith/jwt_analyzer"
require_relative "wraith/reporter"

module Wraith
  # repo root - so the bundled wordlists resolve regardless of cwd
  ROOT = File.expand_path("..", __dir__)
  DEFAULT_WORDLIST = File.join(ROOT, "data", "wordlists", "common.txt")
end
