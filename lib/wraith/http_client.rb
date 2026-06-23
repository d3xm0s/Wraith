# frozen_string_literal: true

require "net/http"
require "openssl"
require "uri"

module Wraith
  # Net::HTTP wrapper - timeouts, TLS and redirects handled in one spot.
  class HttpClient
    Response = Struct.new(
      :url, :status, :length, :title, :headers, :body, :elapsed_ms, :error,
      keyword_init: true
    )

    DEFAULT_UA = "Wraith/#{VERSION}"
    REDIRECT_CODES = (300..399).freeze

    def initialize(timeout: 10, insecure: false, proxy: nil,
                   user_agent: DEFAULT_UA, headers: {}, max_redirects: 5)
      @timeout       = timeout
      @insecure      = insecure
      @proxy         = proxy ? URI(proxy) : nil
      @user_agent    = user_agent
      @extra_headers = headers || {}
      @max_redirects = max_redirects
    end

    def get(url, headers: {})
      perform(:get, url, @max_redirects, headers)
    end

    def head(url, headers: {})
      perform(:head, url, @max_redirects, headers)
    end

    private

    def perform(method, url, redirects_left, extra = {})
      uri   = URI(url)
      http  = build_http(uri)
      start = monotonic

      request = build_request(method, uri, extra)
      res     = http.request(request)
      elapsed = ((monotonic - start) * 1000).round

      if redirect?(res) && redirects_left.positive?
        target = absolute_location(uri, res["location"])
        return perform(method, target, redirects_left - 1, extra) if target
      end

      body = res.body.to_s
      Response.new(
        url:        url,
        status:     res.code.to_i,
        length:     (res["content-length"] || body.bytesize).to_i,
        title:      extract_title(body),
        headers:    normalize_headers(res),
        body:       body,
        elapsed_ms: elapsed
      )
    rescue StandardError => e
      # dead host / TLS error: don't kill the scan, just flag it as status 0
      Response.new(url: url, status: 0, headers: {}, body: "", error: e.class.name)
    ensure
      http.finish if http&.started?
    end

    def build_request(method, uri, extra = {})
      klass = method == :head ? Net::HTTP::Head : Net::HTTP::Get
      req = klass.new(uri)
      req["User-Agent"] = @user_agent
      @extra_headers.merge(extra).each { |key, value| req[key] = value }
      req
    end

    def build_http(uri)
      http =
        if @proxy
          Net::HTTP.new(uri.host, uri.port, @proxy.host, @proxy.port,
                        @proxy.user, @proxy.password)
        else
          Net::HTTP.new(uri.host, uri.port)
        end

      http.open_timeout = @timeout
      http.read_timeout = @timeout

      if uri.scheme == "https"
        http.use_ssl = true
        http.verify_mode = @insecure ? OpenSSL::SSL::VERIFY_NONE : OpenSSL::SSL::VERIFY_PEER
      end

      http.start
      http
    end

    def redirect?(res)
      REDIRECT_CODES.include?(res.code.to_i) && res["location"]
    end

    def absolute_location(base, location)
      return nil if location.nil? || location.empty?

      URI.join(base.to_s, location).to_s
    rescue URI::Error
      nil
    end

    def normalize_headers(res)
      headers = {}
      res.each_header { |key, value| headers[key.downcase] = value }
      headers
    end

    def extract_title(body)
      match = body.match(%r{<title[^>]*>(.*?)</title>}im)
      return nil unless match

      match[1].strip.gsub(/\s+/, " ")
    end

    def monotonic
      Process.clock_gettime(Process::CLOCK_MONOTONIC)
    end
  end
end
