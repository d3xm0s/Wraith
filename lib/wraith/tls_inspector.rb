# frozen_string_literal: true

require "socket"
require "openssl"
require "time"

module Wraith
  # Grabs the server cert and reports issuer/validity/SANs. Verify is off so
  # broken or expired certs still come back. SANs often leak extra hosts.
  class TlsInspector
    Result = Struct.new(
      :subject, :issuer, :not_before, :not_after, :sans,
      :signature_algorithm, :findings, :error,
      keyword_init: true
    )
    Finding = Struct.new(:severity, :title, :detail, keyword_init: true)

    EXPIRY_WARN_DAYS = 14

    def initialize(host:, port: 443, timeout: 10)
      @host    = host
      @port    = port
      @timeout = timeout
    end

    def inspect_cert
      cert = fetch
      return Result.new(error: "no certificate retrieved") unless cert

      sans = subject_alt_names(cert)
      Result.new(
        subject:             cert.subject.to_s,
        issuer:              cert.issuer.to_s,
        not_before:          cert.not_before.utc.iso8601,
        not_after:           cert.not_after.utc.iso8601,
        sans:                sans,
        signature_algorithm: cert.signature_algorithm,
        findings:            audit(cert)
      )
    rescue StandardError => e
      Result.new(error: e.class.name)
    end

    private

    def fetch
      tcp = Socket.tcp(@host, @port, connect_timeout: @timeout)
      context = OpenSSL::SSL::SSLContext.new
      context.verify_mode = OpenSSL::SSL::VERIFY_NONE
      ssl = OpenSSL::SSL::SSLSocket.new(tcp, context)
      ssl.hostname = @host # SNI
      ssl.connect
      cert = ssl.peer_cert
      ssl.close
      tcp.close
      cert
    end

    def subject_alt_names(cert)
      extension = cert.extensions.find { |ext| ext.oid == "subjectAltName" }
      return [] unless extension

      extension.value.split(",").map { |entry| entry.strip.sub(/\ADNS:/, "") }
    end

    def audit(cert)
      findings = []
      now = Time.now

      if cert.not_after < now
        findings << Finding.new(severity: :high, title: "Certificate expired",
                                detail: "Expired on #{cert.not_after.utc.iso8601}.")
      elsif cert.not_after < now + (EXPIRY_WARN_DAYS * 24 * 3600)
        findings << Finding.new(severity: :medium, title: "Certificate expiring soon",
                                detail: "Expires #{cert.not_after.utc.iso8601}.")
      end

      if cert.subject.to_s == cert.issuer.to_s
        findings << Finding.new(severity: :low, title: "Self-signed certificate",
                                detail: "Subject and issuer are identical.")
      end

      findings
    end
  end
end
