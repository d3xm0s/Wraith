# frozen_string_literal: true

require "json"
require "time"

module Wraith
  # Terminal output, plus an optional JSON dump for diffing or piping on.
  class Reporter
    TIME_CLAIMS = %w[exp iat nbf auth_time].freeze

    def initialize(colors: Colors)
      @c = colors
    end

    def section(title)
      puts
      puts @c.bold(@c.cyan("== #{title} =="))
    end

    def note(text)
      puts @c.gray("  #{text}")
    end

    def count_summary(count, label)
      puts @c.gray("  #{count} #{label}")
    end

    # -- HTTP target ---------------------------------------------------------

    def target_summary(res, tech)
      if res.status.zero?
        puts @c.red("  request failed: #{res.error}")
        return
      end

      line("URL", res.url)
      line("Status", colorize_status(res.status))
      line("Title", res.title) if present?(res.title)
      line("Server", res.headers["server"]) if present?(res.headers["server"])
      line("Tech", tech.join(", ")) unless tech.empty?
    end

    def findings(list)
      if list.empty?
        puts @c.green("  nothing flagged")
        return
      end

      list.each do |finding|
        puts "  #{severity_tag(finding.severity)} #{finding.title}"
        puts @c.gray("        #{finding.detail}") if present?(finding.detail)
      end
    end

    def hit(res)
      timing = res.elapsed_ms ? format("%5dms", res.elapsed_ms) : "       "
      puts "  #{colorize_status(res.status)}  #{format('%8d', res.length)}  #{timing}  #{res.url}"
    end

    # -- DNS / network -------------------------------------------------------

    def dns_records(records)
      if records.empty?
        note("no DNS records resolved")
        return
      end

      records.each { |record| line(record.type, record.value) }
    end

    def subdomain(record)
      puts "  #{@c.green('+')} #{record.type.ljust(34)} #{@c.gray(record.value)}"
    end

    def open_port(entry)
      puts "  #{@c.green(entry.port.to_s.ljust(6))} #{entry.service}"
    end

    def tls(result)
      if result.error
        note("TLS inspection failed: #{result.error}")
        return
      end

      line("Subject", result.subject)
      line("Issuer", result.issuer)
      line("Valid", "#{result.not_before} -> #{result.not_after}")
      line("SigAlg", result.signature_algorithm)
      line("SANs", result.sans.join(", ")) unless result.sans.empty?
      findings(result.findings) unless result.findings.empty?
    end

    # -- secrets -------------------------------------------------------------

    def secrets(hits)
      if hits.empty?
        note("no interesting strings surfaced")
        return
      end

      hits.each do |hit|
        puts "  #{@c.yellow(hit.kind.ljust(16))} #{hit.sample}"
        puts @c.gray("        seen at #{hit.source}")
      end
    end

    # -- JWT -----------------------------------------------------------------

    def jwt(result)
      if result.error
        puts @c.red("  #{result.error}")
        return
      end

      line("alg", result.header["alg"])
      line("typ", result.header["typ"]) if result.header["typ"]
      line("kid", result.header["kid"]) if result.header["kid"]

      puts
      puts @c.bold("  claims")
      result.claims.each do |key, value|
        puts "    #{@c.bold(key.ljust(12))}#{render_claim(key, value)}"
      end

      puts
      findings(result.findings)
    end

    # -- output --------------------------------------------------------------

    def write_json(path, payload)
      File.write(path, JSON.pretty_generate(payload))
      puts
      puts @c.green("  report written to #{path}")
    end

    private

    def render_claim(key, value)
      if TIME_CLAIMS.include?(key)
        "#{value}  #{@c.gray("(#{format_epoch(value)})")}"
      elsif value.is_a?(String)
        value
      else
        value.inspect
      end
    end

    def format_epoch(value)
      Time.at(Integer(value)).utc.iso8601
    rescue ArgumentError, TypeError
      value.to_s
    end

    def line(label, value)
      puts "  #{@c.bold(label.to_s.ljust(8))}#{value}"
    end

    def present?(value)
      value && !value.to_s.empty?
    end

    def colorize_status(code)
      case code
      when 200..299 then @c.green(code)
      when 300..399 then @c.cyan(code)
      when 400..499 then @c.yellow(code)
      else @c.red(code)
      end
    end

    def severity_tag(severity)
      case severity
      when :high   then @c.red("[high]")
      when :medium then @c.yellow("[med ]")
      else @c.gray("[low ]")
      end
    end
  end
end
