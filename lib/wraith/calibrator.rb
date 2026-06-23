# frozen_string_literal: true

require "securerandom"

module Wraith
  # Soft-404 calibration. Lots of sites serve a 200 + friendly page for
  # unknown paths instead of a real 404. Hit a couple of random paths first,
  # learn that page, then drop anything matching it during the scan.
  class Calibrator
    Baseline = Struct.new(:status, :length, keyword_init: true)

    # body length may drift this much and still count as the same page
    LENGTH_TOLERANCE = 0.05

    def initialize(client:, base_url:, samples: 2)
      @client    = client
      @base_url  = base_url.chomp("/")
      @samples   = samples
      @baselines = []
    end

    def calibrate
      @samples.times do
        path = "wraith-#{SecureRandom.hex(8)}"
        res = @client.get("#{@base_url}/#{path}")
        next if res.status.zero?

        @baselines << Baseline.new(status: res.status, length: res.length)
      end
      self
    end

    # does this look like the learned catch-all? real 404s are dropped elsewhere
    def soft_404?(res)
      @baselines.any? do |baseline|
        next false if baseline.status == 404

        res.status == baseline.status && close?(res.length, baseline.length)
      end
    end

    def active?
      @baselines.any? { |baseline| baseline.status != 404 }
    end

    def summary
      return "host returns 404 for unknown paths, no soft-404 filter needed" unless active?

      sample = @baselines.find { |baseline| baseline.status != 404 }
      "soft-404 detected: status #{sample.status}, ~#{sample.length} bytes - matching responses dropped"
    end

    private

    def close?(actual, baseline)
      return true if actual == baseline
      return false if baseline.zero?

      (actual - baseline).abs.to_f / baseline <= LENGTH_TOLERANCE
    end
  end
end
