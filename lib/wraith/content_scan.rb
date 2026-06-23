# frozen_string_literal: true

module Wraith
  # Concurrent content discovery - a worker pool drains a queue of paths.
  # Threads are fine here, it's basically all network wait.
  #
  # 429s are treated as rate-limiting, not findings: they never land in the
  # results, and once enough pile up in a row the whole run bails out so we
  # don't sit there hammering a WAF for a wall of useless hits.
  class ContentScan
    RATE_LIMIT_CODE = 429
    # consecutive 429s before we give up on the scan
    RATE_LIMIT_ABORT = 20

    def initialize(client:, base_url:, wordlist:, threads: 20, match: nil,
                   soft404: nil, delay: 0, retries: 0, on_hit: nil, on_event: nil)
      @client   = client
      @base_url = base_url.chomp("/")
      @wordlist = wordlist
      @threads  = threads
      @match    = match    # status codes to keep; nil = everything but 404
      @soft404  = soft404  # ->(res) truthy for catch-all pages
      @delay    = delay    # seconds to wait between requests, per worker
      @retries  = retries  # how many times to retry a 429 before dropping it
      @on_hit   = on_hit
      @on_event = on_event # ->(event) for notices, e.g. :rate_limited
    end

    def run
      return [] if @wordlist.empty?

      queue   = Queue.new
      results = []
      lock    = Mutex.new
      @rate_streak = 0
      @stop = false
      @wordlist.each { |path| queue << path }

      pool_size = @threads.clamp(1, @wordlist.size)
      workers = Array.new(pool_size) { worker(queue, results, lock) }
      workers.each(&:join)

      results.sort_by(&:url)
    end

    private

    def worker(queue, results, lock)
      Thread.new do
        until @stop
          path = next_path(queue)
          break if path.nil?

          res = fetch(url_for(path))
          sleep @delay if @delay.positive?

          lock.synchronize { record(res, results) }
        end
      end
    end

    # Update shared state for one response. 429 bumps the streak (and may trip
    # the stop flag); anything else resets it and gets the keep/hit treatment.
    def record(res, results)
      if rate_limited?(res)
        @rate_streak += 1
        trip_stop if @rate_streak >= RATE_LIMIT_ABORT
        return
      end

      @rate_streak = 0
      return unless keep?(res)

      results << res
      @on_hit&.call(res)
    end

    def fetch(url)
      res = @client.get(url)
      attempt = 0
      while rate_limited?(res) && attempt < @retries && !@stop
        attempt += 1
        sleep backoff(attempt)
        res = @client.get(url)
      end
      res
    end

    def backoff(attempt)
      base = @delay.positive? ? @delay : 0.4
      base * (2**(attempt - 1))
    end

    def trip_stop
      return if @stop

      @stop = true
      @on_event&.call(:rate_limited)
    end

    def next_path(queue)
      queue.pop(true)
    rescue ThreadError
      nil # queue drained
    end

    def url_for(path)
      "#{@base_url}/#{path.sub(%r{\A/}, '')}"
    end

    def rate_limited?(res)
      res.status == RATE_LIMIT_CODE
    end

    def keep?(res)
      return false if res.status.zero?
      return false if @soft404&.call(res)

      @match ? @match.include?(res.status) : res.status != 404
    end
  end
end
