# frozen_string_literal: true

require "socket"

module Wraith
  # TCP connect scan over a top-ports list. Quick "what's listening" pass,
  # not an nmap replacement.
  class PortScan
    TOP_PORTS = {
      21    => "ftp",          22    => "ssh",        23    => "telnet",
      25    => "smtp",         53    => "dns",        80    => "http",
      110   => "pop3",         111   => "rpcbind",    135   => "msrpc",
      139   => "netbios-ssn",  143   => "imap",       443   => "https",
      445   => "smb",          465   => "smtps",      587   => "submission",
      993   => "imaps",        995   => "pop3s",      1433  => "mssql",
      1521  => "oracle",       2049  => "nfs",        2375  => "docker",
      3000  => "node/grafana", 3306  => "mysql",      3389  => "rdp",
      5432  => "postgres",     5601  => "kibana",     5900  => "vnc",
      6379  => "redis",        8000  => "http-alt",   8080  => "http-proxy",
      8443  => "https-alt",    8888  => "http-alt",   9000  => "http-alt",
      9200  => "elasticsearch", 11211 => "memcached", 27017 => "mongodb"
    }.freeze

    Open = Struct.new(:port, :service, keyword_init: true)

    def initialize(host:, ports: TOP_PORTS.keys, timeout: 2, threads: 50, on_open: nil,
                   progress: true)
      @host     = host
      @ports    = ports
      @timeout  = timeout
      @threads  = threads
      @on_open  = on_open
      @progress = progress
    end

    def run
      queue = Queue.new
      @ports.each { |port| queue << port }
      total     = @ports.size
      open      = []
      lock      = Mutex.new
      processed = 0
      start     = Process.clock_gettime(Process::CLOCK_MONOTONIC)
      show      = @progress && total > 10
      running   = true

      # The bar is drawn under `lock` so it never interleaves with the open-port
      # lines the reporter prints (also under `lock`).
      monitor =
        if show
          Thread.new do
            while running
              sleep 0.25
              lock.synchronize { draw_progress(processed, total, open.size, start) }
            end
          end
        end

      pool = @threads.clamp(1, total)
      workers = Array.new(pool) do
        Thread.new do
          loop do
            port = next_port(queue)
            break if port.nil?
            is_open = open?(port)
            lock.synchronize do
              processed += 1
              next unless is_open

              entry = Open.new(port: port, service: TOP_PORTS[port] || "unknown")
              open << entry
              clear_progress_line if show # wipe the bar so the reporter line is clean
              @on_open&.call(entry)
            end
          end
        end
      end
      workers.each(&:join)
      running = false
      monitor&.join
      finalize_progress(total, open.size, start) if show
      open.sort_by(&:port)
    end

    private

    def next_port(queue)
      queue.pop(true)
    rescue ThreadError
      nil
    end

    BAR_WIDTH = 24

    def clear_progress_line
      $stderr.print("\r#{' ' * 72}\r")
      $stderr.flush
    end

    def draw_progress(done, total, open_count, start)
      frac    = total.zero? ? 0.0 : done.to_f / total
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - start
      fill    = (frac * BAR_WIDTH).to_i
      bar     = ("#" * fill) + ("." * (BAR_WIDTH - fill))
      eta =
        if done >= 10 && done < total && elapsed >= 0.3
          secs = (elapsed * (total - done) / done).to_i
          format("%d:%02d", secs / 60, secs % 60)
        else
          "--:--"
        end
      $stderr.print(format("\r[scan] [%s] %5.1f%%  %d/%d  %d open  eta %s ",
                           bar, frac * 100, done, total, open_count, eta))
      $stderr.flush
    end

    def finalize_progress(total, open_count, start)
      elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - start
      $stderr.print(format("\r[scan] done  %d/%d ports  %d open  %.1fs%20s\n",
                           total, total, open_count, elapsed, ""))
      $stderr.flush
    end

    def open?(port)
      Socket.tcp(@host, port, connect_timeout: @timeout) { true }
    rescue StandardError
      false
    end
  end
end
