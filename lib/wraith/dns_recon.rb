# frozen_string_literal: true

require "resolv"

module Wraith
  # DNS records + subdomain brute force, on stdlib Resolv (no dig/host).
  class DnsRecon
    Record = Struct.new(:type, :value, keyword_init: true)

    # subdomain seed, extend per target
    SUBDOMAIN_SEED = %w[
      www mail webmail smtp imap pop ns1 ns2 mx autodiscover
      api api-dev apidocs dev develop test testing staging stage uat qa preprod
      admin administrator portal panel dashboard manage console
      vpn remote gateway gw citrix rdp ssh bastion jump
      cpanel whm plesk webdisk
      m mobile app apps web cdn static assets media img images files share
      git gitlab github svn jenkins ci cd drone bamboo nexus artifactory
      jira confluence wiki redmine
      hr hrm erp crm sap oracle
      db database sql mysql postgres mongo redis elastic kibana grafana prometheus
      backup old new beta demo sandbox internal intranet corp local
      status monitor health metrics logs splunk
      auth login sso idp ldap
    ].freeze

    def initialize(hostname, threads: 25, timeouts: [3, 5])
      @hostname = hostname
      @threads  = threads
      @resolver = Resolv::DNS.new
      @resolver.timeouts = timeouts if @resolver.respond_to?(:timeouts=)
    end

    def records
      return [] if ip_literal?

      out = []
      collect(out, Resolv::DNS::Resource::IN::A,     "A")     { |r| r.address.to_s }
      collect(out, Resolv::DNS::Resource::IN::AAAA,  "AAAA")  { |r| r.address.to_s }
      collect(out, Resolv::DNS::Resource::IN::CNAME, "CNAME") { |r| r.name.to_s }
      collect(out, Resolv::DNS::Resource::IN::NS,    "NS")    { |r| r.name.to_s }
      collect(out, Resolv::DNS::Resource::IN::MX,    "MX")    { |r| "#{r.preference} #{r.exchange}" }
      collect(out, Resolv::DNS::Resource::IN::TXT,   "TXT")   { |r| r.strings.join(" ") }
      out
    end

    def subdomains(seed = SUBDOMAIN_SEED, on_hit: nil)
      return [] if ip_literal?

      queue = Queue.new
      seed.each { |label| queue << "#{label}.#{registrable}" }
      found = []
      lock  = Mutex.new

      pool = @threads.clamp(1, seed.size)
      workers = Array.new(pool) do
        Thread.new do
          loop do
            name = next_item(queue)
            break if name.nil?

            address = resolve(name)
            next unless address

            record = Record.new(type: name, value: address)
            lock.synchronize do
              found << record
              on_hit&.call(record)
            end
          end
        end
      end
      workers.each(&:join)
      found.sort_by(&:type)
    end

    private

    # apex = last two labels. naive, breaks on co.uk and friends. TODO: PSL
    def registrable
      labels = @hostname.split(".")
      labels.length <= 2 ? @hostname : labels.last(2).join(".")
    end

    def next_item(queue)
      queue.pop(true)
    rescue ThreadError
      nil
    end

    def resolve(name)
      @resolver.getaddress(name).to_s
    rescue Resolv::ResolvError
      nil
    end

    def collect(out, klass, label)
      @resolver.getresources(@hostname, klass).each do |resource|
        out << Record.new(type: label, value: yield(resource))
      end
    rescue Resolv::ResolvError
      # no records of this type, move on
    end

    def ip_literal?
      @hostname.match?(Resolv::IPv4::Regex) || @hostname.match?(Resolv::IPv6::Regex)
    end
  end
end
