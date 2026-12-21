# frozen_string_literal: true

require "digest"
require "rubygems/package"
require "time"
require_relative "release_artifacts"
require_relative "release_report"

module ReleaseMetrics
  module_function

  def run(name, version, history: "benchmarks/releases", record: false, publish: false, reused: false)
    started = Time.now.utc
    clock = Process.clock_gettime(Process::CLOCK_MONOTONIC)
    artifacts = yield
    elapsed = Process.clock_gettime(Process::CLOCK_MONOTONIC) - clock
    report = snapshot(name, version, artifacts, build_timing(started, elapsed, reused))
    ReleaseReport.new(history, report).review(record: record, publish: publish)
    artifacts
  end

  def build_timing(started, elapsed, reused)
    return if reused

    {"kind" => "build_time", "started_at" => started.iso8601(6), "finished_at" => Time.now.utc.iso8601(6),
     "wall_seconds" => elapsed.round(6)}
  end

  def snapshot(name, version, artifacts, build = nil)
    started = Time.now.utc
    platforms = artifacts.to_h { |artifact| [artifact.fetch(:platform), measured_platform(artifact)] }
    {"schema" => 1, "kind" => "gem_size", "name" => name, "version" => version, "context" => context(started),
     "build" => build, "platforms" => platforms}
  end

  def measured_platform(artifact)
    counts = measure(artifact.fetch(:path))
    abort "Gem changed during measurement" unless artifact.fetch(:sha) == counts.fetch("sha256")

    counts
  end

  def context(started)
    {
      "repository" => repository, "workflow" => ENV.fetch("GITHUB_WORKFLOW", "local"),
      "job" => ENV.fetch("GITHUB_JOB", "release"), "step" => "measure gems",
      "run" => ENV.fetch("GITHUB_RUN_ID", started.iso8601(6)),
      "runner" => ENV.fetch("RUNNER_OS", RUBY_PLATFORM), "ruby" => RUBY_VERSION, "rubygems" => Gem::VERSION,
      "started_at" => started.iso8601(6), "finished_at" => Time.now.utc.iso8601(6)
    }
  end

  def repository
    env = ENV["GITHUB_REPOSITORY"].to_s
    return env unless env.empty?

    github_repository || ReleaseArtifacts.specification.name
  end

  def github_repository
    spec = ReleaseArtifacts.specification
    uri = [spec.homepage, spec.metadata["source_code_uri"], spec.metadata["homepage_uri"]].compact.find do |value|
      value.include?("github.com/")
    end
    uri&.[](%r{github\.com/([^/]+/[^/#]+)}, 1)&.sub(/\.git\z/, "")
  end

  def measure(path)
    package = Gem::Package.new(path)
    package.verify
    counts = empty_counts(path)
    words = Hash.new(0)
    each_payload_file(path, package) { |item| count_file(item, counts, words) }
    counts.merge(word_summary(words))
  end

  def empty_counts(path)
    {"bytes" => File.size(path), "sha256" => Digest::SHA256.file(path).hexdigest,
     "payload_bytes" => 0, "files" => 0, "binary_files" => 0, "lines" => 0}
  end

  def each_payload_file(path, package)
    File.open(path, "rb") do |file|
      Gem::Package::TarReader.new(file) do |archive|
        archive.seek("data.tar.gz") do |entry|
          package.open_tar_gz(entry) do |payload|
            payload.each { |item| yield item if item.file? }
          end
        end
      end
    end
  end

  def word_summary(words)
    {"words" => words.values.sum, "unique_words" => words.size,
     "frequencies" => words.min_by(15) { |word, count| [-count, word] }.to_h}
  end

  def count_file(item, counts, words)
    counts["files"] += 1
    counts["payload_bytes"] += item.size
    return if item.size.zero?

    text = item.read.force_encoding(Encoding::UTF_8)
    return counts["binary_files"] += 1 if binary_text?(text)

    count_text(text, counts, words)
  end

  def binary_text?(text)
    !text.valid_encoding? || text.include?("\0")
  end

  def count_text(text, counts, words)
    counts["lines"] += text.count("\n")
    counts["lines"] += 1 unless text.empty? || text.end_with?("\n")
    text.downcase.scan(/[[:alpha:]]+/) { |word| words[word] += 1 }
  end
end
