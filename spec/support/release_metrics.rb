# frozen_string_literal: true

require "stringio"

module ReleaseMetricsSpec
  def quietly
    capturing(stdout: true, stderr: true) { yield }
  end

  def capturing(stdout:, stderr:)
    original_stdout = $stdout
    original_stderr = $stderr
    $stdout = StringIO.new if stdout
    $stderr = StringIO.new if stderr
    yield
  ensure
    $stdout = original_stdout
    $stderr = original_stderr
  end

  def history
    Thread.current[:release_metrics_history]
  end

  def build_directory
    Thread.current[:release_metrics_build]
  end

  def gem_name
    ReleaseArtifacts.specification.name
  end

  def version
    ReleaseArtifacts.specification.version.to_s
  end

  def write_limits(max_bytes)
    File.write(File.join(history, "limits.json"), JSON.generate(gem_name => {
      "max_bytes" => max_bytes, "max_growth_percent" => 10
    }))
  end

  def report(candidate, **options, &block)
    quietly { printed_report(candidate, **options, &block) }
  end

  def printed_report(candidate, **options, &block)
    described_class.run(gem_name, candidate, history: history, **options, &block)
  end

  def sample(candidate)
    JSON.parse(File.read(File.join(history, gem_name, "#{candidate}.json")))
  end

  def build
    quietly { ReleaseArtifacts.build(build_directory, version) }
  end

  def baseline_counts
    {"bytes" => 1000, "payload_bytes" => 2000, "files" => 2, "lines" => 10,
     "binary_files" => 0, "words" => 10, "unique_words" => 1, "frequencies" => {"test" => 10}}
  end

  def growth_review(bytes)
    counts = baseline_counts.merge("bytes" => bytes, "frequencies" => {"test" => 12}, "words" => 12)
    data = {"schema" => 1, "name" => gem_name, "version" => "1.0", "platforms" => {"ruby" => baseline_counts}}
    quietly { ReleaseReport.new(history, data).save }
    data["version"] = "1.1"
    data["platforms"]["ruby"] = counts
    ReleaseReport.new(history, data)
  end

  def replace_saved_digest
    original = sample(version)
    original.fetch("platforms").fetch("ruby")["sha256"] = "0" * 64
    File.write(File.join(history, gem_name, "#{version}.json"), JSON.generate(original))
    original
  end

  def write_prior_measurement(old, artifacts, bytes)
    metrics = artifacts.to_h { |artifact| [artifact[:platform], described_class.measure(artifact[:path])] }
    metrics.fetch("ruby")["bytes"] = bytes
    File.write(File.join(history, gem_name, "#{old}.json"), JSON.generate(
      "name" => gem_name, "version" => old, "schema" => 1, "platforms" => metrics
    ))
  end

  def capture_growth_failure(artifacts)
    report(version, record: true) { artifacts }
    nil
  rescue SystemExit => error
    error
  end

  def ignore_system_exit
    yield
  rescue SystemExit
    nil
  end

  def run_build_only
    Dir.mktmpdir do |directory|
      output, error, status = Open3.capture3(
        Gem.ruby, "usr/bin/release.rb", "--build-only", "--output", directory
      )
      {output: output, error: error, status: status, gems: Dir[File.join(directory, "*.gem")]}
    end
  end

  def measure_sample_archive
    Dir.mktmpdir do |root|
      path = build_sample_archive(root)
      File.write(File.join(root, "a.txt"), "changed")
      {counts: ReleaseMetrics.measure(path), sha256: Digest::SHA256.file(path).hexdigest, bytes: File.size(path)}
    end
  end

  def build_sample_archive(root)
    output, error, status = Open3.capture3(Gem.ruby, "-e", sample_archive_script, root)
    raise error unless status.success?

    output.lines.last.to_s.strip
  end

  def sample_archive_script
    <<~'RUBY'
      require "rubygems/package"
      root = ARGV.fetch(0)
      File.binwrite(File.join(root, "a.txt"), "Zebra! Ääni\n\nääni_a")
      File.binwrite(File.join(root, "b.txt"), "zebra\n")
      File.binwrite(File.join(root, "c.bin"), "skip\0me\n")
      File.binwrite(File.join(root, "d.bin"), "\xFF")
      File.write(File.join(root, "empty"), "")
      spec = Gem::Specification.new do |gem|
        gem.name = "sample"
        gem.version = "1.0"
        gem.authors = ["Test"]
        gem.summary = "Sample"
        gem.files = %w[a.txt b.txt c.bin d.bin empty]
      end
      path = File.join(root, "sample-1.0.gem")
      Dir.chdir(root) { Gem::Package.build(spec, true, false, path) }
      puts path
    RUBY
  end
end
