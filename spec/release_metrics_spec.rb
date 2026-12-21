require "spec_helper"
require "open3"
require "digest"
require "json"
require "tmpdir"
require "fileutils"
require "rubygems/package"
require_relative "../usr/lib/release_artifacts"
require_relative "../usr/lib/release_metrics"

RSpec.describe ReleaseMetrics do
  around do |example|
    Dir.mktmpdir do |root|
      Thread.current[:release_metrics_history] = File.join(root, "history")
      Thread.current[:release_metrics_build] = File.join(root, "build")
      FileUtils.mkdir_p(File.join(history, gem_name))
      write_limits(500_000)
      example.run
    end
  ensure
    Thread.current[:release_metrics_history] = nil
    Thread.current[:release_metrics_build] = nil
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
    described_class.run(gem_name, candidate, history: history, **options, &block)
  end

  def sample(candidate)
    JSON.parse(File.read(File.join(history, gem_name, "#{candidate}.json")))
  end

  def build
    ReleaseArtifacts.build(build_directory, version)
  end

  def baseline_counts
    {"bytes" => 1000, "payload_bytes" => 2000, "files" => 2, "lines" => 10,
     "binary_files" => 0, "words" => 10, "unique_words" => 1, "frequencies" => {"test" => 10}}
  end

  it "prints the frequency change at the exact growth limit" do
    counts = baseline_counts
    data = {"schema" => 1, "name" => gem_name, "version" => "1.0", "platforms" => {"ruby" => counts}}
    ReleaseReport.new(history, data).save
    data["version"] = "1.1"
    counts.merge!("bytes" => 1100, "frequencies" => {"test" => 12}, "words" => 12)
    review = ReleaseReport.new(history, data)

    expect { review.review(record: true, publish: false) }.to output(/test=12\(\+2\)/).to_stdout
  end

  it "rejects one byte over the growth limit before publication" do
    review = growth_review(1101)

    expect { review.review(record: false, publish: true) }.to raise_error(SystemExit)
  end

  it "reports the growth limit when publication is refused" do
    review = growth_review(1101)

    expect do
      review.review(record: false, publish: true)
    rescue SystemExit
      nil
    end.to output(/growth exceeds 10%/).to_stderr
  end

  it "refuses publication when the version record is missing" do
    artifacts = build

    expect { report(version, publish: true) { artifacts } }.to raise_error(SystemExit)
  end

  it "refuses publication when the saved digest no longer matches" do
    artifacts = build
    report(version, record: true) { artifacts }
    replace_saved_digest

    expect { report(version, publish: true, reused: true) { artifacts } }.to raise_error(SystemExit)
  end

  it "keeps the original sample when a second recording sees different bytes" do
    artifacts = build
    report(version, record: true) { artifacts }
    original = replace_saved_digest
    begin
      report(version, record: true) { artifacts }
    rescue SystemExit
      nil
    end

    expect(sample(version)).to eq(original)
  end

  it "counts archived files, final lines and Unicode words while excluding binary content" do
    expect(measure_sample_archive.fetch(:counts)).to include(
      "files" => 5, "binary_files" => 2, "lines" => 4, "words" => 5, "unique_words" => 3
    )
  end

  it "records the measured archive digest" do
    measured = measure_sample_archive

    expect(measured.fetch(:counts).fetch("sha256")).to eq(measured.fetch(:sha256))
  end

  it "records the measured archive size" do
    measured = measure_sample_archive

    expect(measured.fetch(:counts).fetch("bytes")).to eq(measured.fetch(:bytes))
  end

  it "orders frequent words by count and then alphabetically" do
    expect(measure_sample_archive.fetch(:counts).fetch("frequencies").to_a).to eq(
      [["zebra", 2], ["ääni", 2], ["a", 1]]
    )
  end

  it "rejects an archive that is not a gem" do
    Dir.mktmpdir do |root|
      path = File.join(root, "invalid.gem")
      File.write(path, "bad")

      expect { described_class.measure(path) }.to raise_error(Gem::Package::FormatError)
    end
  end

  it "prints that there is no earlier version when recording" do
    expect { report(version, record: true) { build } }.to output(/no earlier version/i).to_stdout
  end

  it "records a positive build time" do
    report(version, record: true) { build }

    expect(sample(version).fetch("build").fetch("wall_seconds")).to be_positive
  end

  it "records the ruby platform for the measured archive" do
    report(version, record: true) { build }

    expect(sample(version).fetch("platforms").keys).to contain_exactly("ruby")
  end

  it "records the measured archive bytes, digest and file count" do
    artifacts = report(version, record: true) { build }
    artifact = artifacts.fetch(0)

    expect(sample(version).fetch("platforms").fetch("ruby")).to include(
      "bytes" => File.size(artifact.fetch(:path)),
      "sha256" => artifact.fetch(:sha),
      "files" => Gem::Package.new(artifact.fetch(:path)).contents.size
    )
  end

  it "prints that a retry reused the saved archives" do
    report(version, record: true) { build }

    expect do
      report(version, reused: true, publish: true) { ReleaseArtifacts.read(build_directory, version) }
    end.to output(/reused/i).to_stdout
  end

  it "keeps a retry read-only after the archive is recorded" do
    report(version, record: true) { build }
    saved = sample(version)
    report(version, reused: true, publish: true) { ReleaseArtifacts.read(build_directory, version) }

    expect(sample(version)).to eq(saved)
  end

  it "compares versions numerically and refuses unexpected archive growth" do
    artifacts = build
    write_prior_measurement("0.0.9", artifacts, 239_000)
    write_prior_measurement("0.0.10", artifacts, 1)
    error = capture_growth_failure(artifacts)

    expect(error.status).to eq(1)
  end

  it "names the later recorded version when refusing archive growth" do
    artifacts = build
    write_prior_measurement("0.0.9", artifacts, 239_000)
    write_prior_measurement("0.0.10", artifacts, 1)

    expect do
      report(version, record: true) { artifacts }
    rescue SystemExit
      nil
    end.to output(/0\.0\.10.*ruby.*bytes/mi).to_stdout
  end

  it "does not write a new sample when growth exceeds the limit" do
    artifacts = build
    write_prior_measurement("0.0.10", artifacts, 1)
    capture_growth_failure(artifacts)

    expect(File).not_to exist(File.join(history, gem_name, "#{version}.json"))
  end

  it "enforces absolute bytes even without a baseline" do
    artifacts = report(version, record: true) { build }
    write_limits(1)

    expect { report(version, record: true) { artifacts } }.to raise_error(SystemExit)
  end

  it "protects an existing record when the absolute limit fails" do
    artifacts = report(version, record: true) { build }
    original = sample(version)
    write_limits(1)
    begin
      report(version, record: true) { artifacts }
    rescue SystemExit
      nil
    end

    expect(sample(version)).to eq(original)
  end

  it "does not silently skip growth checks when an earlier platform measurement is missing" do
    entry = {"schema" => 1, "name" => gem_name, "version" => "0.0.1", "platforms" => {"ruby" => nil}}
    File.write(File.join(history, gem_name, "0.0.1.json"), JSON.generate(entry))

    expect { report(version) { build } }.to raise_error(SystemExit)
  end

  it "builds the release archive without recording a sample" do
    result = run_build_only

    expect(result.fetch(:status)).to be_success, "#{result.fetch(:output)}\n#{result.fetch(:error)}"
  end

  it "prints release metrics when building without recording" do
    expect(run_build_only.fetch(:output)).to include("Release metrics:")
  end

  it "writes one gem when building without recording" do
    expect(run_build_only.fetch(:gems).size).to eq(1)
  end

  it "leaves the recorded sample unchanged when building without recording" do
    record = File.join("benchmarks/releases", gem_name, "#{version}.json")
    before = File.exist?(record) ? File.read(record) : nil
    run_build_only

    if before
      expect(File.read(record)).to eq(before)
    else
      expect(File).not_to exist(record)
    end
  end

  def growth_review(bytes)
    counts = baseline_counts.merge("bytes" => bytes, "frequencies" => {"test" => 12}, "words" => 12)
    data = {"schema" => 1, "name" => gem_name, "version" => "1.0", "platforms" => {"ruby" => baseline_counts}}
    ReleaseReport.new(history, data).save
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
      # rubocop:disable ThreadSafety/DirChdir -- gem packaging reads files from the working directory
      Dir.chdir(root) do
        write_sample_files
        path = Gem::Package.build(sample_specification, true)
        File.write("a.txt", "changed")
        {counts: described_class.measure(path), sha256: Digest::SHA256.file(path).hexdigest, bytes: File.size(path)}
      end
      # rubocop:enable ThreadSafety/DirChdir
    end
  end

  def write_sample_files
    File.binwrite("a.txt", "Zebra! Ääni\n\nääni_a")
    File.binwrite("b.txt", "zebra\n")
    File.binwrite("c.bin", "skip\0me\n")
    File.binwrite("d.bin", "\xFF")
    File.write("empty", "")
  end

  def sample_specification
    Gem::Specification.new do |gem|
      gem.name = "sample"
      gem.version = "1.0"
      gem.authors = ["Test"]
      gem.summary = "Sample"
      gem.files = %w[a.txt b.txt c.bin d.bin empty]
    end
  end
end
