require "spec_helper"
require "open3"
require "digest"
require "json"
require "tmpdir"
require "fileutils"
require "rubygems/package"
require_relative "../usr/lib/release_artifacts"
require_relative "../usr/lib/release_metrics"
require_relative "support/release_metrics"

RSpec.describe ReleaseMetrics do
  include ReleaseMetricsSpec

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

  it "prints the frequency change at the exact growth limit" do
    counts = baseline_counts
    data = {"schema" => 1, "name" => gem_name, "version" => "1.0", "platforms" => {"ruby" => counts}}
    quietly { ReleaseReport.new(history, data).save }
    data["version"] = "1.1"
    counts.merge!("bytes" => 1100, "frequencies" => {"test" => 12}, "words" => 12)

    expect { ReleaseReport.new(history, data).review(record: true, publish: false) }.to output(/test=12\(\+2\)/).to_stdout
  end

  it "rejects one byte over the growth limit before publication" do
    expect { quietly { growth_review(1101).review(record: false, publish: true) } }.to raise_error(SystemExit)
  end

  it "reports the growth limit when publication is refused" do
    expect { ignore_system_exit { capturing(stdout: true, stderr: false) { growth_review(1101).review(record: false, publish: true) } } }
      .to output(/growth exceeds 10%/).to_stderr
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
    ignore_system_exit { report(version, record: true) { artifacts } }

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
    expect { printed_report(version, record: true) { build } }.to output(/no earlier version/i).to_stdout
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
      printed_report(version, reused: true, publish: true) { ReleaseArtifacts.read(build_directory, version) }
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

    expect(capture_growth_failure(artifacts).status).to eq(1)
  end

  it "names the later recorded version when refusing archive growth" do
    artifacts = build
    write_prior_measurement("0.0.9", artifacts, 239_000)
    write_prior_measurement("0.0.10", artifacts, 1)

    expect { ignore_system_exit { capturing(stdout: false, stderr: true) { printed_report(version, record: true) { artifacts } } } }
      .to output(/0\.0\.10.*ruby.*bytes/mi).to_stdout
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
    ignore_system_exit { report(version, record: true) { artifacts } }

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
    after = File.exist?(record) ? File.read(record) : nil

    expect(after).to eq(before)
  end
end
