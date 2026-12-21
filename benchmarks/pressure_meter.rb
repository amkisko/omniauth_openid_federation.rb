# frozen_string_literal: true

require "json"

module PressureMeter
  def clock
    Process.clock_gettime(Process::CLOCK_MONOTONIC, :nanosecond)
  end

  def percentiles(stages)
    stages.transform_values { |values| values.sort.fetch((0.95 * values.size).ceil - 1) }
  end

  def measure(ops)
    stages = self::STAGES.to_h { |name| [name, []] }
    GC.start
    before = GC.stat(:total_allocated_objects)
    cpu = Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID)
    start = clock
    ops.times { exercise(stages) }
    elapsed = clock - start
    cpu = Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID) - cpu
    allocated = GC.stat(:total_allocated_objects) - before
    percentiles(stages).merge(wall_ms: elapsed / 1e6, cpu_ms: cpu * 1000, allocated: allocated)
  end

  def calibrate
    first, second = self::STAGES
    fixture = {first => (1..20).to_a, second => (1..20).map { |n| n * 3 }}
    raise "bad stage separation" unless percentiles(fixture) == {first => 19, second => 57}
    sample = measure(100)
    raise "bad aggregate" unless sample[:wall_ms] * 1e6 > sample[first] + sample[second] && sample[:cpu_ms].positive?
    puts JSON.generate(calibration: percentiles(fixture), sample: sample)
  end

  def run(baseline: 500, stress: 2000)
    scenario = ENV.fetch("SCENARIO", "calibrate")
    return calibrate if scenario == "calibrate"

    raise "unknown scenario" unless %w[baseline stress measure gate propose].include?(scenario)
    count = Integer(ENV.fetch("SAMPLES", "5"))
    raise "use at least three samples" if count < 3
    ops = (scenario == "baseline") ? baseline : stress
    calibrate
    samples = Array.new(count) { measure(ops) }
    median = samples.first.keys.to_h do |name|
      values = samples.map { |sample| sample.fetch(name) }.sort
      [name, (values[(count - 1) / 2] + values[count / 2]) / 2.0]
    end
    puts JSON.generate(ops: ops, samples: samples, median: median)
    if scenario == "propose"
      puts JSON.generate(median.transform_values { |value| value * 1.15 })
    elsif scenario == "gate"
      limits = JSON.parse(File.read(self::LIMITS))
      failed = median.keys.select { |name| median.fetch(name) > limits.fetch(name.to_s) }
      puts JSON.generate(failed: failed)
      exit 1 if failed.any?
    end
  end
end
