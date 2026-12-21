# Release measurements

Measure the actual archive before approving a release. The files in this directory stay outside the gem.

## Prepare a version

Build the candidate and record its measurements:

```sh
ruby usr/bin/release.rb --build-only --record-metrics --output tmp/candidate
```

Omit `--record-metrics` for an ordinary build or a CI check. Both modes print the comparison and enforce [the limits](limits.json). Only an explicit recording writes a version file under `benchmarks/releases/<gem>/<version>.json`. Review it with the version change. Keep the measured archive for publication and retry. A record describes a candidate until publication is confirmed.

A second recording of identical archives keeps the original sample. If an unpublished candidate changes, inspect the difference, move its old JSON outside the history directory and record again. Never replace a published version's record. Keep the history and limits in version control.

## Record a published earlier version

Measure the archive that was published. A rebuild of an older tag can change the bytes and SHA-256. Fetch that gem, confirm its name, version and platform, then record the measurement with no build time:

```sh
mkdir -p tmp/previous
(cd tmp/previous && gem fetch omniauth_openid_federation -v 2.4.0)
```

Record the fetched archive from the repository root:

```sh
ruby -e '
require "digest"
require "rubygems/package"
require_relative "usr/lib/release_metrics"
path = "tmp/previous/omniauth_openid_federation-2.4.0.gem"
spec = Gem::Package.new(path).spec
abort "unexpected gem" unless spec.name == "omniauth_openid_federation" && spec.version.to_s == "2.4.0" && spec.platform.to_s == "ruby"
sha = Digest::SHA256.file(path).hexdigest
ReleaseMetrics.run(spec.name, "2.4.0", record: true, reused: true) { [{platform: "ruby", path: path, sha: sha}] }
'
```

The comparison then uses that file as the baseline for a later candidate.

## Read the comparison

The comparison uses the greatest recorded version below the candidate according to `Gem::Version`. The current version cannot serve as its own baseline.

- `bytes` is the length of the complete .gem archive. CI and publication stop if the archive exceeds the byte ceiling in `limits.json` or grows by more than 10 percent. A first version still has the absolute limit. The check uses integer arithmetic before rounding the displayed percentages.
- `payload_bytes` sums regular file lengths in the archive. It excludes tar headers and installation output.
- `files` counts regular files, including empty and binary files. Invalid UTF-8 or a NUL byte marks a file as binary. Binary files contribute to both byte counts and the file count.
- `lines` counts LF characters in text, including blank lines, plus one for a final unterminated line. It includes code, comments, documentation and other text.
- `words` counts runs of Unicode letters after lowercasing. Digits and underscores separate words. `unique_words` counts distinct words. The 15 most frequent words appear in descending count order, with alphabetical ties. A word gets a change count only if it appears in both lists.
- Numeric differences use the previous value as the denominator. A zero denominator displays `n/a`. Only archive bytes determine the size limits.
- `build.wall_seconds` measures wall time with the monotonic clock for the whole build, including the builder's archive checks and excluding the text analysis. Existing archives have no observed build time. Context timestamps describe this measurement run.

When a limit fails, inspect the package file list and compare the payload and archive changes. Check for generated reports, fixtures, caches or vendored files added accidentally. If the increase is intentional, review the limits and the new record with the change. Do not edit historical counts to make the comparison pass.

## Publish the measured file

The normal release path and `--artifacts DIR` remeasure both the content and SHA-256 before asking for confirmation. A missing or mismatched version record stops publication. Use `--artifacts` with the retained directory when rebuilding changes the bytes, including when a different RubyGems version packages the same files. Do not rebuild over the retained directory. A successful measurement does not establish that the package was uploaded.
