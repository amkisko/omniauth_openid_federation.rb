require_relative "lib/omniauth_openid_federation/version"

Gem::Specification.new do |spec|
  spec.name = "omniauth_openid_federation"
  spec.version = OmniauthOpenidFederation::VERSION
  spec.authors = ["Andrei Makarov"]
  spec.email = ["contact@kiskolabs.com"]

  spec.summary = "OmniAuth strategy for OpenID Federation providers with signed request objects and ID token encryption."
  spec.description = "Custom OmniAuth strategy for OpenID Federation providers supporting signed request objects (RFC 9101), ID token encryption/decryption, client assertion (private_key_jwt), and OpenID Federation entity statements. Framework-agnostic and works with Rails, Sinatra, Rack, and other Rack-compatible frameworks."
  spec.homepage = "https://github.com/amkisko/omniauth_openid_federation.rb"
  spec.license = "MIT"

  spec.files = Dir.chdir(File.expand_path(__dir__)) do
    Dir["lib/**/*", "app/**/*", "config/**/*", "sig/**/*", "README.md", "LICENSE*", "CHANGELOG.md", "SECURITY.md"].select { |f| File.file?(f) }
  end
  spec.require_paths = ["lib"]
  spec.required_ruby_version = ">= 3.4"
  spec.required_rubygems_version = ">= 3.3.0"

  spec.metadata = {
    "source_code_uri" => "https://github.com/amkisko/omniauth_openid_federation.rb",
    "changelog_uri" => "https://github.com/amkisko/omniauth_openid_federation.rb/blob/main/CHANGELOG.md",
    "bug_tracker_uri" => "https://github.com/amkisko/omniauth_openid_federation.rb/issues",
    "rubygems_mfa_required" => "true",
    "documentation_uri" => "https://rubydoc.info/gems/omniauth_openid_federation"
  }

  spec.add_runtime_dependency "omniauth", "~> 2.4", ">= 2.4.3"
  spec.add_runtime_dependency "omniauth-oauth2", "~> 1.8", ">= 1.10.1"
  spec.add_runtime_dependency "oauth2", "~> 2.1"
  spec.add_runtime_dependency "jwt", "~> 3.3", ">= 3.3.1"
  spec.add_runtime_dependency "jwe", "~> 1.1"
  spec.add_runtime_dependency "http", "~> 6.0"

  spec.add_development_dependency "rspec", "~> 3.13"
  spec.add_development_dependency "polyrun", "~> 3.3"
  spec.add_development_dependency "prosopite", "~> 2.0"
  spec.add_development_dependency "webmock", "~> 3.26", ">= 3.26.2"
  spec.add_development_dependency "rake", "~> 13.3"
  spec.add_development_dependency "standard", "~> 1.52"
  spec.add_development_dependency "standard-custom", "~> 1.0"
  spec.add_development_dependency "standard-performance", "~> 1.8"
  spec.add_development_dependency "standard-rails", "~> 1.5"
  spec.add_development_dependency "standard-rspec", "~> 0.3"
  spec.add_development_dependency "rubocop-rails", "~> 2.33"
  spec.add_development_dependency "rubocop-rspec", "~> 3.8"
  spec.add_development_dependency "rubocop-thread_safety", "~> 0.7"
  spec.add_development_dependency "appraisal", "~> 2.5"
  spec.add_development_dependency "memory_profiler", "~> 1.1"
  spec.add_development_dependency "mutex_m"
  spec.add_development_dependency "rbs", "~> 4.0"
  spec.add_development_dependency "webrick", "~> 1.9"
  # Rodauth + rodauth-omniauth for integration testing with OpenID Federation strategy
  spec.add_development_dependency "rodauth", "~> 2.0", ">= 2.50.0"
  spec.add_development_dependency "rodauth-omniauth", "~> 0.6"
  spec.add_development_dependency "sequel", "~> 5.0"
  spec.add_development_dependency "sqlite3", "~> 2.0", ">= 2.10.2"
  spec.add_development_dependency "rack-test", "~> 2.0"
  spec.add_development_dependency "tilt", "~> 2.0" # Required by Rodauth for rendering
  spec.add_development_dependency "bcrypt", "~> 3.1" # Required by Rodauth for password hashing
  spec.add_development_dependency "bundler-audit", "~> 0.9"
end
