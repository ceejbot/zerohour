_help:
    just -l

# Run all unit tests using nextest.
test:
    cargo nextest run --future-incompat-report

# Run the nightly formatter.
fmt:
    cargo +nightly fmt

# Run the same checks we run in CI. Requires nightly.
ci: test fmt
    cargo clippy --all-targets
    cargo test --doc

# Install required tools
setup:
    brew tap ceejbot/tap
    brew install cargo-nextest tomato semver-bump
    rustup install nightly

# Tag a new version for release.
version BUMP:
    #!/usr/bin/env bash
    set -e
    current=$(tomato get package.version Cargo.toml)
    version=$(semver-bump {{ BUMP }} "$current")
    tomato set package.version "$version" Cargo.toml &> /dev/null
    cargo generate-lockfile
    git commit Cargo.toml -m "v${version}"
    git tag "v${version}"
    echo "Release tagged for version v${version}"
