# Release Process

How ZViz releases are made.

## Version Scheme

`MAJOR.MINOR.PATCH`

- MAJOR: Breaking changes
- MINOR: New features
- PATCH: Bug fixes

## Release Steps

1. Update version in `src/main.zig`
2. Update CHANGELOG.md: move the `## [Unreleased]` entries into a new `## [X.Y.Z] - YYYY-MM-DD` section
3. Create git tag `vX.Y.Z` and push it
4. GitHub Actions builds releases and uses that changelog section as the release notes (the release fails if the section is missing)
