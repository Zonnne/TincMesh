fastlane documentation
----

# Installation

Make sure you have the latest version of the Xcode command line tools installed:

```sh
xcode-select --install
```

For _fastlane_ installation instructions, see [Installing _fastlane_](https://docs.fastlane.tools/#installing-fastlane)

# Available Actions

## iOS

### ios generate

```sh
[bundle exec] fastlane ios generate
```

Generate TincMesh.xcodeproj from project.yml

### ios build

```sh
[bundle exec] fastlane ios build
```

Archive a signed App Store build into build/TincMesh.ipa

### ios beta

```sh
[bundle exec] fastlane ios beta
```

Build and upload to TestFlight (internal testers get it automatically)

### ios metadata

```sh
[bundle exec] fastlane ios metadata
```

Upload App Store metadata (no binary, no screenshots)

### ios screenshots_upload

```sh
[bundle exec] fastlane ios screenshots_upload
```

Upload App Store screenshots from fastlane/screenshots

### ios release

```sh
[bundle exec] fastlane ios release
```

Submit the latest processed build for App Review

----

This README.md is auto-generated and will be re-generated every time [_fastlane_](https://fastlane.tools) is run.

More information about _fastlane_ can be found on [fastlane.tools](https://fastlane.tools).

The documentation of _fastlane_ can be found on [docs.fastlane.tools](https://docs.fastlane.tools).
