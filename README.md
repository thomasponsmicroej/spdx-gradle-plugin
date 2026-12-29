# spdx-gradle-plugin
An spdx gradle plugin

This project currently produces valid sboms for the projects we've tested. If it does not work for your case, please let us know in a new issue we can handle new use cases.

## Usage

#### Gradle Plugin Portal [![Gradle Plugin Portal](https://img.shields.io/maven-metadata/v/https/plugins.gradle.org/m2/org/spdx/spdx-gradle-plugin/maven-metadata.xml.svg?colorB=007ec6&label=latest)](https://plugins.gradle.org/plugin/org.spdx.sbom)
This plugin is published to Gradle Plugin Portal: https://plugins.gradle.org/plugin/org.spdx.sbom

#### Local Development
You can build and deploy locally and then use in your project

Install into local maven
```bash
$ git clone git@github.com:spdx/spdx-gradle-plugin
$ ./gradlew publishToMavenLocal -Pskip.signing
```

Add mavenLocal as a plugin repository (settings.gradle.kts)
```kotlin
pluginManagement {
 repositories {
     mavenLocal()
     gradlePluginPortal()
 }
}
```

### Basic Usage

Apply and configure the plugin
```kotlin
plugins {
  `java`
  ...
  id("org.spdx.sbom") version "0.13.0"
}
...
// there is no default build, you *must* specify a target
spdxSbom {
  targets {
    // create a target named "release",
    // this is used for the task name (spdxSbomForRelease)
    // and output file (release.spdx.json)
    create("release") {
      // configure here
    }
  }
}
```

run sbom generation (use --stacktrace to report bugs)
```bash
./gradlew :spdxSbomForRelease
# or use the aggregate task spdxSbom to run all sbom tasks
# ./gradlew :spdxSbom

output in: build/spdx/release.spdx.json
```

Example output for the plugin run on this project is [example.spdx.json](example.spdx.json)
(SPDX 2.3) and [example.spdx3.json](example.spdx3.json) (SPDX 3.0.1)

### Configuration

Tasks can be configured via the extension
```kotlin
spdxSbom {
  // don't download remote license data (defaults to false)
  onlyUseLocalLicenses.set(true)

  // the spdx version of all targets, "2.3" (default) or "3.0.1"
  spdxVersion.set("3.0.1")

  targets {
    // create a target named "release",
    // this is used for the task name (spdxSbomForRelease)
    // and output file (build/spdx/release.spdx.json)
    create("release") {
      // use a different configuration (or multiple configurations)
      // android users will need to set this to an android build specific configuration
      configurations.set(listOf("myCustomConfiguration"))

      // override the default output file
      outputFile.set(layout.buildDirectory.file("custom-spdx.filename"))

      // override the spdx version of this target only, a "3.0.1" target
      // writes json-ld to build/spdx/release.spdx3.json
      spdxVersion.set("2.3")

      // spdx 3 only: use the declared licenses as concluded licenses
      // (defaults to false), see "SPDX 3 and regulatory requirements"
      concludedLicenseFromDeclared.set(true)

      // spdx 3 only: the files of this project that you deliver, written with their names and hashes
      projectFiles.from(tasks.jar)

      // spdx 3 only: data for dependencies, used if their POM has no license, or no creator with an
      // email or a url. The pattern matches "group:name", the first match with a value is used
      dependency("com.example:*") {
        creator.set("Organization:Example Inc")
        creatorUrl.set("https://example.com") // or an email in creator
        license.set("Apache-2.0") // SPDX license or expression, or the name of another license
      }

      // provide scm info (usually from your CI)
      scm {
        uri.set("my-scm-repository")
        revision.set("asdfasdfasdf...")
      }

      // SPDX license or expression for this project (defaults to maven-publish POM licenses, else NOASSERTION)
      license.set("Apache-2.0") // or e.g. "Apache-2.0 OR MIT"

      // adjust properties of the document
      document {
        name.set("my spdx document")
        namespace.set("https://my.org/spdx/<some UUID>")
        // "Person:<name>" or "Organization:<name>", with an optional email in parentheses
        creator.set("Person:Goose Loosebazooka (goose@loosebazooka.com)")
        packageSupplier.set("Organization:loosebazooka industries")
        // spdx 3 only: urls of the creator and the supplier, required by BSI if they have no email
        creatorUrl.set("https://loosebazooka.com/goose")
        packageSupplierUrl.set("https://loosebazooka.com")

        // add an uber package on the document between the document and the
        // root module of the project being analyzed, you probably don't need this
        // but it's available if you want to describe the artifact in a special way
        uberPackage {
          // you must set all or none of these
          name.set("goose")
          version.set("1.2.3")
          supplier.set("Organization:loosebazooka industries")
          // spdx 3 only, optional
          supplierUrl.set("https://loosebazooka.com")
        }
    }
    // optionally have multiple targets
    // create("another") {
    // }
  }
}
```

#### SPDX 3 and regulatory requirements

A `3.0.1` target describes each component with the structure of the
[BSI TR-03183-2](https://www.bsi.bund.de/SharedDocs/Downloads/EN/BSI/Publications/TechGuidelines/TR03183/BSI-TR-03183-2_v2_1_0.html)
v2.1.0 SPDX mapping, which also covers the
[CISA 2026 Minimum Elements](https://www.cisa.gov/resources-tools/resources/2026-minimum-elements-software-bill-materials-sbom)
for an SBOM. BSI TR-03183-2 v2.1.0 requires SPDX 3.0.1, a `2.3` target cannot comply.

The plugin writes:
- data format name and version, SBOM uri (`document.namespace`)
- SBOM creator, from `document.creator` and `document.creatorUrl` (BSI requires an email or a url)
- timestamp (UTC), tool name and version, generation context (`build`)
- component name, version, creator (`originatedBy`) and supplier (`suppliedBy`), from
  `document.packageSupplier` and `document.packageSupplierUrl` for projects and from the POM organization
  or developers for dependencies, else from `dependency`
- home page of dependencies, from the POM
- one `software_File` per artifact file of a dependency, of a project that this project depends on, and of
  `projectFiles`, with its name, SHA-256 and SHA-512 hashes and the BSI executable, archive and structured properties,
  and the download url for dependencies
- dependencies (`dependsOn`) with their completeness
- declared licenses, from the POM for dependencies and from `license` or the `maven-publish` POM for
  projects (`hasDeclaredLicense`)
- concluded (distribution) licenses (`hasConcludedLicense`), `NOASSERTION` unless `concludedLicenseFromDeclared`
  is set, the plugin only knows the declared licenses. A license from `dependency` is a concluded license
- source code uri (`vcs` external reference), from `scm.uri` for projects and the POM `<scm><url>` for dependencies, BSI
  uses a separate source element for it
- purl identifiers of dependencies
- `NoAssertionLicense` for an unknown license, an unknown component creator or supplier is not written
- the plugin as the SBOM creator if `document.creator` is not set

The plugin does not write:
- local file dependencies, for example `files("libs/foo.jar")`, and the dependencies that these files need, Gradle does
  not know them. The plugin logs a warning and marks the dependencies of all projects as incomplete
- an SBOM version, SPDX 3.0.1 has no property for it
- an SBOM signature
- download urls and purl identifiers for projects, and files for the uber package
- download urls and purl identifiers for dependencies from a local (`file:`) repository, unless `mapRepoUri` gives
  another repository
- a component version for projects without a version
- ScanCode identifiers for licenses that are not on the SPDX license list, these licenses use
  `LicenseRef-spdx-gradle-plugin-<license name>` (with a number at the end when two names give the same id)
- effective licenses, source code hashes and `security.txt` urls (optional BSI fields)

#### Offline Mode / Local Licenses

By default, the plugin will attempt to connect to `https://spdx.org/licenses/` to fetch the latest standard licenses list.

If you are running in an offline environment or want to speed up builds by avoiding network requests, you can force the plugin to use the standard licenses cached locally inside the `java-spdx-library` dependency.

This can be configured in two ways:

1. **Via the Extension (Project level)**:
   ```kotlin
   spdxSbom {
     onlyUseLocalLicenses.set(true)
   }
   ```

2. **Via Gradle `--offline` flag**:
   Running a Gradle build in offline mode automatically defaults `onlyUseLocalLicenses` to `true`:
   ```bash
   ./gradlew spdxSbom --offline
   ```

### Notes
- Licensing and copyright is somewhat incomplete (works well for maven deps)
- Output is always json
- Repository Management: Repository discovery works by inspecting the repositories of the project
  being analyzed as well as repositories defined in `dependencyResolutionManagement` in `settings.gradle.kts`
  (or `settings.gradle`). For multi-project builds, it is highly recommended to define repositories
  at the settings level to ensure consistent discovery across all subprojects. This plugin may not
  interpret advanced resolution strategies correctly if the same dependency can be resolved from multiple
  locations and users should double check outputs in those cases.

### Experimental

We try our best to prevent breakages with experimental features, but they may change with no
warning. Check back here after every release if you use them.

#### Project Isolation
For projects using project isolation (`-Dorg.gradle.unsafe.isolated-projects=true`), project metadata (like version and group) for project dependencies is not automatically available to the plugin.

The preferred way to handle this is to apply the `org.spdx.sbom.settings` plugin in your `settings.gradle.kts` (or `settings.gradle`) file. This plugin automatically aggregates the necessary information from all projects in the build.

```kotlin
// settings.gradle.kts
plugins {
    id("org.spdx.sbom.settings") version "0.13.0"
}
```

If you cannot use the settings plugin, the project metadata will be marked as `NOASSERTION` in the generated SBOM for project dependencies.

#### Task Extension (probably bad idea to use)
use `taskExtension` to modify sbom data provided to the sbom task. The goal is
to gradually move these into the plugin extension, but they here for now. This may
mess with up-to-date checks and caching so be careful when using.

```kotlin
tasks.withType<SpdxSbomTask> {
   taskExtension.set(object : SpdxSbomTaskExtension {
       override fun mapRepoUri(input: URI, moduleId: ModuleVersionIdentifier): URI {
           // ignore input and return duck
           return URI.create("https://duck.com/repository")
       }
       override fun mapScmForProject(original: ScmInfo, projectInfo: ProjectInfo): ScmInfo {
           // ignore provided scminfo (from extension) and project info (the project we are looking for scm info)
           return ScmInfo.from("github.com/goose", "my-sha-is-also-a-goose")
       }
       override fun shouldCreatePackageForProject(projectInfo: ProjectInfo): Boolean {
           // return false to skip adding the project into SBOM if it doesn't represent an external dependency. All
           // dependencies of the skipped project will be analyzed and represented in the SBOM as dependencies of the
           // project's parent.
           return false
       }
   })
}
```

You can use the abstract class `DefaultSpdxSbomTaskExtension` if you don't want to implement all the methods
of the interface `SpdxSbomTaskExtension`.
