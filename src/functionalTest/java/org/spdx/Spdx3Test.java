/*
 * Copyright 2026 The Project Authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.spdx;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.hamcrest.MatcherAssert;
import org.hamcrest.Matchers;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.CleanupMode;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.spdx.test.FunctionalTest;
import org.spdx.test.Spdx3Graph;
import org.spdx.tools.SpdxVerificationException;

public class Spdx3Test {

  @TempDir(cleanup = CleanupMode.ON_SUCCESS)
  Path projectDir;

  @ParameterizedTest
  @ValueSource(
      strings = {
        "-Dorg.gradle.unsafe.isolated-projects=false",
        "-Dorg.gradle.unsafe.isolated-projects=true"
      })
  void spdx3Target(String isolationParam) throws IOException, SpdxVerificationException {
    var test =
        FunctionalTest.newTest(projectDir)
            .newKotlinSettings("spdx-functional-test-project", "sub-project")
            .newFile(
                "build.gradle.kts",
                """
                plugins {
                  id("org.spdx.sbom")
                  java
                }
                version = 1
                repositories {
                  google()
                  mavenCentral()
                }
                dependencies {
                  implementation("android.arch.persistence:db:1.1.1")
                  implementation("dev.sigstore:sigstore-java:0.3.0")
                  implementation(project(":sub-project"))
                }

                spdxSbom {
                  spdxVersion.set("3.0.1")
                  targets {
                    create("release") {
                      concludedLicenseFromDeclared.set(true)
                      scm {
                        uri.set("https://github.com/spdx/spdx-gradle-plugin")
                        revision.set("abc123")
                      }
                      document {
                        namespace.set("https://example.com/spdx3-test")
                        creator.set("Organization: Goose Inc (goose@example.com)")
                      }
                    }
                  }
                }
                """)
            .newFile(
                "sub-project/build.gradle",
                """
                plugins {
                  id('java')
                }
                """);

    var args =
        new String[] {
          "spdxSbomForRelease", "--stacktrace", "--configuration-cache", isolationParam
        };
    var result = test.newGradleRunner().withArguments(args).build();

    Path outputFile = test.getFile("build/spdx/release.spdx3.json");
    var sbom = test.verifySpdx3(outputFile);
    MatcherAssert.assertThat(sbom, Matchers.containsString("\"software_Sbom\""));
    MatcherAssert.assertThat(sbom, Matchers.containsString("\"hasDistributionArtifact\""));
    MatcherAssert.assertThat(sbom, Matchers.containsString("\"hasConcludedLicense\""));
    MatcherAssert.assertThat(sbom, Matchers.containsString("\"sha512\""));
    MatcherAssert.assertThat(sbom, Matchers.not(Matchers.containsString("\"sha1\"")));
    MatcherAssert.assertThat(sbom, Matchers.containsString("goose@example.com"));
    MatcherAssert.assertThat(
        sbom, Matchers.containsString("\"git+https://github.com/spdx/spdx-gradle-plugin@abc123\""));
    MatcherAssert.assertThat(sbom, Matchers.containsString("\"software_sourceInfo\""));
    MatcherAssert.assertThat(
        result.getOutput(),
        Matchers.containsString(
            "BSI TR-03183-2 requires a component version, but project: sub-project"));
    MatcherAssert.assertThat(
        result.getOutput(), Matchers.not(Matchers.containsString("Missing licenseText")));
    MatcherAssert.assertThat(
        Files.exists(test.getFile("build/spdx/release.spdx.json")), Matchers.is(false));

    // Delete the output and re-run to verify configuration-cache reuse
    Files.delete(outputFile);
    var cachedRun = test.newGradleRunner().withArguments(args).build();
    MatcherAssert.assertThat(
        cachedRun.getOutput(), Matchers.containsString("Reusing configuration cache"));
    assertEquals(
        Spdx3Graph.parse(sbom).getTargets("dependsOn"),
        Spdx3Graph.parse(test.verifySpdx3(outputFile)).getTargets("dependsOn"));
  }

  @Test
  void targetOverridesSpdxVersion() throws IOException, SpdxVerificationException {
    var test =
        FunctionalTest.newTest(projectDir)
            .newKotlinSettings("spdx-functional-test-project")
            .newFile(
                "build.gradle.kts",
                """
                plugins {
                  id("org.spdx.sbom")
                  java
                }
                version = 1
                repositories {
                  mavenCentral()
                }
                dependencies {
                  implementation("dev.sigstore:sigstore-java:0.3.0")
                }

                spdxSbom {
                  spdxVersion.set("3.0.1")
                  targets {
                    create("release") {
                      spdxVersion.set("2.3")
                    }
                    create("spdx3")
                  }
                }
                """);

    var result = test.newGradleRunner().withArguments("spdxSbom", "--stacktrace").build();

    test.verifyBasic(test.getFile("build/spdx/release.spdx.json"));
    var sbom = test.verifySpdx3(test.getFile("build/spdx/spdx3.spdx3.json"));
    assertEquals(
        Set.of(Set.of("NoAssertionLicense")),
        Set.copyOf(Spdx3Graph.parse(sbom).getTargets("hasConcludedLicense").values()));
    MatcherAssert.assertThat(sbom, Matchers.not(Matchers.containsString("no-scm")));
    assertEquals(
        "[\"build\"]",
        Spdx3Graph.parse(sbom)
            .getElements("software_Sbom")
            .get(0)
            .getAsJsonArray("software_sbomType")
            .toString());
    MatcherAssert.assertThat(
        result.getOutput(), Matchers.containsString("spdx 3 sboms should use a unique namespace"));
    MatcherAssert.assertThat(
        result.getOutput(),
        Matchers.containsString("spdx 3 sboms should set document.creator with an email or a url"));
    MatcherAssert.assertThat(
        result.getOutput(), Matchers.not(Matchers.containsString("Missing licenseText")));
  }

  @Test
  void projectLicenses() throws IOException, SpdxVerificationException {
    var test =
        FunctionalTest.newTest(projectDir)
            .newKotlinSettings("spdx-functional-test-project", "sub-project")
            .newFile(
                "build.gradle.kts",
                """
                plugins {
                  id("org.spdx.sbom")
                  java
                }
                version = 1
                dependencies {
                  implementation(project(":sub-project"))
                }

                spdxSbom {
                  onlyUseLocalLicenses.set(true)
                  spdxVersion.set("3.0.1")
                  targets {
                    create("release") {
                      license.set("Apache-2.0 OR MIT")
                      document {
                        creator.set("Organization:Goose Inc")
                        creatorUrl.set("https://example.com/goose")
                        packageSupplier.set("Organization:Duck Inc")
                        uberPackage {
                          name.set("goose")
                          version.set("1.2.3")
                          supplier.set("Organization:loosebazooka industries")
                          supplierUrl.set("https://example.com/loosebazooka")
                        }
                      }
                    }
                    create("none") {
                      outputFile.set(layout.buildDirectory.file("custom.json"))
                      license.set("NONE")
                    }
                  }
                }
                """)
            .newFile(
                "sub-project/build.gradle.kts",
                """
                plugins {
                  java
                  `maven-publish`
                }
                version = 2
                publishing {
                  publications {
                    create<MavenPublication>("mavenJava") {
                      from(components["java"])
                      pom {
                        licenses {
                          license {
                            name.set("BSD-3-Clause")
                          }
                        }
                      }
                    }
                  }
                }
                """);

    var result = test.newGradleRunner().withArguments("spdxSbomForRelease", "--stacktrace").build();
    test.newGradleRunner().withArguments("spdxSbomForNone", "--stacktrace").build();

    MatcherAssert.assertThat(
        result.getOutput(),
        Matchers.containsString("spdx 3 sboms should set document.packageSupplier with an email"));
    MatcherAssert.assertThat(
        result.getOutput(), Matchers.not(Matchers.containsString("should set document.creator")));
    MatcherAssert.assertThat(
        result.getOutput(),
        Matchers.not(Matchers.containsString("should set uberPackage.supplier")));

    var release = Spdx3Graph.parse(test.verifySpdx3(test.getFile("build/spdx/release.spdx3.json")));
    assertEquals(
        Map.of(
            "goose", Set.of("Apache-2.0 OR MIT"),
            "spdx-functional-test-project", Set.of("Apache-2.0 OR MIT"),
            "sub-project", Set.of("BSD-3-Clause")),
        release.getTargets("hasDeclaredLicense"));
    assertEquals("complete", release.getCompleteness("goose", "hasDeclaredLicense"));
    assertEquals(
        List.of("urlScheme https://example.com/goose"),
        getIdentifiers(release.getElement("Organization", "Goose Inc")));
    assertEquals(
        List.of("urlScheme https://example.com/loosebazooka"),
        getIdentifiers(release.getElement("Organization", "loosebazooka industries")));
    assertEquals(false, release.getElement("Organization", "Duck Inc").has("externalIdentifier"));
    var sbom = release.getElements("software_Sbom").get(0);
    assertEquals(List.of("goose"), release.getNames(sbom, "rootElement"));
    assertEquals(
        List.of("loosebazooka industries"),
        release.getNames(release.getElement("software_Package", "goose"), "originatedBy"));
    assertEquals(
        Map.of(
            "goose", Set.of("spdx-functional-test-project"),
            "spdx-functional-test-project", Set.of("sub-project"),
            "sub-project", Set.of("NoneElement")),
        release.getTargets("dependsOn"));
    var document = release.getElements("SpdxDocument").get(0);
    assertEquals(
        "[\"core\",\"software\",\"simpleLicensing\"]",
        document.getAsJsonArray("profileConformance").toString());

    var none = Spdx3Graph.parse(test.verifySpdx3(test.getFile("build/custom.json")));
    assertEquals(
        Set.of("NoneLicense"),
        none.getTargets("hasDeclaredLicense").get("spdx-functional-test-project"));
    MatcherAssert.assertThat(
        Files.exists(test.getFile("build/spdx/none.spdx3.json")), Matchers.is(false));
  }

  @Test
  void moduleContentAndDependencies() throws IOException, SpdxVerificationException {
    var test =
        FunctionalTest.newTest(projectDir)
            .newKotlinSettings("spdx-functional-test-project")
            .newFile(
                "build.gradle.kts",
                """
                plugins {
                  id("org.spdx.sbom")
                  java
                }
                version = 1
                repositories {
                  mavenCentral()
                }
                dependencies {
                  implementation("com.fasterxml.jackson.core:jackson-databind:2.15.2")
                }
                spdxSbom {
                  onlyUseLocalLicenses.set(true)
                  spdxVersion.set("3.0.1")
                  targets {
                    create("release")
                  }
                }
                """);

    test.newGradleRunner().withArguments("spdxSbomForRelease", "--stacktrace").build();

    var graph = Spdx3Graph.parse(test.verifySpdx3(test.getFile("build/spdx/release.spdx3.json")));

    // the jackson modules import a bom, its constraints are not dependencies
    String core = "com.fasterxml.jackson.core:jackson-core";
    String databind = "com.fasterxml.jackson.core:jackson-databind";
    String annotations = "com.fasterxml.jackson.core:jackson-annotations";
    assertEquals(
        Map.of(
            "spdx-functional-test-project",
            Set.of(databind),
            databind,
            Set.of(core, annotations),
            core,
            Set.of("NoneElement"),
            annotations,
            Set.of("NoneElement")),
        graph.getTargets("dependsOn"));
    assertEquals("complete", graph.getCompleteness(databind, "dependsOn"));
    assertEquals("complete", graph.getCompleteness(core, "dependsOn"));

    var pkg = graph.getElement("software_Package", databind);
    String purl = "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.15.2";
    String url =
        "https://repo.maven.apache.org/maven2/com/fasterxml/jackson/core/jackson-databind/2.15.2/"
            + "jackson-databind-2.15.2.jar";
    assertEquals("2.15.2", pkg.get("software_packageVersion").getAsString());
    assertEquals(purl, pkg.get("software_packageUrl").getAsString());
    assertEquals(url, pkg.get("software_downloadLocation").getAsString());
    assertEquals(
        "https://github.com/FasterXML/jackson", pkg.get("software_homePage").getAsString());
    assertEquals(List.of("FasterXML"), graph.getNames(pkg, "originatedBy"));
    assertEquals(
        pkg.getAsJsonArray("originatedBy").get(0).getAsString(),
        pkg.get("suppliedBy").getAsString());
    assertEquals(
        "http://fasterxml.com/",
        graph
            .getElement("Organization", "FasterXML")
            .getAsJsonArray("externalIdentifier")
            .get(0)
            .getAsJsonObject()
            .get("identifier")
            .getAsString());

    assertEquals(
        Set.of("jackson-databind-2.15.2.jar"),
        graph.getTargets("hasDistributionArtifact").get(databind));
    var file = graph.getElement("software_File", "jackson-databind-2.15.2.jar");
    Map<String, String> hashes = new HashMap<>();
    for (JsonElement hash : file.getAsJsonArray("verifiedUsing")) {
      hashes.put(
          hash.getAsJsonObject().get("algorithm").getAsString(),
          hash.getAsJsonObject().get("hashValue").getAsString());
    }
    assertEquals(
        Map.of(
            "sha256",
            "0eb2fdad6e40ab8832a78c9b22f58196dd970594e8d3d5a26ead87847c4f3a96",
            "sha512",
            "edf622f3d2bb2cdf308875e467f28eafdd581c6ad47992a2b49a2c803b597c7f"
                + "e4330c8f887687599c8a6a529d8b11054f8b354b7ddddd2bf904ef347d4f1cd2"),
        hashes);
    assertEquals(List.of(url), getLocators(file));
    assertEquals(false, file.has("externalIdentifier"));

    assertEquals(
        "vcs",
        pkg.getAsJsonArray("externalRef")
            .get(0)
            .getAsJsonObject()
            .get("externalRefType")
            .getAsString());
    assertEquals(List.of("https://github.com/FasterXML/jackson-databind"), getLocators(pkg));
  }

  private static List<String> getIdentifiers(JsonObject element) {
    List<String> identifiers = new ArrayList<>();
    for (JsonElement identifier : element.getAsJsonArray("externalIdentifier")) {
      identifiers.add(
          identifier.getAsJsonObject().get("externalIdentifierType").getAsString()
              + " "
              + identifier.getAsJsonObject().get("identifier").getAsString());
    }
    return identifiers;
  }

  private static List<String> getLocators(JsonObject element) {
    List<String> locators = new ArrayList<>();
    for (JsonElement externalRef : element.getAsJsonArray("externalRef")) {
      for (JsonElement locator : externalRef.getAsJsonObject().getAsJsonArray("locator")) {
        locators.add(locator.getAsString());
      }
    }
    return locators;
  }

  @Test
  void taskExtension() throws IOException, SpdxVerificationException {
    var test =
        FunctionalTest.newTest(projectDir)
            .newKotlinSettings("spdx-functional-test-project", "skipped", "sub1", "sub2")
            .newFile(
                "build.gradle.kts",
                """
                import java.net.URI
                import org.spdx.sbom.gradle.project.ProjectInfo
                import org.spdx.sbom.gradle.project.ScmInfo
                plugins {
                  id("org.spdx.sbom")
                  java
                }
                tasks.withType<org.spdx.sbom.gradle.SpdxSbomTask> {
                  taskExtension.set(object : org.spdx.sbom.gradle.extensions.DefaultSpdxSbomTaskExtension() {
                    override fun mapRepoUri(input: URI?, moduleId: ModuleVersionIdentifier): URI {
                      return URI.create("https://user:password@duck.com")
                    }
                    override fun mapScmForProject(original: ScmInfo, projectInfo: ProjectInfo): ScmInfo {
                      return ScmInfo.from("git", "https://user:password@git.duck.com", "asdf")
                    }
                    override fun shouldCreatePackageForProject(projectInfo: ProjectInfo): Boolean {
                      return projectInfo.name != "skipped"
                    }
                  })
                }
                allprojects {
                  version = 1
                  repositories {
                    mavenCentral()
                  }
                }
                dependencies {
                  implementation(project(":skipped"))
                }
                spdxSbom {
                  onlyUseLocalLicenses.set(true)
                  spdxVersion.set("3.0.1")
                  targets {
                    create("release")
                  }
                }
                """)
            // sub1 depends on the skipped project, which is a cycle
            .newFile(
                "skipped/build.gradle.kts",
                """
                plugins {
                  java
                }
                dependencies {
                  runtimeOnly(project(":sub1"))
                  runtimeOnly(project(":sub2"))
                  runtimeOnly("com.google.code.findbugs:jsr305:3.0.2")
                }
                """)
            .newFile(
                "sub1/build.gradle.kts",
                """
                plugins {
                  java
                }
                dependencies {
                  runtimeOnly(project(":skipped"))
                }
                """)
            .newFile(
                "sub2/build.gradle.kts",
                """
                plugins {
                  java
                }
                """);

    test.newGradleRunner().withArguments("spdxSbomForRelease", "--stacktrace").build();

    var sbom = test.verifySpdx3(test.getFile("build/spdx/release.spdx3.json"));
    MatcherAssert.assertThat(sbom, Matchers.not(Matchers.containsString("password")));
    var graph = Spdx3Graph.parse(sbom);
    String jsr305 = "com.google.code.findbugs:jsr305";
    MatcherAssert.assertThat(graph.getPackageNames(), Matchers.not(Matchers.hasItem("skipped")));
    assertEquals(
        Map.of(
            "spdx-functional-test-project",
            Set.of("sub1", "sub2", jsr305),
            "sub1",
            Set.of("sub2", jsr305),
            "sub2",
            Set.of("NoneElement"),
            jsr305,
            Set.of("NoneElement")),
        graph.getTargets("dependsOn"));
    assertEquals(
        List.of("https://duck.com/com/google/code/findbugs/jsr305/3.0.2/jsr305-3.0.2.jar"),
        getLocators(graph.getElement("software_File", "jsr305-3.0.2.jar")));
    assertEquals(
        List.of("git+https://git.duck.com@asdf"),
        getLocators(graph.getElement("software_Package", "spdx-functional-test-project")));
  }

  @Test
  void localFileDependency() throws IOException, SpdxVerificationException {
    var test =
        FunctionalTest.newTest(projectDir)
            .newKotlinSettings("spdx-functional-test-project", "sub-project")
            .newFile(
                "build.gradle.kts",
                """
                plugins {
                  id("org.spdx.sbom")
                  java
                }
                version = 1
                repositories {
                  mavenCentral()
                }
                dependencies {
                  implementation(project(":sub-project"))
                  runtimeOnly("io.netty:netty-transport-native-epoll:4.1.100.Final:linux-x86_64@jar")
                }
                spdxSbom {
                  onlyUseLocalLicenses.set(true)
                  spdxVersion.set("3.0.1")
                  targets {
                    create("release") {
                      scm {
                        uri.set("https://git.duck.com")
                      }
                    }
                  }
                }
                """)
            .newFile(
                "sub-project/build.gradle.kts",
                """
                plugins {
                  java
                }
                version = 1
                dependencies {
                  implementation(files("libs/vendor.jar"))
                }
                """)
            .newFile("sub-project/libs/vendor.jar", "content");

    var result =
        test.newGradleRunner()
            .withArguments("spdxSbomForRelease", "--stacktrace", "--configuration-cache")
            .build();

    MatcherAssert.assertThat(
        result.getOutput(),
        Matchers.containsString(
            "local file dependencies are not in the sbom, the dependencies of projects are marked"
                + " as incomplete: vendor.jar"));
    var graph = Spdx3Graph.parse(test.verifySpdx3(test.getFile("build/spdx/release.spdx3.json")));
    String epoll = "io.netty:netty-transport-native-epoll:linux-x86_64";
    assertEquals(
        Set.of("sub-project", epoll),
        graph.getTargets("dependsOn").get("spdx-functional-test-project"));
    assertEquals("incomplete", graph.getCompleteness("spdx-functional-test-project", "dependsOn"));
    assertEquals(Set.of("NoAssertionElement"), graph.getTargets("dependsOn").get("sub-project"));
    assertEquals("incomplete", graph.getCompleteness("sub-project", "dependsOn"));
    assertEquals(
        "pkg:maven/io.netty/netty-transport-native-epoll@4.1.100.Final"
            + "?classifier=linux-x86_64",
        graph.getElement("software_Package", epoll).get("software_packageUrl").getAsString());
    assertEquals(
        "git+https://git.duck.com#sub-project[:sub-project]",
        graph
            .getElement("software_Package", "sub-project")
            .get("software_sourceInfo")
            .getAsString());
    assertEquals(
        List.of("git+https://git.duck.com"),
        getLocators(graph.getElement("software_Package", "sub-project")));
  }

  @Test
  void projectFilesAndDependencyData() throws IOException, SpdxVerificationException {
    var test =
        FunctionalTest.newTest(projectDir)
            .newKotlinSettings("spdx-functional-test-project", "sub-project")
            .newFile(
                "build.gradle.kts",
                """
                plugins {
                  id("org.spdx.sbom")
                  java
                }
                version = 1
                repositories {
                  mavenCentral()
                  maven {
                    url = uri("repo")
                  }
                }
                dependencies {
                  implementation(project(":sub-project"))
                  implementation("org.example:local:1.0.0")
                  implementation("com.fasterxml.jackson.core:jackson-annotations:2.15.2")
                }
                spdxSbom {
                  onlyUseLocalLicenses.set(true)
                  spdxVersion.set("3.0.1")
                  targets {
                    create("release") {
                      projectFiles.from(tasks.jar)
                      dependency("org.example:*") {
                        creator.set("Organization: Goose Inc")
                        creatorUrl.set("https://example.com/goose")
                        license.set("MIT")
                      }
                      dependency("*") {
                        creator.set("Organization: Duck Inc (duck@example.com)")
                        license.set("Duck License")
                      }
                    }
                  }
                }
                """)
            .newFile(
                "repo/org/example/local/1.0.0/local-1.0.0.pom",
                """
                <project>
                  <modelVersion>4.0.0</modelVersion>
                  <groupId>org.example</groupId>
                  <artifactId>local</artifactId>
                  <version>1.0.0</version>
                </project>
                """)
            .newFile("repo/org/example/local/1.0.0/local-1.0.0.jar", "content")
            .newFile("sub-project/build.gradle.kts", "plugins { java }\nversion = 2\n")
            .newFile("sub-project/src/main/resources/file.txt", "before");

    var runner =
        test.newGradleRunner()
            .withArguments("spdxSbomForRelease", "--stacktrace", "--configuration-cache");
    runner.build();

    var sbomFile = test.getFile("build/spdx/release.spdx3.json");
    var graph = Spdx3Graph.parse(test.verifySpdx3(sbomFile));
    String local = "org.example:local";
    String annotations = "com.fasterxml.jackson.core:jackson-annotations";
    assertEquals(
        Map.of(
            "spdx-functional-test-project",
            Set.of("spdx-functional-test-project-1.jar"),
            "sub-project",
            Set.of("sub-project-2.jar"),
            local,
            Set.of("local-1.0.0.jar"),
            annotations,
            Set.of("jackson-annotations-2.15.2.jar")),
        graph.getTargets("hasDistributionArtifact"));

    var pkg = graph.getElement("software_Package", local);
    assertEquals(List.of("Goose Inc"), graph.getNames(pkg, "originatedBy"));
    assertEquals(
        pkg.getAsJsonArray("originatedBy").get(0).getAsString(),
        pkg.get("suppliedBy").getAsString());
    assertEquals(Set.of("NoAssertionLicense"), graph.getTargets("hasDeclaredLicense").get(local));
    assertEquals(Set.of("MIT"), graph.getTargets("hasConcludedLicense").get(local));

    // the data of the pom is not replaced
    assertEquals(
        List.of("FasterXML"),
        graph.getNames(graph.getElement("software_Package", annotations), "originatedBy"));
    assertEquals(
        Set.of("NoAssertionLicense"), graph.getTargets("hasConcludedLicense").get(annotations));

    var subProjectHash = getSha256(graph, "sub-project-2.jar");
    Files.writeString(test.getFile("sub-project/src/main/resources/file.txt"), "after");
    runner.build();
    assertNotEquals(
        subProjectHash,
        getSha256(Spdx3Graph.parse(test.verifySpdx3(sbomFile)), "sub-project-2.jar"));
  }

  private static String getSha256(Spdx3Graph graph, String filename) {
    for (JsonElement hash :
        graph.getElement("software_File", filename).getAsJsonArray("verifiedUsing")) {
      if ("sha256".equals(hash.getAsJsonObject().get("algorithm").getAsString())) {
        return hash.getAsJsonObject().get("hashValue").getAsString();
      }
    }
    throw new AssertionError("no sha256 for " + filename);
  }

  @Test
  void localModuleWithoutMetadata() throws IOException, SpdxVerificationException {
    var test =
        FunctionalTest.newTest(projectDir)
            .newKotlinSettings("spdx-functional-test-project")
            .newFile(
                "build.gradle.kts",
                """
                plugins {
                  id("org.spdx.sbom")
                  java
                }
                version = 1
                repositories {
                  maven {
                    url = uri("repo")
                  }
                }
                dependencies {
                  implementation("org.example:local:1.0.0@pack")
                }
                spdxSbom {
                  onlyUseLocalLicenses.set(true)
                  spdxVersion.set("3.0.1")
                  targets {
                    create("release") {
                      concludedLicenseFromDeclared.set(true)
                    }
                  }
                }
                """)
            .newFile(
                "repo/org/example/local/1.0.0/local-1.0.0.pom",
                """
                <project>
                  <modelVersion>4.0.0</modelVersion>
                  <groupId>org.example</groupId>
                  <artifactId>local</artifactId>
                  <version>1.0.0</version>
                  <packaging>pack</packaging>
                </project>
                """);
    try (var zip =
        new ZipOutputStream(
            Files.newOutputStream(test.getFile("repo/org/example/local/1.0.0/local-1.0.0.pack")))) {
      zip.putNextEntry(new ZipEntry("entry"));
    }

    var result = test.newGradleRunner().withArguments("spdxSbomForRelease", "--stacktrace").build();

    MatcherAssert.assertThat(
        result.getOutput(),
        Matchers.containsString("no download location for org.example:local:1.0.0"));
    var sbom = test.verifySpdx3(test.getFile("build/spdx/release.spdx3.json"));
    MatcherAssert.assertThat(sbom, Matchers.not(Matchers.containsString("file:")));
    MatcherAssert.assertThat(sbom, Matchers.not(Matchers.containsString("file%3A")));
    var graph = Spdx3Graph.parse(sbom);
    var pkg = graph.getElement("software_Package", "org.example:local");
    assertEquals("1.0.0", pkg.get("software_packageVersion").getAsString());
    assertEquals(false, pkg.has("originatedBy"));
    assertEquals(
        false,
        graph.getElement("software_Package", "spdx-functional-test-project").has("originatedBy"));
    // the plugin is the creator of the sbom if the user does not set one
    assertEquals(1, graph.getElements("SoftwareAgent").size());
    var noAssertion =
        Map.of(
            "org.example:local",
            Set.of("NoAssertionLicense"),
            "spdx-functional-test-project",
            Set.of("NoAssertionLicense"));
    assertEquals(noAssertion, graph.getTargets("hasDeclaredLicense"));
    assertEquals(noAssertion, graph.getTargets("hasConcludedLicense"));
    var file = graph.getElement("software_File", "local-1.0.0.pack");
    assertEquals(2, file.getAsJsonArray("verifiedUsing").size());
    assertEquals(
        "[\"archive\",\"container\"]",
        file.getAsJsonArray("software_additionalPurpose").toString());
  }

  @Test
  void unknownSpdxVersionFails() throws IOException {
    var test =
        FunctionalTest.newTest(projectDir)
            .newKotlinSettings("spdx-functional-test-project")
            .newFile(
                "build.gradle.kts",
                """
                plugins {
                  id("org.spdx.sbom")
                  java
                }
                spdxSbom {
                  targets {
                    create("release") {
                      spdxVersion.set("3.0")
                    }
                  }
                }
                """);

    var result =
        test.newGradleRunner().withArguments("spdxSbomForRelease", "--stacktrace").buildAndFail();

    MatcherAssert.assertThat(
        result.getOutput(),
        Matchers.containsString(
            "Unsupported spdxVersion '3.0' on sbom target:release, supported versions are 2.3,"
                + " 3.0.1"));
  }
}
