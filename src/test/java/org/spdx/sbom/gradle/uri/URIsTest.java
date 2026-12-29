/*
 * Copyright 2023 The Project Authors.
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
package org.spdx.sbom.gradle.uri;

import java.net.URI;
import org.gradle.api.artifacts.ModuleVersionIdentifier;
import org.gradle.api.internal.artifacts.DefaultModuleVersionIdentifier;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class URIsTest {
  private static ModuleVersionIdentifier moduleId;
  private static String filename;

  @BeforeAll
  public static void initModuleId() {
    moduleId = DefaultModuleVersionIdentifier.newId("com.test", "test", "1.0.0");
    filename = "test-1.0.0.jar";
  }

  @Test
  public void toDownloadLocation() {
    URI downloadLocation =
        URIs.toDownloadLocation(URI.create("https://repo.maven.org/maven2"), moduleId, filename);
    Assertions.assertEquals(
        "https://repo.maven.org/maven2/com/test/test/1.0.0/test-1.0.0.jar",
        downloadLocation.toString());
  }

  @Test
  public void toDownloadLocation_withTrailingSlash() {
    URI downloadLocation =
        URIs.toDownloadLocation(URI.create("https://repo.maven.org/maven2/"), moduleId, filename);
    Assertions.assertEquals(
        "https://repo.maven.org/maven2/com/test/test/1.0.0/test-1.0.0.jar",
        downloadLocation.toString());
  }

  @Test
  public void toDownloadLocation_noassertion() {
    URI downloadLocation = URIs.toDownloadLocation(URI.create("NOASSERTION"), moduleId, filename);
    Assertions.assertEquals("NOASSERTION", downloadLocation.toString());
  }

  @Test
  public void toPurl_mavenCentral() {
    String purl = URIs.toPurl(URI.create("https://repo.maven.org/maven2"), moduleId);
    Assertions.assertEquals("pkg:maven/com.test/test@1.0.0", purl);
  }

  @Test
  public void toPurl_otherRepo() {
    String purl = URIs.toPurl(URI.create("https://repo.other.org/maven2"), moduleId);
    Assertions.assertEquals(
        "pkg:maven/com.test/test@1.0.0?repository_url=repo.other.org%2Fmaven2", purl);
  }

  @Test
  public void toPurl_trailingSlashes() {
    String purl = URIs.toPurl(URI.create("https://repo.other.org/maven2///"), moduleId);
    Assertions.assertEquals(
        "pkg:maven/com.test/test@1.0.0?repository_url=repo.other.org%2Fmaven2", purl);
  }

  @Test
  public void toPurl_noassertion() {
    String purl = URIs.toPurl(URI.create("NOASSERTION"), moduleId);
    Assertions.assertEquals("pkg:maven/com.test/test@1.0.0", purl);
  }

  @Test
  public void toPurl_withClassifier() {
    String purl = URIs.toPurl(URI.create("https://repo.maven.org/maven2"), moduleId, "data");
    Assertions.assertEquals("pkg:maven/com.test/test@1.0.0?classifier=data", purl);
  }

  @Test
  public void toPurl_otherRepoWithClassifier() {
    String purl = URIs.toPurl(URI.create("https://repo.other.org/maven2"), moduleId, "data");
    Assertions.assertEquals(
        "pkg:maven/com.test/test@1.0.0?classifier=data&repository_url=repo.other.org%2Fmaven2",
        purl);
  }

  @Test
  public void toPurl_withExtension() {
    String purl = URIs.toPurl(URI.create("https://repo.maven.org/maven2"), moduleId, null, "zip");
    Assertions.assertEquals("pkg:maven/com.test/test@1.0.0?type=zip", purl);
  }

  @Test
  public void toPurl_withClassifierAndExtension() {
    String purl = URIs.toPurl(URI.create("https://repo.maven.org/maven2"), moduleId, "data", "zip");
    Assertions.assertEquals("pkg:maven/com.test/test@1.0.0?classifier=data&type=zip", purl);
  }

  @Test
  public void toPurl_otherRepoWithClassifierAndExtension() {
    String purl = URIs.toPurl(URI.create("https://repo.other.org/maven2"), moduleId, "data", "zip");
    Assertions.assertEquals(
        "pkg:maven/com.test/test@1.0.0?classifier=data&repository_url=repo.other.org%2Fmaven2&type=zip",
        purl);
  }

  @Test
  void toCanonicalPurl() {
    var central = URI.create("https://repo.maven.apache.org/maven2/");
    Assertions.assertEquals(
        "pkg:maven/com.test/test@1.0.0", URIs.toCanonicalPurl(central, moduleId, null, "jar"));
    Assertions.assertEquals(
        "pkg:maven/com.test/test@1.0.0?classifier=data&repository_url=repo.other.org%2Fmaven2&type=zip",
        URIs.toCanonicalPurl(URI.create("https://repo.other.org/maven2"), moduleId, "data", "zip"));
    Assertions.assertEquals(
        "pkg:maven/com.test/te%20st@1.0%2Bbuild%231~a",
        URIs.toCanonicalPurl(
            central,
            DefaultModuleVersionIdentifier.newId("com.test", "te st", "1.0+build#1~a"),
            null,
            null));
  }

  @ParameterizedTest
  @CsvSource({
    "https://user:password@example.com/maven2, https://example.com/maven2",
    "https://token@example.com:8443/maven2/, https://example.com:8443/maven2/",
    "https://user:password@my_host/maven2, https://my_host/maven2",
    "https://user:p@ssword@example.com/maven2, https://example.com/maven2",
    "scm:git:https://user:password@example.com/repo, scm:git:https://example.com/repo",
    "ssh://git:password@example.com/repo, ssh://git@example.com/repo",
    "ssh://git@example.com:22/repo, ssh://git@example.com:22/repo",
    "git@example.com:org/repo, git@example.com:org/repo",
    "https://example.com/a@b, https://example.com/a@b",
    "https://user:password@example.com/a?b=ssh://c, https://example.com/a?b=ssh://c",
    "https://example.com/a?b=https://c@d, https://example.com/a?b=https://c@d",
    "example.com/repo, example.com/repo",
    "file:/home/user/repo, file:/home/user/repo"
  })
  void removeCredentials(String uri, String expected) {
    Assertions.assertEquals(expected, URIs.removeCredentials(uri));
  }
}
