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
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import javax.annotation.Nullable;
import org.gradle.api.artifacts.ModuleVersionIdentifier;

public class URIs {
  public static URI toDownloadLocation(
      URI repoUri, ModuleVersionIdentifier moduleId, String filename) {
    if ("NOASSERTION".equals(repoUri.toString())) {
      return repoUri;
    }
    if (!repoUri.toString().endsWith("/")) {
      repoUri = URI.create(repoUri.toString().concat("/"));
    }
    String modulePath =
        moduleId.getGroup().replace(".", "/")
            + "/"
            + moduleId.getName()
            + "/"
            + moduleId.getVersion()
            + "/"
            + URLEncoder.encode(filename, StandardCharsets.UTF_8);
    return repoUri.resolve(modulePath);
  }

  /** Removes the user and the password from a uri, but keeps the user of an ssh uri. */
  public static String removeCredentials(String uri) {
    // not all scm uris are valid java uris
    return uri.matches("[^/?#]*ssh://.*")
        ? uri.replaceFirst("(ssh://[^/?#:@]*):[^/?#]*@", "$1@")
        : uri.replaceFirst("^([^/?#]*://)[^/?#]*@", "$1");
  }

  public static String toPurl(URI repoUri, ModuleVersionIdentifier moduleId) {
    return toPurl(repoUri, moduleId, null, null);
  }

  public static String toPurl(URI repoUri, ModuleVersionIdentifier moduleId, String classifier) {
    return toPurl(repoUri, moduleId, classifier, null);
  }

  public static String toPurl(
      URI repoUri, ModuleVersionIdentifier moduleId, String classifier, String extension) {
    var repo = repoUri.toString();
    var locator =
        "pkg:maven/" + moduleId.getGroup() + "/" + moduleId.getName() + "@" + moduleId.getVersion();

    List<String> params = new ArrayList<>();
    if (classifier != null && !classifier.isEmpty()) {
      params.add("classifier=" + classifier);
    }
    if (extension != null && !extension.isEmpty() && !extension.equals("jar")) {
      params.add("type=" + extension);
    }

    repo = trimTrailingSlashes(repo);
    if (!repo.equals("https://repo.maven.org/maven2") && !repo.equals("NOASSERTION")) {
      repo = trimPrefix(repo, "http://");
      repo = trimPrefix(repo, "https://");
      params.add("repository_url=" + URLEncoder.encode(repo, StandardCharsets.UTF_8));
    }

    if (!params.isEmpty()) {
      params.sort(
          (p1, p2) -> {
            String k1 = p1.split("=", 2)[0];
            String k2 = p2.split("=", 2)[0];
            return k1.compareTo(k2);
          });
      locator = locator + "?" + String.join("&", params);
    }
    return locator;
  }

  /** Creates a purl with encoded values, and without the url of the default maven repository. */
  public static String toCanonicalPurl(
      URI repoUri,
      ModuleVersionIdentifier moduleId,
      @Nullable String classifier,
      @Nullable String extension) {
    // the qualifiers are in alphabetical order
    List<String> qualifiers = new ArrayList<>();
    if (classifier != null && !classifier.isEmpty()) {
      qualifiers.add("classifier=" + encodePurl(classifier));
    }
    String repo = trimTrailingSlashes(repoUri.toString());
    if (!repo.equals("https://repo.maven.apache.org/maven2") && !repo.equals("NOASSERTION")) {
      qualifiers.add(
          "repository_url=" + encodePurl(trimPrefix(trimPrefix(repo, "http://"), "https://")));
    }
    if (extension != null && !extension.isEmpty() && !extension.equals("jar")) {
      qualifiers.add("type=" + encodePurl(extension));
    }
    return "pkg:maven/"
        + encodePurl(moduleId.getGroup())
        + "/"
        + encodePurl(moduleId.getName())
        + "@"
        + encodePurl(moduleId.getVersion())
        + (qualifiers.isEmpty() ? "" : "?" + String.join("&", qualifiers));
  }

  private static String encodePurl(String value) {
    return URLEncoder.encode(value, StandardCharsets.UTF_8)
        .replace("+", "%20")
        .replace("*", "%2A")
        .replace("%7E", "~")
        .replace("%3A", ":");
  }

  private static String trimPrefix(String str, String prefix) {
    return str.replaceFirst("^" + prefix, "");
  }

  private static String trimTrailingSlashes(String str) {
    return str.replaceFirst("/*$", "");
  }
}
