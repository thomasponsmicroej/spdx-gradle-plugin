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
package org.spdx.sbom.gradle.utils;

import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.gradle.api.logging.Logger;
import org.spdx.core.InvalidSPDXAnalysisException;
import org.spdx.library.model.v3_0_1.core.SpdxDocument;
import org.spdx.library.model.v3_0_1.expandedlicensing.CustomLicense;
import org.spdx.library.model.v3_0_1.expandedlicensing.NoneLicense;
import org.spdx.library.model.v3_0_1.simplelicensing.AnyLicenseInfo;
import org.spdx.library.model.v3_0_1.simplelicensing.LicenseExpression;
import org.spdx.sbom.gradle.maven.PomInfo.LicenseInfo;
import org.spdx.sbom.gradle.uri.URIs;
import org.spdx.storage.IModelStore.IdType;

public class SpdxV3Licenses {

  static final String LICENSE_REF_PREFIX = "LicenseRef-spdx-gradle-plugin-";
  private static final Pattern OR_OPERATOR = Pattern.compile("\\sOR\\s");

  private final Logger logger;
  private final SpdxDocument doc;
  private final SpdxKnownLicenses knownLicenses;
  private final Supplier<String> idSupplier;
  private final Map<String, String> licenseRefIds = new LinkedHashMap<>();
  private final Set<String> usedLicenseRefIds = new HashSet<>();
  private final Map<String, CustomLicense> customLicenses = new LinkedHashMap<>();
  private final Map<String, LicenseExpression> expressions = new LinkedHashMap<>();

  SpdxV3Licenses(
      Logger logger,
      SpdxDocument doc,
      SpdxKnownLicenses knownLicenses,
      Supplier<String> idSupplier) {
    this.logger = logger;
    this.doc = doc;
    this.knownLicenses = knownLicenses;
    this.idSupplier = idSupplier;
  }

  /** Validates and converts an explicit {@code license} string configured on an SBOM target. */
  public Optional<AnyLicenseInfo> parseSpdxLicense(String expression)
      throws InvalidSPDXAnalysisException {
    String license = SpdxLicenses.validateSpdxLicense(expression);
    if ("NOASSERTION".equals(license)) {
      return Optional.empty();
    }
    if ("NONE".equals(license)) {
      return Optional.of(new NoneLicense());
    }
    return Optional.of(getOrCreateExpression(license, Set.of()));
  }

  public Optional<AnyLicenseInfo> asSpdxLicense(List<LicenseInfo> licenses)
      throws InvalidSPDXAnalysisException {
    Set<String> resolved = new LinkedHashSet<>();
    for (var license : licenses) {
      if (license.getName() == null && license.getUrl() == null) {
        logger.warn("Ignoring unusual license {}", license);
        continue;
      }
      resolved.add(resolve(license));
    }
    if (resolved.isEmpty()) {
      return Optional.empty();
    }
    return Optional.of(getOrCreateExpression(joinWithAnd(resolved), resolved));
  }

  static String joinWithAnd(Set<String> expressions) {
    if (expressions.size() == 1) {
      return expressions.iterator().next();
    }
    return expressions.stream()
        .map(e -> OR_OPERATOR.matcher(e).find() ? "(" + e + ")" : e)
        .collect(Collectors.joining(" AND "));
  }

  private LicenseExpression getOrCreateExpression(String expression, Set<String> ids)
      throws InvalidSPDXAnalysisException {
    if (expressions.containsKey(expression)) {
      return expressions.get(expression);
    }
    var builder = doc.createLicenseExpression(idSupplier.get()).setLicenseExpression(expression);
    for (var id : ids) {
      if (customLicenses.containsKey(id)) {
        builder.addCustomIdToUri(
            doc.createDictionaryEntry(doc.getModelStore().getNextId(IdType.Anonymous))
                .setKey(id)
                .setValue(customLicenses.get(id).getObjectUri())
                .build());
      }
    }
    var licenseExpression = builder.build();
    expressions.put(expression, licenseExpression);
    return licenseExpression;
  }

  public boolean hasCustomLicenses() {
    return !customLicenses.isEmpty();
  }

  List<CustomLicense> getCustomLicenses() {
    return List.copyOf(customLicenses.values());
  }

  static String toLicenseRefId(String license) {
    return LICENSE_REF_PREFIX + license.replaceAll("[^A-Za-z0-9.-]", "-");
  }

  private String getOrCreateLicenseRefId(String license) {
    if (licenseRefIds.containsKey(license)) {
      return licenseRefIds.get(license);
    }
    String base = toLicenseRefId(license);
    String id = base;
    // spdx license ids are not case-sensitive
    for (int i = 2; !usedLicenseRefIds.add(id.toLowerCase(Locale.ROOT)); i++) {
      id = base + "-" + i;
    }
    licenseRefIds.put(license, id);
    return id;
  }

  private String resolve(LicenseInfo license) throws InvalidSPDXAnalysisException {
    String name = license.getName();
    String url = license.getUrl() != null ? URIs.removeCredentials(license.getUrl()) : null;
    String normalizedUrl = url != null ? SpdxKnownLicenses.normalize(url) : null;
    var listed = SpdxLicenses.findListedExpression(name, normalizedUrl, knownLicenses);
    if (listed.isPresent()) {
      return listed.get();
    }

    logger.debug("Non spdx-standard license detected in package: {}", license);
    String id = getOrCreateLicenseRefId(name != null ? name : normalizedUrl);
    var customLicense = customLicenses.get(id);
    if (customLicense == null) {
      // the text is mandatory, but a pom only has the name and the url of a license
      var builder =
          doc.createCustomLicense(idSupplier.get())
              .setLicenseText(
                  "This component is licensed under \"" + (name != null ? name : url) + "\"");
      if (name != null) {
        builder.setName(name);
      }
      customLicense = builder.build();
      customLicenses.put(id, customLicense);
    }
    if (url != null
        && customLicense.getSeeAlsos().stream()
            .map(SpdxKnownLicenses::normalize)
            .noneMatch(normalizedUrl::equals)) {
      customLicense.getSeeAlsos().add(url);
    }
    return id;
  }
}
