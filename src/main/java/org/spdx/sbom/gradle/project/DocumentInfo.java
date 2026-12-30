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
package org.spdx.sbom.gradle.project;

import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import org.gradle.api.GradleException;
import org.gradle.api.provider.Provider;
import org.immutables.serial.Serial;
import org.immutables.value.Value.Immutable;
import org.spdx.sbom.gradle.SpdxSbomExtension;

@Immutable
@Serial.Version(1)
public interface DocumentInfo {
  String DEFAULT_NAMESPACE = "https://example.com/UUID";

  String SPDX_VERSION_2 = "2.3";
  String SPDX_VERSION_3 = "3.0.1";
  List<String> SPDX_VERSIONS = List.of(SPDX_VERSION_2, SPDX_VERSION_3);

  String getSpdxVersion();

  String getNamespace();

  String getName();

  Optional<String> getCreator();

  Optional<String> getCreatorUrl();

  Optional<UberPackageInfo> getUberPackageInfo();

  Optional<String> getSupplier();

  Optional<String> getSupplierUrl();

  List<DependencyInfo> getDependencies();

  @Immutable
  @Serial.Version(1)
  interface DependencyInfo {
    String getPattern();

    Optional<String> getCreator();

    Optional<String> getCreatorUrl();

    Optional<String> getLicense();

    /** Matches "group:name", a "*" in the pattern matches any characters. */
    default boolean matches(String group, String name) {
      var regex =
          Arrays.stream(getPattern().split("\\*", -1))
              .map(Pattern::quote)
              .collect(Collectors.joining(".*"));
      return (group + ":" + name).matches(regex);
    }
  }

  @Immutable
  @Serial.Version(1)
  interface UberPackageInfo {
    String getName();

    String getVersion();

    String getSupplier();

    Optional<String> getSupplierUrl();
  }

  static DocumentInfo from(SpdxSbomExtension.Target target) {
    var spdxVersion = target.getSpdxVersion().get().trim();
    if (!SPDX_VERSIONS.contains(spdxVersion)) {
      throw new GradleException(
          "Unsupported spdxVersion '"
              + spdxVersion
              + "' on sbom target:"
              + target.getName()
              + ", supported versions are "
              + String.join(", ", SPDX_VERSIONS));
    }
    var document = target.getDocument();
    var builder =
        ImmutableDocumentInfo.builder()
            .spdxVersion(spdxVersion)
            .name(document.getName().get().trim())
            .namespace(document.getNamespace().get().trim())
            .creator(trimmedOptional(document.getCreator()))
            .creatorUrl(trimmedOptional(document.getCreatorUrl()))
            .supplier(trimmedOptional(document.getPackageSupplier()))
            .supplierUrl(trimmedOptional(document.getPackageSupplierUrl()));
    for (var dependency : target.getDependencies()) {
      builder.addDependencies(
          ImmutableDependencyInfo.builder()
              .pattern(dependency.getPattern().get().trim())
              .creator(trimmedOptional(dependency.getCreator()))
              .creatorUrl(trimmedOptional(dependency.getCreatorUrl()))
              .license(trimmedOptional(dependency.getLicense()))
              .build());
    }
    var uberPackage = target.getDocument().getUberPackage();
    if (!uberPackage.getName().isPresent()
        && !uberPackage.getSupplier().isPresent()
        && !uberPackage.getVersion().isPresent()) {
      return builder.build();
    } else if (uberPackage.getName().isPresent()
        && uberPackage.getSupplier().isPresent()
        && uberPackage.getVersion().isPresent()) {
      return builder
          .uberPackageInfo(
              ImmutableUberPackageInfo.builder()
                  .name(uberPackage.getName().get().trim())
                  .version(uberPackage.getVersion().get().trim())
                  .supplier(uberPackage.getSupplier().get().trim())
                  .supplierUrl(trimmedOptional(uberPackage.getSupplierUrl()))
                  .build())
          .build();
    } else {
      throw new GradleException(
          "Must configure all properties of uberPackage if setting uberPackage on sbom target:"
              + target.getName());
    }
  }

  private static Optional<String> trimmedOptional(Provider<String> property) {
    return Optional.ofNullable(property.getOrNull()).map(String::trim).filter(s -> !s.isEmpty());
  }
}
