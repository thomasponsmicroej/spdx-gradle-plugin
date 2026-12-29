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

import static org.spdx.sbom.gradle.maven.PomInfo.LicenseInfo.of;

import java.util.List;
import java.util.Set;
import org.gradle.api.GradleException;
import org.gradle.api.logging.Logging;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.spdx.core.InvalidSPDXAnalysisException;
import org.spdx.library.ModelCopyManager;
import org.spdx.library.SpdxModelFactory;
import org.spdx.library.model.v3_0_1.core.CreationInfo;
import org.spdx.library.model.v3_0_1.core.SpdxDocument;
import org.spdx.library.model.v3_0_1.expandedlicensing.CustomLicense;
import org.spdx.library.model.v3_0_1.expandedlicensing.NoneLicense;
import org.spdx.library.model.v3_0_1.simplelicensing.LicenseExpression;
import org.spdx.sbom.gradle.maven.PomInfo.LicenseInfo;
import org.spdx.storage.IModelStore.IdType;
import org.spdx.storage.simple.InMemSpdxStore;

class SpdxV3LicensesTest {

  private static final String ID_PREFIX = "https://example.com/test#";

  private static SpdxKnownLicenses knownLicenses;

  private InMemSpdxStore modelStore;
  private SpdxV3Licenses licenses;

  @BeforeAll
  static void setUp() throws Exception {
    System.setProperty("org.spdx.useJARLicenseInfoOnly", "true");
    SpdxModelFactory.init();
    knownLicenses = SpdxKnownLicenses.knownLicenses(true);
  }

  @BeforeEach
  void newLicenses() throws Exception {
    modelStore = new InMemSpdxStore();
    var creationInfo =
        new CreationInfo.CreationInfoBuilder(
                modelStore, modelStore.getNextId(IdType.Anonymous), new ModelCopyManager())
            .setCreated("2026-01-01T00:00:00Z")
            .setSpecVersion("3.0.1")
            .build();
    creationInfo.setIdPrefix(ID_PREFIX);
    SpdxDocument doc =
        creationInfo.createSpdxDocument(nextId()).setCreationInfo(creationInfo).build();
    licenses =
        new SpdxV3Licenses(
            Logging.getLogger(SpdxV3LicensesTest.class), doc, knownLicenses, this::nextId);
  }

  private String nextId() {
    try {
      return ID_PREFIX + modelStore.getNextId(IdType.SpdxId);
    } catch (InvalidSPDXAnalysisException e) {
      throw new RuntimeException(e);
    }
  }

  private LicenseExpression resolve(LicenseInfo... licenseInfos) throws Exception {
    return (LicenseExpression) licenses.asSpdxLicense(List.of(licenseInfos)).orElseThrow();
  }

  @Test
  void parseSpdxLicense() throws Exception {
    var expression = (LicenseExpression) licenses.parseSpdxLicense(" Apache-2.0 OR MIT ").get();
    Assertions.assertEquals("Apache-2.0 OR MIT", expression.getLicenseExpression());
    Assertions.assertTrue(licenses.parseSpdxLicense("NOASSERTION").isEmpty());
    Assertions.assertTrue(licenses.parseSpdxLicense("NONE").get() instanceof NoneLicense);
    Assertions.assertThrows(GradleException.class, () -> licenses.parseSpdxLicense("apache-2.0"));
  }

  @Test
  void asSpdxLicense_listedLicenses() throws Exception {
    Assertions.assertEquals("MIT", resolve(of("MIT License", null)).getLicenseExpression());
    Assertions.assertEquals(
        "Apache-2.0",
        resolve(
                of("Apache-2.0", null),
                of("Custom Name", "https://www.apache.org/licenses/LICENSE-2.0.txt"))
            .getLicenseExpression());
    Assertions.assertEquals(
        "(Apache-2.0 OR MIT) AND BSD-3-Clause",
        resolve(of("Apache-2.0 OR MIT", null), of("BSD-3-Clause", null)).getLicenseExpression());
    Assertions.assertEquals(
        "(Apache-2.0\nOR MIT) AND EPL-2.0",
        resolve(of("Apache-2.0\nOR MIT", null), of("EPL-2.0", null)).getLicenseExpression());
    Assertions.assertFalse(licenses.hasCustomLicenses());
  }

  @Test
  void asSpdxLicense_ignoresBlankLicenses() throws Exception {
    Assertions.assertTrue(licenses.asSpdxLicense(List.of()).isEmpty());
    Assertions.assertTrue(licenses.asSpdxLicense(List.of(of(null, null))).isEmpty());
    Assertions.assertEquals("MIT", resolve(of("", " "), of("MIT", null)).getLicenseExpression());
  }

  @Test
  void asSpdxLicense_customLicenses() throws Exception {
    String url = "https://acme.example.com/license/";
    var expression = resolve(of("Acme License", url), of("MIT", null));
    Assertions.assertEquals(
        "LicenseRef-spdx-gradle-plugin-Acme-License AND MIT", expression.getLicenseExpression());
    Assertions.assertEquals(1, expression.getCustomIdToUris().size());
    resolve(of("Acme License", "http://acme.example.com/license"));

    var urlOnly = resolve(of(null, url));
    Assertions.assertEquals(
        "LicenseRef-spdx-gradle-plugin-http---acme.example.com-license",
        urlOnly.getLicenseExpression());
    Assertions.assertTrue(licenses.hasCustomLicenses());

    List<CustomLicense> customLicenses = licenses.getCustomLicenses();
    Assertions.assertEquals(2, customLicenses.size());
    Assertions.assertEquals(Set.of(url), Set.copyOf(customLicenses.get(0).getSeeAlsos()));
    Assertions.assertTrue(customLicenses.get(1).getName().isEmpty());
    Assertions.assertEquals(
        "This component is licensed under \"" + url + "\"", customLicenses.get(1).getLicenseText());
  }

  @Test
  void asSpdxLicense_removesCredentials() throws Exception {
    resolve(of("Acme License", "https://user:password@acme.example.com/license"));
    Assertions.assertEquals(
        "LicenseRef-spdx-gradle-plugin-http---acme.example.com-other",
        resolve(of(null, "https://user:password@acme.example.com/other")).getLicenseExpression());
    var customLicenses = licenses.getCustomLicenses();
    Assertions.assertEquals(
        Set.of("https://acme.example.com/license"),
        Set.copyOf(customLicenses.get(0).getSeeAlsos()));
    Assertions.assertEquals(
        "This component is licensed under \"https://acme.example.com/other\"",
        customLicenses.get(1).getLicenseText());
  }

  @Test
  void asSpdxLicense_mapsIdToCustomLicense() throws Exception {
    var expression = resolve(of("Acme License", null));
    var entry = expression.getCustomIdToUris().iterator().next();
    var customLicense = licenses.getCustomLicenses().get(0);
    Assertions.assertEquals("LicenseRef-spdx-gradle-plugin-Acme-License", entry.getKey());
    Assertions.assertEquals(customLicense.getObjectUri(), entry.getValue().orElseThrow());
    Assertions.assertEquals("Acme License", customLicense.getName().orElseThrow());
    Assertions.assertEquals(
        "This component is licensed under \"Acme License\"", customLicense.getLicenseText());
  }

  @Test
  void asSpdxLicense_namesWithTheSameIdDoNotCollide() throws Exception {
    Assertions.assertEquals(
        "LicenseRef-spdx-gradle-plugin-Foo-License-1"
            + " AND LicenseRef-spdx-gradle-plugin-Foo-License-1-2",
        resolve(of("Foo License/1", null), of("Foo License 1", null)).getLicenseExpression());
    Assertions.assertEquals(
        "LicenseRef-spdx-gradle-plugin-Foo-License-1-2",
        resolve(of("Foo License 1", null)).getLicenseExpression());
    var customLicenses = licenses.getCustomLicenses();
    Assertions.assertEquals(2, customLicenses.size());
    Assertions.assertEquals("Foo License/1", customLicenses.get(0).getName().orElseThrow());
    Assertions.assertEquals("Foo License 1", customLicenses.get(1).getName().orElseThrow());
  }

  @Test
  void asSpdxLicense_idsAreNotCaseSensitive() throws Exception {
    Assertions.assertEquals(
        "LicenseRef-spdx-gradle-plugin-Acme-License"
            + " AND LicenseRef-spdx-gradle-plugin-ACME-License-2",
        resolve(of("Acme License", null), of("ACME License", null)).getLicenseExpression());
  }

  @Test
  void toLicenseRefId() {
    Assertions.assertEquals(
        "LicenseRef-spdx-gradle-plugin-Acme-License-1.2",
        SpdxV3Licenses.toLicenseRefId("Acme License 1.2"));
  }

  @Test
  void toLicenseRefId_replacesInvalidCharacters() {
    Assertions.assertEquals(
        "LicenseRef-spdx-gradle-plugin-The-Apache-Software-License--Version-2.0",
        SpdxV3Licenses.toLicenseRefId("The Apache Software License, Version 2.0"));
  }
}
