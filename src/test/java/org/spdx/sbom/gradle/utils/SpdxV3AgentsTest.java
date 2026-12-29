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

import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import org.apache.maven.model.Organization;
import org.gradle.api.logging.Logging;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.spdx.core.InvalidSPDXAnalysisException;
import org.spdx.library.ModelCopyManager;
import org.spdx.library.SpdxModelFactory;
import org.spdx.library.model.v3_0_1.core.Agent;
import org.spdx.library.model.v3_0_1.core.CreationInfo;
import org.spdx.library.model.v3_0_1.core.ExternalIdentifierType;
import org.spdx.library.model.v3_0_1.core.Person;
import org.spdx.sbom.gradle.maven.ImmutableDeveloperInfo;
import org.spdx.sbom.gradle.maven.ImmutablePomInfo;
import org.spdx.storage.IModelStore.IdType;
import org.spdx.storage.simple.InMemSpdxStore;

class SpdxV3AgentsTest {

  private static final String ID_PREFIX = "https://example.com/test#";

  private InMemSpdxStore modelStore;
  private SpdxV3Agents agents;

  @BeforeAll
  static void setUp() {
    SpdxModelFactory.init();
  }

  @BeforeEach
  void newAgents() throws Exception {
    modelStore = new InMemSpdxStore();
    var creationInfo =
        new CreationInfo.CreationInfoBuilder(
                modelStore, modelStore.getNextId(IdType.Anonymous), new ModelCopyManager())
            .setCreated("2026-01-01T00:00:00Z")
            .setSpecVersion("3.0.1")
            .build();
    creationInfo.setIdPrefix(ID_PREFIX);
    agents =
        new SpdxV3Agents(Logging.getLogger(SpdxV3AgentsTest.class), creationInfo, this::nextId);
  }

  private String nextId() {
    try {
      return ID_PREFIX + modelStore.getNextId(IdType.SpdxId);
    } catch (InvalidSPDXAnalysisException e) {
      throw new RuntimeException(e);
    }
  }

  private static Organization organization(String name, String url) {
    var organization = new Organization();
    organization.setName(name);
    organization.setUrl(url);
    return organization;
  }

  private static void assertAgent(
      Agent agent, String name, ExternalIdentifierType contactType, String contact)
      throws Exception {
    Assertions.assertEquals(name, agent.getName().orElseThrow());
    Assertions.assertEquals(contact == null ? 0 : 1, agent.getExternalIdentifiers().size());
    if (contact != null) {
      var identifier = agent.getExternalIdentifiers().iterator().next();
      Assertions.assertEquals(contactType, identifier.getExternalIdentifierType());
      Assertions.assertEquals(contact, identifier.getIdentifier());
    }
  }

  @ParameterizedTest
  @CsvSource({
    "Person: Goose (goose@example.com), , Person, Goose, EMAIL, goose@example.com",
    "Person:Goose ( goose@example.com ), , Person, Goose, EMAIL, goose@example.com",
    "Organization: Goose Inc, https://example.com, Organization, Goose Inc, URL_SCHEME, https://example.com",
    "Organization: Goose Inc, , Organization, Goose Inc, , ",
    "Organization: Foo Bar (FB), , Organization, Foo Bar (FB), , ",
    "Person: A (B) (a@b.c), , Person, A (B), EMAIL, a@b.c"
  })
  void parseAgent(
      String agent,
      String url,
      String type,
      String name,
      ExternalIdentifierType contactType,
      String contact)
      throws Exception {
    var parsed = agents.parseAgent(agent, Optional.ofNullable(url)).orElseThrow();
    Assertions.assertEquals("Core." + type, parsed.getType());
    assertAgent(parsed, name, contactType, contact);
  }

  @Test
  void parseAgent_emailAndUrl() throws Exception {
    var agent =
        agents
            .parseAgent("Person: Goose (goose@example.com)", Optional.of("https://example.com"))
            .orElseThrow();
    var types =
        agent.getExternalIdentifiers().stream()
            .map(
                i -> {
                  try {
                    return i.getExternalIdentifierType();
                  } catch (InvalidSPDXAnalysisException e) {
                    throw new RuntimeException(e);
                  }
                })
            .collect(Collectors.toSet());
    Assertions.assertEquals(
        Set.of(ExternalIdentifierType.EMAIL, ExternalIdentifierType.URL_SCHEME), types);
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "NOASSERTION",
        "Organization: NOASSERTION",
        "Tool: x",
        "Goose Inc",
        "Person: (goose@example.com)"
      })
  void parseAgent_empty(String agent) throws Exception {
    Assertions.assertTrue(agents.parseAgent(agent, Optional.empty()).isEmpty());
  }

  @Test
  void pomOrganization() throws Exception {
    var pomInfo =
        ImmutablePomInfo.builder()
            .homepage("https://example.com/home")
            .organization(organization("Foo Bar (FB)", "https://example.com"))
            .addDevelopers(ImmutableDeveloperInfo.builder().name("Goose").build())
            .build();

    var supplier = agents.getSupplier(pomInfo).orElseThrow();
    assertAgent(supplier, "Foo Bar (FB)", ExternalIdentifierType.OTHER, "https://example.com");
    var originators = agents.getOriginators(pomInfo);
    Assertions.assertEquals(1, originators.size());
    Assertions.assertEquals(supplier.getObjectUri(), originators.get(0).getObjectUri());
  }

  @Test
  void pomDevelopers() throws Exception {
    var pomInfo =
        ImmutablePomInfo.builder()
            .homepage("https://example.com/home")
            .addDevelopers(
                ImmutableDeveloperInfo.builder().name("Goose").email("goose@example.com").build())
            .addDevelopers(ImmutableDeveloperInfo.builder().name("Duck").build())
            .build();

    var supplier = agents.getSupplier(pomInfo).orElseThrow();
    Assertions.assertTrue(supplier instanceof Person);
    var originators = agents.getOriginators(pomInfo);
    Assertions.assertEquals(2, originators.size());
    assertAgent(originators.get(0), "Goose", ExternalIdentifierType.EMAIL, "goose@example.com");
    assertAgent(
        originators.get(1), "Duck", ExternalIdentifierType.OTHER, "https://example.com/home");
    Assertions.assertEquals(supplier.getObjectUri(), originators.get(0).getObjectUri());
  }

  @Test
  void pomDeveloperWithInvalidEmail() throws Exception {
    var pomInfo =
        ImmutablePomInfo.builder()
            .homepage("https://example.com/home")
            .addDevelopers(
                ImmutableDeveloperInfo.builder()
                    .name("Goose")
                    .email("goose at example dot com")
                    .build())
            .build();

    assertAgent(
        agents.getSupplier(pomInfo).orElseThrow(),
        "Goose",
        ExternalIdentifierType.OTHER,
        "https://example.com/home");
  }

  @Test
  void pomOrganizationWithoutUrl() throws Exception {
    var pomInfo =
        ImmutablePomInfo.builder()
            .homepage("https://example.com/home")
            .organization(organization("Goose Inc", null))
            .build();

    var supplier = agents.getSupplier(pomInfo).orElseThrow();
    assertAgent(supplier, "Goose Inc", ExternalIdentifierType.OTHER, "https://example.com/home");
  }

  @Test
  void pomUrlsWithCredentials() throws Exception {
    var pomInfo =
        ImmutablePomInfo.builder()
            .homepage("https://user:password@example.com")
            .organization(organization("Goose Inc", null))
            .build();
    assertAgent(
        agents.getSupplier(pomInfo).orElseThrow(),
        "Goose Inc",
        ExternalIdentifierType.OTHER,
        "https://example.com");
  }

  @Test
  void pomDeveloperWithoutName() throws Exception {
    var pomInfo =
        ImmutablePomInfo.builder()
            .homepage("https://example.com/home")
            .addDevelopers(
                ImmutableDeveloperInfo.builder()
                    .organization("Goose Inc")
                    .organizationUrl("https://example.com")
                    .build())
            .build();

    var supplier = agents.getSupplier(pomInfo).orElseThrow();
    Assertions.assertEquals("Core.Organization", supplier.getType());
    assertAgent(supplier, "Goose Inc", ExternalIdentifierType.OTHER, "https://example.com");
    var originators = agents.getOriginators(pomInfo);
    Assertions.assertEquals(1, originators.size());
    Assertions.assertEquals(supplier.getObjectUri(), originators.get(0).getObjectUri());
  }

  @Test
  void pomDevelopersWithAndWithoutName() throws Exception {
    var pomInfo =
        ImmutablePomInfo.builder()
            .homepage("")
            .addDevelopers(ImmutableDeveloperInfo.builder().organization("Goose Inc").build())
            .addDevelopers(ImmutableDeveloperInfo.builder().name("Duck").build())
            .build();

    var originators = agents.getOriginators(pomInfo);
    Assertions.assertEquals(1, originators.size());
    assertAgent(originators.get(0), "Duck", null, null);
  }

  @Test
  void pomWithoutAgents() throws Exception {
    var pomInfo = ImmutablePomInfo.builder().homepage("https://example.com/home").build();

    Assertions.assertTrue(agents.getSupplier(pomInfo).isEmpty());
    Assertions.assertEquals(List.of(), agents.getOriginators(pomInfo));
  }
}
