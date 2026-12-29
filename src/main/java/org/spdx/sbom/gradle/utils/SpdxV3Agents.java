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

import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.annotation.Nullable;
import org.apache.maven.model.Organization;
import org.gradle.api.logging.Logger;
import org.spdx.core.InvalidSPDXAnalysisException;
import org.spdx.library.model.v3_0_1.core.Agent;
import org.spdx.library.model.v3_0_1.core.CreationInfo;
import org.spdx.library.model.v3_0_1.core.ExternalIdentifier;
import org.spdx.library.model.v3_0_1.core.ExternalIdentifierType;
import org.spdx.sbom.gradle.maven.MavenPackageSupplierBuilder;
import org.spdx.sbom.gradle.maven.PomInfo;
import org.spdx.sbom.gradle.uri.URIs;
import org.spdx.storage.IModelStore.IdType;

class SpdxV3Agents {

  // the parentheses are a contact only when they contain an email
  private static final Pattern AGENT_PATTERN =
      Pattern.compile(
          "^(Person|Organization)\\s*:\\s*(.*?)\\s*"
              + "(?:\\(\\s*([^()\\s]+@[^()\\s]+)\\s*\\))?\\s*$");

  // some poms hide the email, for example "goose at example dot com"
  private static final Pattern EMAIL_PATTERN = Pattern.compile("[^@\\s]+@[^@\\s]+");

  private record Contact(ExternalIdentifierType type, String value) {}

  private record AgentKey(String type, String name, List<Contact> contacts) {}

  private final Logger logger;
  private final CreationInfo creationInfo;
  private final Supplier<String> idSupplier;
  private final Map<AgentKey, Agent> agents = new HashMap<>();

  SpdxV3Agents(Logger logger, CreationInfo creationInfo, Supplier<String> idSupplier) {
    this.logger = logger;
    this.creationInfo = creationInfo;
    this.idSupplier = idSupplier;
  }

  /** Converts a user configured spdx 2 style agent, for example "Person: name (email)". */
  Optional<Agent> parseAgent(String agent, Optional<String> url)
      throws InvalidSPDXAnalysisException {
    if ("NOASSERTION".equals(agent.trim())) {
      return Optional.empty();
    }
    Matcher matcher = AGENT_PATTERN.matcher(agent);
    if (!matcher.matches() || matcher.group(2).isEmpty()) {
      logger.warn("unsupported agent: " + agent);
      return Optional.empty();
    }
    if ("NOASSERTION".equals(matcher.group(2))) {
      return Optional.empty();
    }
    List<Contact> contacts = new ArrayList<>();
    if (matcher.group(3) != null) {
      contacts.add(new Contact(ExternalIdentifierType.EMAIL, matcher.group(3)));
    }
    url.ifPresent(u -> contacts.add(new Contact(ExternalIdentifierType.URL_SCHEME, u)));
    return Optional.of(getOrCreateAgent(matcher.group(1), matcher.group(2), contacts));
  }

  // the getter of the external identifiers adds an empty list to an agent that has none
  boolean hasContact(Agent agent) {
    return agents.entrySet().stream()
        .anyMatch(e -> e.getValue() == agent && !e.getKey().contacts().isEmpty());
  }

  Optional<Agent> getSupplier(PomInfo pomInfo) throws InvalidSPDXAnalysisException {
    var organization = getOrganization(pomInfo);
    if (organization.isPresent()) {
      return organization;
    }
    var supplier = MavenPackageSupplierBuilder.findSupplier(pomInfo);
    if (supplier.isEmpty()) {
      return Optional.empty();
    }
    return Optional.of(
        "Organization".equals(supplier.get().type())
            ? getDeveloperOrganization(supplier.get().name(), pomInfo)
            : getPerson(supplier.get().name(), supplier.get().email(), pomInfo));
  }

  List<Agent> getOriginators(PomInfo pomInfo) throws InvalidSPDXAnalysisException {
    var organization = getOrganization(pomInfo);
    if (organization.isPresent()) {
      return List.of(organization.get());
    }
    List<Agent> developers = new ArrayList<>();
    Set<String> developerOrganizations = new LinkedHashSet<>();
    for (var developer : pomInfo.getDevelopers()) {
      if (developer.getName().isPresent()) {
        developers.add(getPerson(developer.getName().get(), developer.getEmail(), pomInfo));
      } else {
        developer.getOrganization().ifPresent(developerOrganizations::add);
      }
    }
    if (developers.isEmpty()) {
      for (var name : developerOrganizations) {
        developers.add(getDeveloperOrganization(name, pomInfo));
      }
    }
    return developers;
  }

  private Optional<Agent> getOrganization(PomInfo pomInfo) throws InvalidSPDXAnalysisException {
    var name =
        pomInfo
            .getOrganization()
            .map(Organization::getName)
            .map(String::trim)
            .filter(n -> !n.isEmpty());
    if (name.isEmpty()) {
      return Optional.empty();
    }
    var url = pomInfo.getOrganization().map(Organization::getUrl).map(String::trim).orElse(null);
    return Optional.of(getOrCreateAgent("Organization", name.get(), getUrlContact(url, pomInfo)));
  }

  private Agent getDeveloperOrganization(String name, PomInfo pomInfo)
      throws InvalidSPDXAnalysisException {
    var url =
        pomInfo.getDevelopers().stream()
            .filter(d -> name.equals(d.getOrganization().orElse(null)))
            .flatMap(d -> d.getOrganizationUrl().stream())
            .findFirst()
            .orElse(null);
    return getOrCreateAgent("Organization", name, getUrlContact(url, pomInfo));
  }

  private Agent getPerson(String name, Optional<String> email, PomInfo pomInfo)
      throws InvalidSPDXAnalysisException {
    var validEmail = email.map(String::trim).filter(e -> EMAIL_PATTERN.matcher(e).matches());
    return getOrCreateAgent(
        "Person",
        name,
        validEmail.isPresent()
            ? List.of(new Contact(ExternalIdentifierType.EMAIL, validEmail.get()))
            : getUrlContact(null, pomInfo));
  }

  // BSI TR-03183-2 accepts the web page of the project as the contact of a creator
  private static List<Contact> getUrlContact(@Nullable String url, PomInfo pomInfo) {
    var contact = url != null && !url.isEmpty() ? url : pomInfo.getHomepage();
    return contact.isEmpty()
        ? List.of()
        : List.of(new Contact(ExternalIdentifierType.OTHER, URIs.removeCredentials(contact)));
  }

  private Agent getOrCreateAgent(String type, String name, List<Contact> contacts)
      throws InvalidSPDXAnalysisException {
    var key = new AgentKey(type, name, contacts);
    if (agents.containsKey(key)) {
      return agents.get(key);
    }
    List<ExternalIdentifier> identifiers = new ArrayList<>();
    for (var contact : contacts) {
      identifiers.add(
          creationInfo
              .createExternalIdentifier(creationInfo.getModelStore().getNextId(IdType.Anonymous))
              .setExternalIdentifierType(contact.type())
              .setIdentifier(contact.value())
              .build());
    }
    Agent agent;
    if ("Person".equals(type)) {
      agent =
          creationInfo
              .createPerson(idSupplier.get())
              .setCreationInfo(creationInfo)
              .setName(name)
              .addAllExternalIdentifier(identifiers)
              .build();
    } else {
      agent =
          creationInfo
              .createOrganization(idSupplier.get())
              .setCreationInfo(creationInfo)
              .setName(name)
              .addAllExternalIdentifier(identifiers)
              .build();
    }
    agents.put(key, agent);
    return agent;
  }
}
