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
package org.spdx.test;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

/** Access to the elements of a spdx 3 json-ld sbom by name. */
public class Spdx3Graph {

  private final Map<String, JsonObject> elements = new LinkedHashMap<>();

  private Spdx3Graph() {}

  public static Spdx3Graph parse(String sbom) {
    var result = new Spdx3Graph();
    for (JsonElement element :
        JsonParser.parseString(sbom).getAsJsonObject().getAsJsonArray("@graph")) {
      JsonObject object = element.getAsJsonObject();
      if (object.has("spdxId")) {
        result.elements.put(object.get("spdxId").getAsString(), object);
      }
    }
    return result;
  }

  public List<JsonObject> getElements(String type) {
    return elements.values().stream()
        .filter(e -> type.equals(e.get("type").getAsString()))
        .collect(Collectors.toList());
  }

  public JsonObject getElement(String type, String name) {
    var matching =
        getElements(type).stream()
            .filter(e -> name.equals(e.get("name").getAsString()))
            .collect(Collectors.toList());
    assertEquals(1, matching.size(), type + " elements named " + name);
    return matching.get(0);
  }

  public Set<String> getPackageNames() {
    return getElements("software_Package").stream()
        .map(p -> p.get("name").getAsString())
        .collect(Collectors.toSet());
  }

  /** Get the targets of a relationship type by package name, without packages that have none. */
  public Map<String, Set<String>> getTargets(String relationshipType) {
    Map<String, Set<String>> result = new LinkedHashMap<>();
    for (JsonObject relationship : getRelationships(relationshipType)) {
      String from = getName(relationship.get("from").getAsString());
      assertEquals(
          null, result.put(from, Set.copyOf(getNames(relationship, "to"))), "duplicate " + from);
    }
    return result;
  }

  public String getCompleteness(String packageName, String relationshipType) {
    var matching =
        getRelationships(relationshipType).stream()
            .filter(r -> packageName.equals(getName(r.get("from").getAsString())))
            .collect(Collectors.toList());
    assertEquals(1, matching.size(), relationshipType + " relationships of " + packageName);
    return matching.get(0).get("completeness").getAsString();
  }

  /** Get the names of the elements that a property refers to. */
  public List<String> getNames(JsonObject element, String property) {
    List<String> names = new ArrayList<>();
    for (JsonElement id : element.getAsJsonArray(property)) {
      names.add(getName(id.getAsString()));
    }
    return names;
  }

  public String getName(String id) {
    JsonObject element = elements.get(id);
    if (element == null) {
      return id.substring(id.lastIndexOf('/') + 1);
    }
    return element.has("name")
        ? element.get("name").getAsString()
        : element.get("simplelicensing_licenseExpression").getAsString();
  }

  private List<JsonObject> getRelationships(String relationshipType) {
    return getElements("Relationship").stream()
        .filter(r -> relationshipType.equals(r.get("relationshipType").getAsString()))
        .collect(Collectors.toList());
  }
}
