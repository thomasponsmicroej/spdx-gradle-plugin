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

import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.spdx.library.model.v3_0_1.software.SoftwarePurpose;

class SpdxV3DocumentBuilderTest {

  @TempDir Path tempDir;

  @ParameterizedTest
  @ValueSource(strings = {"a.jar", "a.war", "a.ear", "a.aar", "a.jmod", "A.JAR"})
  void getBsiProperties_javaArchive(String filename) throws IOException {
    Assertions.assertEquals(
        List.of(SoftwarePurpose.EXECUTABLE, SoftwarePurpose.ARCHIVE, SoftwarePurpose.CONTAINER),
        SpdxV3DocumentBuilder.getBsiProperties(new File(filename)));
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "a.zip",
        "a.tar",
        "a.tgz",
        "a.tar.gz",
        "a.tar.xz",
        "a.tar.bz2",
        "a.7z",
        "a.rpm",
        "a.deb",
        "a.iso"
      })
  void getBsiProperties_archive(String filename) throws IOException {
    Assertions.assertEquals(
        List.of(SoftwarePurpose.ARCHIVE, SoftwarePurpose.CONTAINER),
        SpdxV3DocumentBuilder.getBsiProperties(new File(filename)));
  }

  @ParameterizedTest
  @ValueSource(strings = {"a.so", "a.dll", "a.dylib", "a.exe"})
  void getBsiProperties_nativeExecutable(String filename) throws IOException {
    Assertions.assertEquals(
        List.of(SoftwarePurpose.EXECUTABLE, SoftwarePurpose.FIRMWARE),
        SpdxV3DocumentBuilder.getBsiProperties(new File(filename)));
  }

  @ParameterizedTest
  @ValueSource(strings = {"a.pom", "a.module", "a"})
  void getBsiProperties_other(String filename) throws IOException {
    Path file = Files.writeString(tempDir.resolve(filename), "content");
    Assertions.assertEquals(
        List.of(SoftwarePurpose.FIRMWARE), SpdxV3DocumentBuilder.getBsiProperties(file.toFile()));
  }

  @Test
  void getBsiProperties_emptyFile() throws IOException {
    Path file = Files.createFile(tempDir.resolve("a.pack"));
    Assertions.assertEquals(
        List.of(SoftwarePurpose.FIRMWARE), SpdxV3DocumentBuilder.getBsiProperties(file.toFile()));
  }

  @ParameterizedTest
  @ValueSource(strings = {"a.pack", "a"})
  void getBsiProperties_zipWithUnknownExtension(String filename) throws IOException {
    Path file = tempDir.resolve(filename);
    try (var zip = new ZipOutputStream(Files.newOutputStream(file))) {
      zip.putNextEntry(new ZipEntry("entry"));
    }
    Assertions.assertEquals(
        List.of(SoftwarePurpose.ARCHIVE, SoftwarePurpose.CONTAINER),
        SpdxV3DocumentBuilder.getBsiProperties(file.toFile()));
  }

  @Test
  void getBsiProperties_doesNotDependOnTheDefaultLocale() throws IOException {
    Locale defaultLocale = Locale.getDefault();
    try {
      Locale.setDefault(Locale.forLanguageTag("tr"));
      Assertions.assertEquals(
          List.of(SoftwarePurpose.ARCHIVE, SoftwarePurpose.CONTAINER),
          SpdxV3DocumentBuilder.getBsiProperties(new File("LIB.ZIP")));
    } finally {
      Locale.setDefault(defaultLocale);
    }
  }
}
