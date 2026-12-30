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

import com.google.common.hash.Hashing;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.time.ZoneOffset;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Map.Entry;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Collectors;
import javax.annotation.Nullable;
import org.gradle.api.GradleException;
import org.gradle.api.artifacts.ModuleVersionIdentifier;
import org.gradle.api.artifacts.component.ComponentArtifactIdentifier;
import org.gradle.api.artifacts.component.ComponentIdentifier;
import org.gradle.api.artifacts.component.ModuleComponentIdentifier;
import org.gradle.api.artifacts.component.ProjectComponentIdentifier;
import org.gradle.api.artifacts.result.ResolvedComponentResult;
import org.gradle.api.artifacts.result.ResolvedDependencyResult;
import org.gradle.api.internal.artifacts.result.DefaultResolvedComponentResult;
import org.gradle.api.internal.artifacts.result.ResolvedComponentResultInternal;
import org.gradle.api.logging.Logger;
import org.gradle.util.GradleVersion;
import org.spdx.core.InvalidSPDXAnalysisException;
import org.spdx.library.ModelCopyManager;
import org.spdx.library.model.v3_0_1.SpdxConstantsV3;
import org.spdx.library.model.v3_0_1.core.Agent;
import org.spdx.library.model.v3_0_1.core.CreationInfo;
import org.spdx.library.model.v3_0_1.core.Element;
import org.spdx.library.model.v3_0_1.core.ExternalIdentifier;
import org.spdx.library.model.v3_0_1.core.ExternalIdentifierType;
import org.spdx.library.model.v3_0_1.core.ExternalRef;
import org.spdx.library.model.v3_0_1.core.ExternalRefType;
import org.spdx.library.model.v3_0_1.core.HashAlgorithm;
import org.spdx.library.model.v3_0_1.core.NoAssertionElement;
import org.spdx.library.model.v3_0_1.core.NoneElement;
import org.spdx.library.model.v3_0_1.core.ProfileIdentifierType;
import org.spdx.library.model.v3_0_1.core.RelationshipCompleteness;
import org.spdx.library.model.v3_0_1.core.RelationshipType;
import org.spdx.library.model.v3_0_1.core.SpdxDocument;
import org.spdx.library.model.v3_0_1.expandedlicensing.NoAssertionLicense;
import org.spdx.library.model.v3_0_1.simplelicensing.AnyLicenseInfo;
import org.spdx.library.model.v3_0_1.software.Sbom;
import org.spdx.library.model.v3_0_1.software.SbomType;
import org.spdx.library.model.v3_0_1.software.SoftwarePurpose;
import org.spdx.library.model.v3_0_1.software.SpdxFile;
import org.spdx.library.model.v3_0_1.software.SpdxPackage;
import org.spdx.library.model.v3_0_1.software.SpdxPackage.SpdxPackageBuilder;
import org.spdx.sbom.gradle.extensions.SpdxSbomTaskExtension;
import org.spdx.sbom.gradle.maven.PomInfo;
import org.spdx.sbom.gradle.maven.PomInfo.LicenseInfo;
import org.spdx.sbom.gradle.project.DocumentInfo;
import org.spdx.sbom.gradle.project.ProjectInfo;
import org.spdx.sbom.gradle.project.ScmInfo;
import org.spdx.sbom.gradle.uri.URIs;
import org.spdx.storage.IModelStore;
import org.spdx.storage.IModelStore.IdType;

/** Builds an SPDX 3.0.1 document with the BSI TR-03183-2 mapping of components. */
public class SpdxV3DocumentBuilder {
  private static final String BSI_PROPERTIES_COMMENT =
      "software_additionalPurpose field is used to indicate the properties of BSI TR-03183-2";
  private static final byte[] ZIP_HEADER = {'P', 'K', 3, 4};

  private final IModelStore modelStore;
  private final String idPrefix;
  private final CreationInfo creationInfo;
  private final SpdxDocument doc;
  private final Sbom sbom;
  private final SpdxV3Agents agents;
  private final Optional<Agent> projectSupplier;
  private final SpdxV3Licenses licenses;
  private final ProjectInfo thisProject;
  private final Optional<AnyLicenseInfo> thisProjectLicense;
  private final Map<String, ProjectInfo> allProjectInfo;
  private final Map<ComponentIdentifier, Set<File>> resolvedExternalArtifacts;
  private final Map<ComponentIdentifier, Set<File>> projectDependencyFiles;
  private final Set<File> projectFiles;
  private final Map<String, URI> mavenArtifactRepositories;
  private final Map<String, PomInfo> poms;
  private final Logger logger;
  private final DocumentInfo documentInfo;
  @Nullable private final SpdxSbomTaskExtension taskExtension;
  private final ScmInfo scmInfo;
  private final boolean ignoreNonMavenDependencies;
  private final boolean concludedLicenseFromDeclared;
  private final boolean hasLocalFiles;

  private final Map<ComponentIdentifier, SpdxPackage> spdxPackages = new LinkedHashMap<>();
  private final Map<ComponentIdentifier, Dependencies> dependencies = new HashMap<>();
  private final Set<ComponentIdentifier> skippedComponents = new HashSet<>();
  private final Set<ComponentIdentifier> ignoredComponents = new HashSet<>();
  @Nullable private final SpdxPackage uberPackage;
  private final Set<ComponentIdentifier> rootComponents = new LinkedHashSet<>();

  private static class Dependencies {
    private final Set<ComponentIdentifier> ids = new LinkedHashSet<>();
    private boolean incomplete;
  }

  public SpdxV3DocumentBuilder(
      ProjectInfo thisProject,
      Map<String, ProjectInfo> allProjectInfo,
      Logger logger,
      IModelStore modelStore,
      Map<ComponentArtifactIdentifier, File> resolvedArtifacts,
      Set<File> projectFiles,
      Map<String, URI> mavenArtifactRepositories,
      Map<String, PomInfo> poms,
      @Nullable SpdxSbomTaskExtension spdxSbomTaskExtension,
      DocumentInfo documentInfo,
      ScmInfo scmInfo,
      @Nullable String declaredLicense,
      SpdxKnownLicenses knownLicenses,
      boolean ignoreNonMavenDependencies,
      boolean concludedLicenseFromDeclared)
      throws InvalidSPDXAnalysisException {
    this.modelStore = modelStore;
    this.documentInfo = documentInfo;
    this.logger = logger;
    this.scmInfo = scmInfo;
    this.thisProject = thisProject;
    this.allProjectInfo = allProjectInfo;
    this.mavenArtifactRepositories = mavenArtifactRepositories;
    this.poms = poms;
    this.taskExtension = spdxSbomTaskExtension;
    this.ignoreNonMavenDependencies = ignoreNonMavenDependencies;
    this.concludedLicenseFromDeclared = concludedLicenseFromDeclared;
    this.projectFiles = projectFiles;
    this.resolvedExternalArtifacts =
        groupByComponent(resolvedArtifacts, ModuleComponentIdentifier.class);
    this.projectDependencyFiles =
        groupByComponent(resolvedArtifacts, ProjectComponentIdentifier.class);

    // gradle does not add file dependencies to the dependency graph
    var localFiles =
        resolvedArtifacts.entrySet().stream()
            .filter(
                e ->
                    !(e.getKey().getComponentIdentifier() instanceof ModuleComponentIdentifier)
                        && !(e.getKey().getComponentIdentifier()
                            instanceof ProjectComponentIdentifier))
            .map(e -> e.getValue().getName())
            .sorted()
            .collect(Collectors.toList());
    this.hasLocalFiles = !localFiles.isEmpty();
    if (hasLocalFiles) {
      logger.warn(
          "local file dependencies are not in the sbom, the dependencies of projects are marked"
              + " as incomplete: "
              + String.join(", ", localFiles));
    }

    if (DocumentInfo.DEFAULT_NAMESPACE.equals(documentInfo.getNamespace())) {
      logger.warn(
          "spdx 3 sboms should use a unique namespace, but the default "
              + DocumentInfo.DEFAULT_NAMESPACE
              + " is used");
    }
    this.idPrefix = documentInfo.getNamespace() + "#";

    creationInfo =
        new CreationInfo.CreationInfoBuilder(
                modelStore, modelStore.getNextId(IdType.Anonymous), new ModelCopyManager())
            .setCreated(
                ZonedDateTime.now(ZoneOffset.UTC)
                    .truncatedTo(ChronoUnit.SECONDS)
                    .format(DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'")))
            .setSpecVersion(SpdxConstantsV3.MODEL_SPEC_VERSION)
            .build();
    creationInfo.setIdPrefix(idPrefix);
    creationInfo
        .getCreatedUsings()
        .add(
            creationInfo
                .createTool(nextId())
                .setCreationInfo(creationInfo)
                .setName(toolName())
                .build());
    this.agents = new SpdxV3Agents(logger, creationInfo, this::nextId);
    var creator = parseAgent(documentInfo.getCreator(), documentInfo.getCreatorUrl());
    if (creator.isEmpty() || !agents.hasContact(creator.get())) {
      warnMissingContact("document.creator", "document.creatorUrl");
    }
    // a creator is mandatory, the plugin creates the sbom if the user does not set one
    creationInfo
        .getCreatedBys()
        .add(
            creator.isPresent()
                ? creator.get()
                : creationInfo
                    .createSoftwareAgent(nextId())
                    .setCreationInfo(creationInfo)
                    .setName(toolName())
                    .build());
    this.projectSupplier = parseAgent(documentInfo.getSupplier(), documentInfo.getSupplierUrl());
    if (projectSupplier.isPresent() && !agents.hasContact(projectSupplier.get())) {
      warnMissingContact("document.packageSupplier", "document.packageSupplierUrl");
    }

    sbom =
        creationInfo
            .createSbom(nextId())
            .setCreationInfo(creationInfo)
            .addSbomType(SbomType.BUILD)
            .build();
    var dataLicense =
        creationInfo
            .createLicenseExpression(nextId())
            .setCreationInfo(creationInfo)
            .setLicenseExpression("CC0-1.0")
            .build();
    doc =
        sbom.createSpdxDocument(nextId())
            .setName(documentInfo.getName())
            .setDataLicense(dataLicense)
            .addRootElement(sbom)
            .build();
    this.licenses = new SpdxV3Licenses(logger, doc, knownLicenses, this::nextId);
    this.thisProjectLicense =
        declaredLicense != null
            ? licenses.parseSpdxLicense(declaredLicense)
            : licenses.asSpdxLicense(thisProject.getLicenses());

    if (documentInfo.getUberPackageInfo().isPresent()) {
      var uberPackageInfo = documentInfo.getUberPackageInfo().get();
      var uberPackageBuilder =
          doc.createSpdxPackage(nextId())
              .setName(uberPackageInfo.getName())
              .setPackageVersion(uberPackageInfo.getVersion());
      var uberPackageSupplier =
          agents.parseAgent(uberPackageInfo.getSupplier(), uberPackageInfo.getSupplierUrl());
      if (uberPackageSupplier.isPresent() && !agents.hasContact(uberPackageSupplier.get())) {
        warnMissingContact("uberPackage.supplier", "uberPackage.supplierUrl");
      }
      addProjectSupplier(uberPackageBuilder, uberPackageSupplier);
      uberPackage = uberPackageBuilder.build();
      addLicense(uberPackage, thisProjectLicense);
    } else {
      uberPackage = null;
    }
  }

  public void add(ResolvedComponentResult root) throws InvalidSPDXAnalysisException, IOException {
    rootComponents.add(root.getId());
    add(root, new HashSet<>());
  }

  public SpdxDocument build() throws InvalidSPDXAnalysisException {
    var rootDependencies = new Dependencies();
    Set<ComponentIdentifier> visitedRoots = new HashSet<>();
    for (var root : rootComponents) {
      addPackages(root, rootDependencies, visitedRoots);
    }
    if (uberPackage != null) {
      sbom.getRootElements().add(uberPackage);
      addDependsOn(uberPackage, rootDependencies);
    } else {
      for (var id : rootDependencies.ids) {
        sbom.getRootElements().add(spdxPackages.get(id));
      }
    }
    for (var entry : spdxPackages.entrySet()) {
      addDependsOn(entry.getValue(), getPackageDependencies(entry.getKey()));
    }

    var profiles = doc.getProfileConformances();
    profiles.add(ProfileIdentifierType.CORE);
    profiles.add(ProfileIdentifierType.SOFTWARE);
    profiles.add(ProfileIdentifierType.SIMPLE_LICENSING);
    if (licenses.hasCustomLicenses()) {
      profiles.add(ProfileIdentifierType.EXPANDED_LICENSING);
    }
    return doc;
  }

  private void add(ResolvedComponentResult component, Set<ComponentIdentifier> visited)
      throws InvalidSPDXAnalysisException, IOException {
    if (!visited.add(component.getId())) {
      return;
    }
    maybeAddPackage(component);
    var direct = dependencies.computeIfAbsent(component.getId(), k -> new Dependencies());
    // gradle does not tell which project declares a file dependency
    direct.incomplete |= hasLocalFiles && component.getId() instanceof ProjectComponentIdentifier;
    for (var child : component.getDependencies()) {
      // a constraint, for example from a bom, only selects a version
      if (child.isConstraint()) {
        continue;
      }
      if (child instanceof ResolvedDependencyResult) {
        var selected = ((ResolvedDependencyResult) child).getSelected();
        direct.ids.add(selected.getId());
        add(selected, visited);
      } else {
        direct.incomplete = true;
      }
    }
  }

  private Dependencies getPackageDependencies(ComponentIdentifier id) {
    var result = new Dependencies();
    addDirectPackages(id, result, new HashSet<>());
    // a cycle through a component without a package leads back to the package itself
    result.ids.remove(id);
    return result;
  }

  private void addDirectPackages(
      ComponentIdentifier id, Dependencies result, Set<ComponentIdentifier> visited) {
    var direct = dependencies.get(id);
    result.incomplete |= direct.incomplete;
    for (var child : direct.ids) {
      addPackages(child, result, visited);
    }
  }

  /** Adds the package of a component, or the packages of its dependencies if it has none. */
  private void addPackages(
      ComponentIdentifier id, Dependencies result, Set<ComponentIdentifier> visited) {
    if (spdxPackages.containsKey(id)) {
      result.ids.add(id);
    } else if (visited.add(id)) {
      result.incomplete |= ignoredComponents.contains(id);
      addDirectPackages(id, result, visited);
    }
  }

  private void addDependsOn(SpdxPackage pkg, Dependencies packageDependencies)
      throws InvalidSPDXAnalysisException {
    List<Element> tos = new ArrayList<>();
    for (var id : packageDependencies.ids) {
      tos.add(spdxPackages.get(id));
    }
    if (tos.isEmpty()) {
      tos.add(packageDependencies.incomplete ? new NoAssertionElement() : new NoneElement());
    }
    addRelationship(
        pkg,
        RelationshipType.DEPENDS_ON,
        tos,
        packageDependencies.incomplete
            ? RelationshipCompleteness.INCOMPLETE
            : RelationshipCompleteness.COMPLETE);
  }

  private void addRelationship(
      Element from,
      RelationshipType type,
      List<? extends Element> tos,
      @Nullable RelationshipCompleteness completeness)
      throws InvalidSPDXAnalysisException {
    var builder = doc.createRelationship(nextId()).setFrom(from).setRelationshipType(type);
    for (var to : tos) {
      builder.addTo(to);
    }
    if (completeness != null) {
      builder.setCompleteness(completeness);
    }
    builder.build();
  }

  private static Map<ComponentIdentifier, Set<File>> groupByComponent(
      Map<ComponentArtifactIdentifier, File> artifacts, Class<? extends ComponentIdentifier> type) {
    return artifacts.entrySet().stream()
        .filter(e -> type.isInstance(e.getKey().getComponentIdentifier()))
        .collect(
            Collectors.groupingBy(
                e -> e.getKey().getComponentIdentifier(),
                Collectors.mapping(Entry::getValue, Collectors.toCollection(LinkedHashSet::new))));
  }

  private void addLicense(SpdxPackage pkg, Optional<AnyLicenseInfo> license)
      throws InvalidSPDXAnalysisException {
    addLicense(pkg, RelationshipType.HAS_DECLARED_LICENSE, license);
    addLicense(
        pkg,
        RelationshipType.HAS_CONCLUDED_LICENSE,
        concludedLicenseFromDeclared ? license : Optional.empty());
  }

  private void addLicense(SpdxPackage pkg, RelationshipType type, Optional<AnyLicenseInfo> license)
      throws InvalidSPDXAnalysisException {
    if (license.isPresent() && !(license.get() instanceof NoAssertionLicense)) {
      addRelationship(pkg, type, List.of(license.get()), RelationshipCompleteness.COMPLETE);
    } else {
      addRelationship(pkg, type, List.of(new NoAssertionLicense()), null);
    }
  }

  private static void addProjectSupplier(SpdxPackageBuilder builder, Optional<Agent> supplier) {
    supplier.ifPresent(builder::setSuppliedBy);
    supplier.ifPresent(builder::addOriginatedBy);
  }

  private boolean maybeAddPackage(ResolvedComponentResult component)
      throws InvalidSPDXAnalysisException, IOException {
    if (spdxPackages.containsKey(component.getId())) {
      return true;
    }
    if (skippedComponents.contains(component.getId())) {
      return false;
    }

    Optional<SpdxPackage> maybePackage = createPackageIfNeeded(component);
    if (maybePackage.isEmpty()) {
      logger.info("ignoring: " + component.getId());
      skippedComponents.add(component.getId());
      return false;
    }
    spdxPackages.put(component.getId(), maybePackage.get());
    return true;
  }

  private Optional<SpdxPackage> createPackageIfNeeded(ResolvedComponentResult component)
      throws InvalidSPDXAnalysisException, IOException {
    if (component.getId() instanceof ProjectComponentIdentifier) {
      return shouldCreatePackageForProject(component)
          ? Optional.of(createProjectPackage(component))
          : Optional.empty();
    } else if (component.getId() instanceof ModuleComponentIdentifier) {
      return createMavenModulePackage(component);
    } else {
      throw new RuntimeException(
          "Unknown package type: "
              + component.getClass().getName()
              + " "
              + component.getId().getClass().getName()
              + " "
              + component.getId());
    }
  }

  private boolean shouldCreatePackageForProject(ResolvedComponentResult resolvedComponentResult) {
    if (taskExtension == null) {
      return true;
    }
    var projectId = (ProjectComponentIdentifier) resolvedComponentResult.getId();
    ProjectInfo pi = allProjectInfo.get(projectId.getProjectPath());
    return taskExtension.shouldCreatePackageForProject(pi);
  }

  private SpdxPackage createProjectPackage(ResolvedComponentResult resolvedComponentResult)
      throws InvalidSPDXAnalysisException, IOException {
    var projectId = (ProjectComponentIdentifier) resolvedComponentResult.getId();
    var pi = getResolvedProjectInfo(projectId.getProjectPath());

    SpdxPackageBuilder builder = doc.createSpdxPackage(nextId()).setName(pi.getName());
    var version = pi.getVersion();
    if (ProjectInfo.VERSION_UNKNOWN.equals(version)
        || ProjectInfo.VERSION_UNSPECIFIED.equals(version)) {
      logger.warn(
          "BSI TR-03183-2 requires a component version, but project: "
              + pi.getName()
              + " has no known version");
    } else {
      builder.setPackageVersion(version);
    }
    pi.getDescription().ifPresent(builder::setDescription);

    addProjectSupplier(builder, projectSupplier);
    if (projectSupplier.isEmpty()) {
      logger.warn("supplier not set for project " + pi.getName());
    }

    var projectScmInfo =
        taskExtension != null ? taskExtension.mapScmForProject(scmInfo, pi) : scmInfo;
    boolean hasScm = !ScmInfo.NO_SCM_URI.equals(projectScmInfo.getUri());
    String locator =
        projectScmInfo.getTool() + "+" + URIs.removeCredentials(projectScmInfo.getUri());
    if (!ScmInfo.NO_SCM_REVISION.equals(projectScmInfo.getRevision())) {
      locator = locator + "@" + projectScmInfo.getRevision();
    }
    if (hasScm) {
      builder.setSourceInfo(locator + "#" + pi.getName() + "[" + pi.getPath() + "]");
      builder.addExternalRef(createVcsRef(locator));
    }
    var pkg = builder.build();
    addFiles(pkg, getProjectFiles(projectId), file -> null);
    addLicense(
        pkg,
        pi.getPath().equals(thisProject.getPath())
            ? thisProjectLicense
            : licenses.asSpdxLicense(pi.getLicenses()));

    return pkg;
  }

  private Optional<SpdxPackage> createMavenModulePackage(
      ResolvedComponentResult resolvedComponentResult)
      throws InvalidSPDXAnalysisException, IOException {

    // if the project doesn't resolve to anything, ignore it
    Set<File> dependencyFiles = resolvedExternalArtifacts.get(resolvedComponentResult.getId());
    if (dependencyFiles == null || dependencyFiles.isEmpty()) {
      return Optional.empty();
    }
    ModuleVersionIdentifier moduleId = resolvedComponentResult.getModuleVersion();
    PomInfo pomInfo = poms.get(resolvedComponentResult.getId().getDisplayName());
    if (pomInfo == null) {
      if (ignoreNonMavenDependencies) {
        logger.warn("Ignoring dependency without POM file: " + moduleId);
        ignoredComponents.add(resolvedComponentResult.getId());
        return Optional.empty();
      } else {
        throw new RuntimeException("No POM file found for dependency " + moduleId);
      }
    }

    String sourceRepo;
    if (GradleVersion.current().compareTo(GradleVersion.version("8.2")) < 0) {
      sourceRepo = ((ResolvedComponentResultInternal) resolvedComponentResult).getRepositoryName();
    } else {
      sourceRepo = ((DefaultResolvedComponentResult) resolvedComponentResult).getRepositoryId();
    }
    if (sourceRepo == null) {
      throw new RuntimeException("Source repo was null?");
    }
    var repoUri = mavenArtifactRepositories.get(sourceRepo);
    if (taskExtension != null) {
      repoUri = taskExtension.mapRepoUri(repoUri, moduleId);
    }
    if (repoUri != null && "file".equalsIgnoreCase(repoUri.getScheme())) {
      logger.warn("no download location for " + moduleId + ", it is from a local repository");
      repoUri = null;
    }
    if (repoUri != null) {
      repoUri = URI.create(URIs.removeCredentials(repoUri.toString()));
    }

    List<File> sortedFiles = new ArrayList<>(dependencyFiles);
    sortedFiles.sort((f1, f2) -> f1.getName().compareTo(f2.getName()));

    String name = moduleId.getGroup() + ":" + moduleId.getName();
    String classifier = null;
    String extension = null;
    if (sortedFiles.size() == 1) {
      String filename = sortedFiles.get(0).getName();
      classifier = SpdxDocumentBuilder.getClassifier(moduleId, filename).orElse(null);
      extension = SpdxDocumentBuilder.getExtension(filename);
      if (classifier != null) {
        name = name + ":" + classifier;
      }
    }
    SpdxPackageBuilder builder =
        doc.createSpdxPackage(nextId())
            .setName(name)
            .setPackageVersion(moduleId.getVersion())
            .setPrimaryPurpose(SoftwarePurpose.LIBRARY);
    if (repoUri != null) {
      var purl = URIs.toCanonicalPurl(repoUri, moduleId, classifier, extension);
      builder
          .setPackageUrl(purl)
          .addExternalIdentifier(
              createExternalIdentifier(ExternalIdentifierType.PACKAGE_URL, purl));
      if (sortedFiles.size() == 1) {
        var downloadLocation =
            URIs.toDownloadLocation(repoUri, moduleId, sortedFiles.get(0).getName()).toString();
        if (!"NOASSERTION".equals(downloadLocation)) {
          builder.setDownloadLocation(downloadLocation);
        }
      }
    }
    var configuredCreator = getConfiguredCreator(moduleId);
    agents.getSupplier(pomInfo).or(() -> configuredCreator).ifPresent(builder::setSuppliedBy);
    List<Agent> originators = new ArrayList<>(agents.getOriginators(pomInfo));
    if (configuredCreator.isPresent() && originators.stream().noneMatch(agents::hasContact)) {
      originators.add(configuredCreator.get());
    }
    if (originators.isEmpty()) {
      logger.info("no component creator found in the POM file of " + moduleId);
    }
    builder.addAllOriginatedBy(originators);
    getHomePage(pomInfo).ifPresent(builder::setHomePage);
    if (pomInfo.getScmUrl().isPresent()) {
      builder.addExternalRef(createVcsRef(URIs.removeCredentials(pomInfo.getScmUrl().get())));
    }
    var pkg = builder.build();

    var downloadRepoUri = repoUri;
    addFiles(
        pkg,
        sortedFiles,
        file ->
            downloadRepoUri != null
                ? URIs.toDownloadLocation(downloadRepoUri, moduleId, file.getName()).toString()
                : null);

    var declaredLicense = licenses.asSpdxLicense(pomInfo.getLicenses());
    var configuredLicense =
        declaredLicense.isEmpty() ? getConfiguredLicense(moduleId) : Optional.<String>empty();
    if (configuredLicense.isPresent()) {
      addLicense(pkg, RelationshipType.HAS_DECLARED_LICENSE, declaredLicense);
      addLicense(
          pkg,
          RelationshipType.HAS_CONCLUDED_LICENSE,
          licenses.asSpdxLicense(List.of(LicenseInfo.of(configuredLicense.get(), null))));
    } else {
      addLicense(pkg, declaredLicense);
    }

    return Optional.of(pkg);
  }

  private static Optional<String> getHomePage(PomInfo pomInfo) {
    String homepage = URIs.removeCredentials(pomInfo.getHomepage().trim());
    try {
      return new URI(homepage).isAbsolute() ? Optional.of(homepage) : Optional.empty();
    } catch (URISyntaxException e) {
      return Optional.empty();
    }
  }

  private Optional<Agent> getConfiguredCreator(ModuleVersionIdentifier moduleId)
      throws InvalidSPDXAnalysisException {
    for (var dependency : documentInfo.getDependencies()) {
      if (dependency.getCreator().isPresent()
          && dependency.matches(moduleId.getGroup(), moduleId.getName())) {
        return parseAgent(dependency.getCreator(), dependency.getCreatorUrl());
      }
    }
    return Optional.empty();
  }

  private Optional<String> getConfiguredLicense(ModuleVersionIdentifier moduleId) {
    return documentInfo.getDependencies().stream()
        .filter(d -> d.matches(moduleId.getGroup(), moduleId.getName()))
        .flatMap(d -> d.getLicense().stream())
        .findFirst();
  }

  private List<File> getProjectFiles(ProjectComponentIdentifier projectId) {
    Set<File> files = new LinkedHashSet<>();
    // a project can also give a directory, for example of its classes
    projectDependencyFiles.getOrDefault(projectId, Set.of()).stream()
        .filter(File::isFile)
        .forEach(files::add);
    if (projectId.getProjectPath().equals(thisProject.getPath())) {
      for (var file : projectFiles) {
        if (!file.isFile()) {
          throw new GradleException("projectFiles only supports existing files: " + file);
        }
        files.add(file);
      }
    }
    return files.stream().sorted(Comparator.comparing(File::getName)).collect(Collectors.toList());
  }

  private void addFiles(
      SpdxPackage pkg, List<File> files, Function<File, String> toDownloadLocation)
      throws InvalidSPDXAnalysisException, IOException {
    if (files.isEmpty()) {
      return;
    }
    List<SpdxFile> spdxFiles = new ArrayList<>();
    for (File file : files) {
      spdxFiles.add(createFile(file, toDownloadLocation.apply(file)));
    }
    addRelationship(
        pkg,
        RelationshipType.HAS_DISTRIBUTION_ARTIFACT,
        spdxFiles,
        RelationshipCompleteness.COMPLETE);
  }

  private SpdxFile createFile(File dependencyFile, @Nullable String downloadLocation)
      throws InvalidSPDXAnalysisException, IOException {
    String filename = dependencyFile.getName();
    var builder =
        doc.createSpdxFile(nextId())
            .setName(filename)
            .addAllAdditionalPurpose(getBsiProperties(dependencyFile))
            .setComment(BSI_PROPERTIES_COMMENT);

    String sha256 =
        com.google.common.io.Files.asByteSource(dependencyFile).hash(Hashing.sha256()).toString();
    String sha512 =
        com.google.common.io.Files.asByteSource(dependencyFile).hash(Hashing.sha512()).toString();
    builder
        .addVerifiedUsing(
            doc.createHash(modelStore.getNextId(IdType.Anonymous))
                .setAlgorithm(HashAlgorithm.SHA256)
                .setHashValue(sha256)
                .build())
        .addVerifiedUsing(
            doc.createHash(modelStore.getNextId(IdType.Anonymous))
                .setAlgorithm(HashAlgorithm.SHA512)
                .setHashValue(sha512)
                .build());

    if (downloadLocation != null && !"NOASSERTION".equals(downloadLocation)) {
      builder.addExternalRef(
          doc.createExternalRef(modelStore.getNextId(IdType.Anonymous))
              .setExternalRefType(ExternalRefType.BINARY_ARTIFACT)
              .addLocator(downloadLocation)
              .build());
    }
    return builder.build();
  }

  // values of the executable, archive and structured properties of BSI TR-03183-2
  static List<SoftwarePurpose> getBsiProperties(File file) throws IOException {
    String name = file.getName().toLowerCase(Locale.ROOT);
    if (name.endsWith(".tar.gz") || name.endsWith(".tar.xz") || name.endsWith(".tar.bz2")) {
      return List.of(SoftwarePurpose.ARCHIVE, SoftwarePurpose.CONTAINER);
    }
    switch (SpdxDocumentBuilder.getExtension(name)) {
      case "jar":
      case "war":
      case "ear":
      case "aar":
      case "jmod":
        return List.of(
            SoftwarePurpose.EXECUTABLE, SoftwarePurpose.ARCHIVE, SoftwarePurpose.CONTAINER);
      case "zip":
      case "tar":
      case "tgz":
      case "7z":
      case "rpm":
      case "deb":
      case "iso":
        return List.of(SoftwarePurpose.ARCHIVE, SoftwarePurpose.CONTAINER);
      case "so":
      case "dll":
      case "dylib":
      case "exe":
        return List.of(SoftwarePurpose.EXECUTABLE, SoftwarePurpose.FIRMWARE);
      default:
        return isZip(file)
            ? List.of(SoftwarePurpose.ARCHIVE, SoftwarePurpose.CONTAINER)
            : List.of(SoftwarePurpose.FIRMWARE);
    }
  }

  private static boolean isZip(File file) throws IOException {
    try (var input = new FileInputStream(file)) {
      return Arrays.equals(input.readNBytes(ZIP_HEADER.length), ZIP_HEADER);
    }
  }

  private ExternalRef createVcsRef(String locator) throws InvalidSPDXAnalysisException {
    return doc.createExternalRef(modelStore.getNextId(IdType.Anonymous))
        .setExternalRefType(ExternalRefType.VCS)
        .addLocator(locator)
        .build();
  }

  private Optional<Agent> parseAgent(Optional<String> agent, Optional<String> url)
      throws InvalidSPDXAnalysisException {
    return agent.isPresent() ? agents.parseAgent(agent.get(), url) : Optional.empty();
  }

  private void warnMissingContact(String property, String urlProperty) {
    logger.warn(
        "spdx 3 sboms should set "
            + property
            + " with an email or a url ("
            + urlProperty
            + "), as required by BSI TR-03183-2");
  }

  private ExternalIdentifier createExternalIdentifier(ExternalIdentifierType type, String value)
      throws InvalidSPDXAnalysisException {
    return creationInfo
        .createExternalIdentifier(modelStore.getNextId(IdType.Anonymous))
        .setExternalIdentifierType(type)
        .setIdentifier(value)
        .build();
  }

  ProjectInfo getResolvedProjectInfo(String projectPath) {
    if (projectPath.equals(thisProject.getPath())) {
      return thisProject;
    }
    return allProjectInfo.get(projectPath);
  }

  private String nextId() {
    try {
      return idPrefix + modelStore.getNextId(IdType.SpdxId);
    } catch (InvalidSPDXAnalysisException e) {
      throw new RuntimeException(e);
    }
  }

  private static String toolName() {
    String version = SpdxV3DocumentBuilder.class.getPackage().getImplementationVersion();
    return version != null ? "spdx-gradle-plugin-" + version : "spdx-gradle-plugin";
  }
}
