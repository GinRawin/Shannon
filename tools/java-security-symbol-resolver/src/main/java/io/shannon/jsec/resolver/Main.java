// Copyright (C) 2026 Keygraph, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package io.shannon.jsec.resolver;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.javaparser.JavaParser;
import com.github.javaparser.ParserConfiguration;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.expr.Expression;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.ObjectCreationExpr;
import com.github.javaparser.resolution.declarations.ResolvedConstructorDeclaration;
import com.github.javaparser.resolution.declarations.ResolvedMethodDeclaration;
import com.github.javaparser.resolution.declarations.ResolvedParameterDeclaration;
import com.github.javaparser.resolution.declarations.ResolvedReferenceTypeDeclaration;
import com.github.javaparser.resolution.types.ResolvedType;
import com.github.javaparser.symbolsolver.JavaSymbolSolver;
import com.github.javaparser.symbolsolver.resolution.typesolvers.CombinedTypeSolver;
import com.github.javaparser.symbolsolver.resolution.typesolvers.JarTypeSolver;
import com.github.javaparser.symbolsolver.resolution.typesolvers.JavaParserTypeSolver;
import com.github.javaparser.symbolsolver.resolution.typesolvers.ReflectionTypeSolver;
import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.File;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Entry point of the Shannon Java security symbol resolver (spec §4, §5).
 *
 * <p>The process is a single, offline, read-only batch: it reads one JSON request from stdin, parses
 * every requested source file with JavaParser + Symbol Solver against the JDK, the project's own
 * source roots and any offline dependency JARs, and writes one JSON site record per requested call
 * site plus a final summary line to stdout. It never compiles, builds, executes or downloads target
 * code, and it never prints stack traces or absolute dependency paths to the host.
 */
public final class Main {

  public static final String RESOLVER_VERSION = "1.0.0";

  /** Wire protocol version understood by this build (spec §5.2). */
  private static final int PROTOCOL_VERSION = 1;

  private Main() {}

  public static void main(String[] args) {
    ObjectMapper mapper = Json.mapper();
    Protocol.Request request;
    try {
      String raw = readAll(System.in);
      if (raw.isBlank()) {
        System.err.println("resolver: empty request");
        System.exit(2);
        return;
      }
      request = mapper.readValue(raw, Protocol.Request.class);
    } catch (IOException e) {
      // A malformed request is a host bug, not a target property; surface it as a protocol failure.
      System.err.println("resolver: malformed request json");
      System.exit(2);
      return;
    } catch (RuntimeException e) {
      System.err.println("resolver: unusable request");
      System.exit(2);
      return;
    }

    if (request.protocolVersion != PROTOCOL_VERSION) {
      System.err.println("resolver: unsupported protocol_version " + request.protocolVersion);
      System.exit(2);
      return;
    }

    List<String> warnings = new ArrayList<>();
    CombinedTypeSolver solver = buildTypeSolver(request, warnings);
    ParserConfiguration configuration = new ParserConfiguration()
        .setLanguageLevel(ParserConfiguration.LanguageLevel.BLEEDING_EDGE)
        .setSymbolResolver(new JavaSymbolSolver(solver));
    JavaParser parser = new JavaParser(configuration);

    Path sourceRoot = safeRoot(request.sourceRoot);
    Counters counters = new Counters();
    for (String warning : warnings) {
      System.err.println("resolver: " + warning);
    }

    try (BufferedWriter out =
        new BufferedWriter(new OutputStreamWriter(System.out, StandardCharsets.UTF_8))) {
      for (Protocol.FileRequest file : request.files) {
        processFile(parser, mapper, out, sourceRoot, file, counters);
      }
      Protocol.SummaryRecord summary = new Protocol.SummaryRecord();
      summary.requested = counters.requested;
      summary.emitted = counters.emitted;
      summary.resolved = counters.resolved;
      summary.partial = counters.partial;
      summary.unresolved = counters.unresolved;
      summary.resolverVersion = RESOLVER_VERSION;
      out.write(mapper.writeValueAsString(summary));
      out.write('\n');
      out.flush();
    } catch (IOException e) {
      System.err.println("resolver: failed to write protocol output");
      System.exit(3);
    }
  }

  // --- Type solver --------------------------------------------------------------------------

  private static CombinedTypeSolver buildTypeSolver(Protocol.Request request, List<String> warnings) {
    CombinedTypeSolver solver = new CombinedTypeSolver();
    // Project sources first: the target's own declarations win over any dependency or JDK shadow.
    for (String root : sourceRoots(request)) {
      File dir = new File(root);
      if (!dir.isDirectory()) {
        continue;
      }
      try {
        solver.add(new JavaParserTypeSolver(dir));
      } catch (RuntimeException e) {
        warnings.add("skipped unusable source root");
      }
    }
    for (String jar : request.jars) {
      if (jar == null || jar.isBlank()) {
        continue;
      }
      File file = new File(jar);
      if (!file.isFile()) {
        warnings.add("missing dependency jar");
        continue;
      }
      try {
        solver.add(new JarTypeSolver(file.getPath()));
      } catch (IOException | RuntimeException e) {
        warnings.add("unreadable dependency jar");
      }
    }
    // Reflection is the JDK fallback; it can only resolve java.*/javax.*/jdk.* and the like.
    solver.add(new ReflectionTypeSolver());
    return solver;
  }

  private static List<String> sourceRoots(Protocol.Request request) {
    List<String> roots = new ArrayList<>();
    if (request.sourceRoots != null) {
      for (String root : request.sourceRoots) {
        if (root != null && !root.isBlank()) {
          roots.add(root);
        }
      }
    }
    if (roots.isEmpty() && request.sourceRoot != null && !request.sourceRoot.isBlank()) {
      roots.add(request.sourceRoot);
    }
    return roots;
  }

  // --- Per-file processing ------------------------------------------------------------------

  private static void processFile(
      JavaParser parser,
      ObjectMapper mapper,
      BufferedWriter out,
      Path sourceRoot,
      Protocol.FileRequest file,
      Counters counters)
      throws IOException {
    List<Protocol.SiteRequest> sites = file.sites == null ? List.of() : file.sites;
    if (sites.isEmpty()) {
      return;
    }

    Path target = resolveTarget(sourceRoot, file.file);
    byte[] bytes = target == null || !Files.isRegularFile(target) ? null : readBytes(target);
    if (bytes == null) {
      emitAll(out, mapper, file, sites, "unresolved", Reasons.PARSE_ERROR, counters);
      return;
    }
    if (!sha256Hex(bytes).equalsIgnoreCase(file.sha256 == null ? "" : file.sha256)) {
      // The file changed between Tree-sitter indexing and resolution: reject all of its evidence.
      emitAll(out, mapper, file, sites, "unresolved", Reasons.FILE_CHANGED, counters);
      return;
    }

    String content = new String(bytes, StandardCharsets.UTF_8);
    CompilationUnit unit;
    try {
      Optional<CompilationUnit> parsed = parser.parse(content).getResult();
      unit = parsed.orElse(null);
    } catch (RuntimeException e) {
      unit = null;
    }
    if (unit == null) {
      emitAll(out, mapper, file, sites, "unresolved", Reasons.PARSE_ERROR, counters);
      return;
    }

    SourceMap sourceMap = new SourceMap(unit, content);
    for (Protocol.SiteRequest site : sites) {
      Protocol.SiteRecord record = new Protocol.SiteRecord();
      record.siteId = site.siteId;
      record.file = file.file;
      record.fileSha256 = file.sha256;
      SourceMap.Candidate candidate = sourceMap.locate(site);
      if (candidate == null) {
        record.status = "unresolved";
        record.reasonCodes.add(Reasons.POSITION_UNMATCHED);
      } else if (candidate.isCall()) {
        resolveCall(candidate.call, record);
      } else {
        resolveConstructor(candidate.ctor, record);
      }
      writeRecord(out, mapper, record, counters);
    }
  }

  private static void resolveCall(MethodCallExpr call, Protocol.SiteRecord record) {
    ResolvedMethodDeclaration declaration;
    try {
      declaration = call.resolve();
    } catch (RuntimeException e) {
      record.status = "unresolved";
      record.reasonCodes.add(Reasons.UNRESOLVED_SYMBOL);
      return;
    }

    record.methodName = declaration.getName();
    ResolvedReferenceTypeDeclaration declaring = declaration.declaringType();
    String declaringName = resolveQualifiedName(declaring);
    if (declaringName != null) {
      record.declaringType = declaringName;
    }

    boolean paramsComplete = true;
    List<String> parameterTypes = new ArrayList<>();
    int count = declaration.getNumberOfParams();
    for (int i = 0; i < count; i++) {
      ResolvedParameterDeclaration parameter = declaration.getParam(i);
      String type = parameter == null ? null : TypeNames.describe(parameter.getType());
      if (type == null) {
        paramsComplete = false;
      }
      parameterTypes.add(type);
    }
    record.parameterTypes = parameterTypes;
    try {
      record.varargs = declaration.hasVariadicParameter();
    } catch (RuntimeException ignored) {
      record.varargs = null;
    }
    record.returnType = TypeNames.describe(declaration.getReturnType());

    Ancestry declaringAncestry = Ancestry.of(declaring);
    record.declaringAncestors = declaringAncestry.names;
    record.declaringHierarchyComplete = declaringAncestry.complete;

    ResolvedReferenceTypeDeclaration receiverDeclaration = null;
    String receiverType = null;
    Optional<Expression> scope = call.getScope();
    if (scope.isPresent()) {
      try {
        ResolvedType resolvedScope = scope.get().calculateResolvedType();
        receiverType = TypeNames.describe(resolvedScope);
        if (resolvedScope != null && resolvedScope.isReferenceType()) {
          receiverDeclaration = resolvedScope.asReferenceType().getTypeDeclaration().orElse(null);
        }
      } catch (RuntimeException e) {
        receiverType = null;
      }
    } else {
      receiverType = declaringName;
      receiverDeclaration = declaring;
    }
    if (receiverType != null) {
      record.receiverType = receiverType;
    }

    Ancestry receiverAncestry =
        receiverDeclaration == null ? Ancestry.of(null) : Ancestry.of(receiverDeclaration);
    if (receiverDeclaration == declaring) {
      receiverAncestry = declaringAncestry;
    }
    record.receiverAncestors = receiverAncestry.names;
    record.receiverHierarchyComplete = receiverAncestry.complete;

    boolean complete = declaringName != null && paramsComplete;
    record.status = complete ? "resolved" : "partial";
    if (!complete) {
      record.reasonCodes.add(Reasons.UNRESOLVED_SYMBOL);
    }
    if (!declaringAncestry.complete || !receiverAncestry.complete) {
      record.reasonCodes.add(Reasons.HIERARCHY_INCOMPLETE);
    }
  }

  private static void resolveConstructor(ObjectCreationExpr call, Protocol.SiteRecord record) {
    ResolvedConstructorDeclaration declaration;
    try {
      declaration = call.resolve();
    } catch (RuntimeException e) {
      record.status = "unresolved";
      record.reasonCodes.add(Reasons.UNRESOLVED_SYMBOL);
      return;
    }

    record.methodName = declaration.getName();
    ResolvedReferenceTypeDeclaration declaring = declaration.declaringType();
    String declaringName = resolveQualifiedName(declaring);
    if (declaringName != null) {
      record.declaringType = declaringName;
      // A constructor has no receiver: the instantiated type is both declared and constructed.
      record.receiverType = declaringName;
      record.returnType = declaringName;
    }

    boolean paramsComplete = true;
    List<String> parameterTypes = new ArrayList<>();
    int count = declaration.getNumberOfParams();
    for (int i = 0; i < count; i++) {
      ResolvedParameterDeclaration parameter = declaration.getParam(i);
      String type = parameter == null ? null : TypeNames.describe(parameter.getType());
      if (type == null) {
        paramsComplete = false;
      }
      parameterTypes.add(type);
    }
    record.parameterTypes = parameterTypes;
    try {
      record.varargs = declaration.hasVariadicParameter();
    } catch (RuntimeException ignored) {
      record.varargs = null;
    }

    // Constructors never inherit: only the instantiated type itself is reported (spec §5.3).
    Ancestry ancestry = Ancestry.of(declaring);
    record.declaringAncestors = ancestry.names;
    record.receiverAncestors = ancestry.names;
    record.declaringHierarchyComplete = ancestry.complete;
    record.receiverHierarchyComplete = ancestry.complete;

    boolean complete = declaringName != null && paramsComplete;
    record.status = complete ? "resolved" : "partial";
    if (!complete) {
      record.reasonCodes.add(Reasons.UNRESOLVED_SYMBOL);
    }
    if (!ancestry.complete) {
      record.reasonCodes.add(Reasons.HIERARCHY_INCOMPLETE);
    }
  }

  private static String resolveQualifiedName(ResolvedReferenceTypeDeclaration declaration) {
    if (declaration == null) {
      return null;
    }
    try {
      return declaration.getQualifiedName();
    } catch (RuntimeException e) {
      return null;
    }
  }

  // --- Output helpers -----------------------------------------------------------------------

  private static void emitAll(
      BufferedWriter out,
      ObjectMapper mapper,
      Protocol.FileRequest file,
      List<Protocol.SiteRequest> sites,
      String status,
      String reason,
      Counters counters)
      throws IOException {
    for (Protocol.SiteRequest site : sites) {
      Protocol.SiteRecord record = new Protocol.SiteRecord();
      record.siteId = site.siteId;
      record.file = file.file;
      record.fileSha256 = file.sha256;
      record.status = status;
      record.reasonCodes.add(reason);
      writeRecord(out, mapper, record, counters);
    }
  }

  private static void writeRecord(
      BufferedWriter out, ObjectMapper mapper, Protocol.SiteRecord record, Counters counters)
      throws IOException {
    counters.requested += 1;
    counters.emitted += 1;
    switch (record.status) {
      case "resolved" -> counters.resolved += 1;
      case "partial" -> counters.partial += 1;
      default -> counters.unresolved += 1;
    }
    out.write(mapper.writeValueAsString(record));
    out.write('\n');
  }

  // --- Path / hash helpers ------------------------------------------------------------------

  private static Path safeRoot(String sourceRoot) {
    if (sourceRoot == null || sourceRoot.isBlank()) {
      return Paths.get(".").toAbsolutePath().normalize();
    }
    return Paths.get(sourceRoot).toAbsolutePath().normalize();
  }

  /** Resolve a request-relative file inside the source root, rejecting any escape. */
  private static Path resolveTarget(Path root, String relative) {
    if (relative == null || relative.isBlank()) {
      return null;
    }
    Path candidate = root.resolve(relative).normalize();
    return candidate.startsWith(root) ? candidate : null;
  }

  private static byte[] readBytes(Path path) {
    try {
      return Files.readAllBytes(path);
    } catch (IOException | RuntimeException e) {
      return null;
    }
  }

  private static String sha256Hex(byte[] bytes) {
    try {
      MessageDigest digest = MessageDigest.getInstance("SHA-256");
      byte[] hash = digest.digest(bytes);
      StringBuilder builder = new StringBuilder(hash.length * 2);
      for (byte value : hash) {
        builder.append(Character.forDigit((value >> 4) & 0xF, 16));
        builder.append(Character.forDigit(value & 0xF, 16));
      }
      return builder.toString();
    } catch (RuntimeException e) {
      return "";
    } catch (java.security.NoSuchAlgorithmException e) {
      return "";
    }
  }

  private static String readAll(java.io.InputStream in) throws IOException {
    StringBuilder builder = new StringBuilder();
    BufferedReader reader =
        new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
    char[] buffer = new char[8192];
    int read;
    while ((read = reader.read(buffer)) >= 0) {
      builder.append(buffer, 0, read);
    }
    return builder.toString();
  }

  /** Mutable site counters mirrored into the closing summary line. */
  private static final class Counters {
    int requested;
    int emitted;
    int resolved;
    int partial;
    int unresolved;
  }
}
