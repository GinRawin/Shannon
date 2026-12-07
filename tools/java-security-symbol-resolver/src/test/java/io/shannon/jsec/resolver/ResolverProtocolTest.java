// Copyright (C) 2026 Keygraph, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package io.shannon.jsec.resolver;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.List;
import javax.tools.JavaCompiler;
import javax.tools.ToolProvider;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * End-to-end protocol tests: build a real request, run {@link Main} against a temporary source root
 * (plus a compiled fixture JAR), and assert the resolved receiver/declaring types, signatures,
 * varargs, ancestors and degradation reasons. The only code parsed here is these harmless fixtures.
 */
class ResolverProtocolTest {

  private static Path root;
  private static Path fixtureJar;

  @BeforeAll
  static void setUp(@TempDir Path tempDir) throws Exception {
    root = tempDir;
    write("app/Base.java", "package app;\npublic class Base { public String ping() { return \"\"; } }\n");
    write("app/Sub.java", "package app;\npublic class Sub extends Base { }\n");
    write(
        "app/Widget.java",
        "package app;\npublic class Widget { public Widget(String name) {} public String label() { return \"\"; } }\n");
    write(
        "app/Use.java",
        "package app;\nimport java.util.List;\n"
            + "public class Use {\n"
            + "  void run(List<String> xs, Sub sub) {\n"
            + "    xs.stream().count();\n"
            + "    sub.ping();\n"
            + "    new Widget(\"a\").label();\n"
            + "    String.format(\"%s\", xs);\n"
            + "  }\n"
            + "}\n");
    fixtureJar = buildFixtureJar();
    write(
        "app/UseJar.java",
        "package app;\nimport ext.Client;\npublic class UseJar { void go(Client c) { c.name(); } }\n");
    write(
        "app/UseMissing.java",
        "package app;\npublic class UseMissing { com.example.Absent a; void go() { a.ping(); } }\n");
  }

  @Test
  void resolvesJdkChainReceiverAndDeclaringType() throws Exception {
    Protocol.SiteRecord stream = byMethod(run(), "count");
    assertEquals("resolved", stream.status);
    assertTrue(stream.receiverType.startsWith("java.util.stream.Stream"), "receiver is the Stream chain result");
    assertTrue(stream.declaringType.startsWith("java.util.stream.Stream"), "declaring type is Stream");
  }

  @Test
  void resolvesInheritedMethodWithReceiverAncestors() throws Exception {
    Protocol.SiteRecord ping = byMethod(run(), "ping", "app/Use.java");
    assertEquals("resolved", ping.status);
    assertEquals("app.Sub", ping.receiverType);
    assertEquals("app.Base", ping.declaringType);
    assertTrue(ping.receiverAncestors.contains("app.Base"), "receiver ancestry carries the superclass");
    assertEquals(Boolean.TRUE, ping.receiverHierarchyComplete);
    assertEquals(Boolean.TRUE, ping.declaringHierarchyComplete);
  }

  @Test
  void resolvesConstructorAndChainedReceiver() throws Exception {
    List<Protocol.SiteRecord> records = run();
    Protocol.SiteRecord ctor = records.stream()
        .filter((record) -> "Widget".equals(record.methodName) && "app.Widget".equals(record.declaringType))
        .findFirst()
        .orElseThrow();
    // The wire protocol discriminates site/summary in `kind`; a constructor is identified by its
    // declaring type, which is the instantiated type (constructors never inherit).
    assertEquals("resolved", ctor.status);
    assertEquals("app.Widget", ctor.receiverType);
    assertEquals(List.of("java.lang.String"), ctor.parameterTypes);

    Protocol.SiteRecord label = byMethod(records, "label");
    assertEquals("app.Widget", label.receiverType);
    assertEquals("app.Widget", label.declaringType);
  }

  @Test
  void resolvesVarargsSignature() throws Exception {
    Protocol.SiteRecord format = byMethod(run(), "format");
    assertEquals("resolved", format.status);
    assertEquals("java.lang.String", format.declaringType);
    assertEquals(Boolean.TRUE, format.varargs);
    assertEquals(List.of("java.lang.String", "java.lang.Object[]"), format.parameterTypes);
    assertEquals("java.lang.String", format.returnType);
  }

  @Test
  void resolvesReceiverFromOfflineJar() throws Exception {
    Protocol.SiteRecord name = byMethod(run(), "name");
    assertEquals("resolved", name.status);
    assertEquals("ext.Client", name.receiverType);
    assertEquals("ext.Client", name.declaringType);
  }

  @Test
  void missingDependencyDegradesToUnresolved() throws Exception {
    Protocol.SiteRecord ping = run().stream()
        .filter((record) -> record.file != null && record.file.contains("app/UseMissing.java"))
        .findFirst()
        .orElseThrow();
    assertEquals("unresolved", ping.status);
    assertTrue(ping.reasonCodes.contains(Reasons.UNRESOLVED_SYMBOL));
    assertNull(ping.receiverType);
  }

  @Test
  void summaryCountsEveryRequestedSite() throws Exception {
    Protocol.SummaryRecord summary = null;
    int sites = 0;
    for (String line : runRaw().split("\n")) {
      if (line.isBlank()) {
        continue;
      }
      if (line.contains("\"kind\":\"summary\"")) {
        summary = Json.mapper().readValue(line, Protocol.SummaryRecord.class);
      } else if (line.contains("\"kind\":\"site\"")) {
        sites += 1;
      }
    }
    assertNotNull(summary, "a summary line is always present");
    assertEquals(sites, summary.requested);
    assertEquals(sites, summary.emitted);
    assertEquals(summary.requested, summary.resolved + summary.partial + summary.unresolved);
    assertEquals(Main.RESOLVER_VERSION, summary.resolverVersion);
  }

  // --- Request / run helpers ----------------------------------------------------------------

  private static String runRaw() throws Exception {
    String json = Json.mapper().writeValueAsString(buildRequest());
    InputStream previousIn = System.in;
    PrintStream previousOut = System.out;
    ByteArrayOutputStream buffer = new ByteArrayOutputStream();
    try {
      System.setIn(new ByteArrayInputStream(json.getBytes(StandardCharsets.UTF_8)));
      System.setOut(new PrintStream(buffer, true, StandardCharsets.UTF_8));
      Main.main(new String[0]);
    } finally {
      System.setIn(previousIn);
      System.setOut(previousOut);
    }
    return buffer.toString(StandardCharsets.UTF_8);
  }

  private static List<Protocol.SiteRecord> run() throws Exception {
    List<Protocol.SiteRecord> records = new ArrayList<>();
    for (String line : runRaw().split("\n")) {
      if (line.contains("\"kind\":\"site\"")) {
        records.add(Json.mapper().readValue(line, Protocol.SiteRecord.class));
      }
    }
    return records;
  }

  private static Protocol.SiteRecord byMethod(List<Protocol.SiteRecord> records, String method) {
    for (Protocol.SiteRecord record : records) {
      if (method.equals(record.methodName)) {
        return record;
      }
    }
    throw new AssertionError("no record for method " + method + " in " + records);
  }

  private static Protocol.SiteRecord byMethod(
      List<Protocol.SiteRecord> records, String method, String fileFragment) {
    for (Protocol.SiteRecord record : records) {
      if (method.equals(record.methodName) && record.file != null && record.file.contains(fileFragment)) {
        return record;
      }
    }
    throw new AssertionError("no record for " + method + " in " + fileFragment);
  }

  private static Protocol.Request buildRequest() throws Exception {
    Protocol.Request request = new Protocol.Request();
    request.protocolVersion = 1;
    request.sourceRoot = root.toAbsolutePath().toString();
    request.sourceRoots = List.of(root.toAbsolutePath().toString());
    request.jars = List.of(fixtureJar.toAbsolutePath().toString());
    request.files = List.of(
        file(
            "app/Use.java",
            call("app/Use.java", "count"),
            call("app/Use.java", "ping"),
            ctor("app/Use.java", "Widget"),
            call("app/Use.java", "label"),
            call("app/Use.java", "format")),
        file("app/UseJar.java", call("app/UseJar.java", "name")),
        file("app/UseMissing.java", call("app/UseMissing.java", "ping")));
    return request;
  }

  private static Protocol.FileRequest file(String relPath, Protocol.SiteRequest... sites) throws Exception {
    Protocol.FileRequest file = new Protocol.FileRequest();
    file.file = relPath;
    file.sha256 = sha256(readUtf8(relPath).getBytes(StandardCharsets.UTF_8));
    file.sites = List.of(sites);
    return file;
  }

  private static Protocol.SiteRequest call(String relPath, String name) throws Exception {
    return siteFor(relPath, "call", name, name + "(");
  }

  private static Protocol.SiteRequest ctor(String relPath, String typeName) throws Exception {
    return siteFor(relPath, "constructor", typeName, "new " + typeName);
  }

  private static Protocol.SiteRequest siteFor(String relPath, String kind, String name, String anchor)
      throws Exception {
    String content = readUtf8(relPath);
    int anchorChar = content.indexOf(anchor);
    if (anchorChar < 0) {
      throw new AssertionError("fixture " + relPath + " lacks anchor " + anchor);
    }
    int nameChar = content.indexOf(name, anchorChar);
    int nodeEndChar = content.indexOf(")", anchorChar);
    nodeEndChar = nodeEndChar < 0 ? anchorChar + anchor.length() : nodeEndChar + 1;
    long nodeStart = bytesUpTo(content, anchorChar);
    long nodeEnd = bytesUpTo(content, nodeEndChar);
    long nameStart = bytesUpTo(content, nameChar);
    long nameEnd = bytesUpTo(content, nameChar + name.length());

    Protocol.SiteRequest site = new Protocol.SiteRequest();
    site.kind = kind;
    site.name = name;
    site.nameStartByte = nameStart;
    site.nameEndByte = nameEnd;
    site.nodeStartByte = nodeStart;
    site.nodeEndByte = nodeEnd;
    site.siteId = sha256(
        (relPath + "\u0000" + nodeStart + "\u0000" + nodeEnd + "\u0000" + kind + "\u0000" + name)
            .getBytes(StandardCharsets.UTF_8));
    return site;
  }

  private static String readUtf8(String relPath) throws Exception {
    return Files.readString(root.resolve(relPath), StandardCharsets.UTF_8);
  }

  private static long bytesUpTo(String content, int characterIndex) {
    return content.substring(0, characterIndex).getBytes(StandardCharsets.UTF_8).length;
  }

  // --- Fixture helpers ----------------------------------------------------------------------

  private static void write(String relative, String content) throws Exception {
    Path path = root.resolve(relative);
    Files.createDirectories(path.getParent());
    Files.writeString(path, content, StandardCharsets.UTF_8);
  }

  private static Path buildFixtureJar() throws Exception {
    Path build = Files.createDirectories(root.resolve("_build"));
    Path src = build.resolve("ext/Client.java");
    Files.createDirectories(src.getParent());
    Files.writeString(src, "package ext;\npublic class Client { public String name() { return \"c\"; } }\n");
    Path classes = Files.createDirectories(build.resolve("classes"));
    JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
    assertNotNull(compiler, "tests must run on a JDK");
    int code = compiler.run(null, null, null, "-d", classes.toString(), src.toString());
    assertEquals(0, code, "fixture jar compiles");
    Path jar = build.resolve("client-fixture.jar");
    try (var out = new java.util.jar.JarOutputStream(Files.newOutputStream(jar))) {
      out.putNextEntry(new java.util.jar.JarEntry("ext/Client.class"));
      Files.copy(classes.resolve("ext/Client.class"), out);
      out.closeEntry();
    }
    return jar;
  }

  private static String sha256(byte[] bytes) throws Exception {
    byte[] hash = MessageDigest.getInstance("SHA-256").digest(bytes);
    StringBuilder builder = new StringBuilder(hash.length * 2);
    for (byte value : hash) {
      builder.append(Character.forDigit((value >> 4) & 0xF, 16));
      builder.append(Character.forDigit(value & 0xF, 16));
    }
    return builder.toString();
  }
}
