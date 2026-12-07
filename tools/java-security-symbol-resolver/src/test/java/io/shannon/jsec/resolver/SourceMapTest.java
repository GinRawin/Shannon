// Copyright (C) 2026 Keygraph, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package io.shannon.jsec.resolver;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.github.javaparser.JavaParser;
import com.github.javaparser.ast.CompilationUnit;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

/** Byte-offset mapping and unique site association for CRLF, tabs, astral characters and Unicode. */
class SourceMapTest {

  private static CompilationUnit parse(String source) {
    return new JavaParser().parse(source).getResult().orElseThrow();
  }

  private static long byteOffset(String source, String needle) {
    int charIndex = source.indexOf(needle);
    return source.substring(0, charIndex).getBytes(StandardCharsets.UTF_8).length;
  }

  private static Protocol.SiteRequest site(
      String kind, String name, long nameStart, long nameEnd, long nodeStart, long nodeEnd) {
    Protocol.SiteRequest request = new Protocol.SiteRequest();
    request.kind = kind;
    request.name = name;
    request.nameStartByte = nameStart;
    request.nameEndByte = nameEnd;
    request.nodeStartByte = nodeStart;
    request.nodeEndByte = nodeEnd;
    return request;
  }

  @Test
  void asciiCallMapsByNodeRange() {
    String source = "class A { void m() { foo(bar); } }\n";
    SourceMap map = new SourceMap(parse(source), source);
    long nameStart = byteOffset(source, "foo");
    long nodeStart = byteOffset(source, "foo(");
    long nodeEnd = byteOffset(source, ")") + 1;
    SourceMap.Candidate candidate =
        map.locate(site("call", "foo", nameStart, nameStart + 3, nodeStart, nodeEnd));
    assertNotNull(candidate);
    assertEquals("call", candidate.kind);
    assertEquals("foo", candidate.name);
  }

  @Test
  void astralAndCjkBeforeCallShiftByteOffsets() {
    // The emoji is 4 UTF-8 bytes and 2 UTF-16 code units; CJK is 3 bytes and 1 unit. A raw
    // character-index guess would be wrong, so this proves the byte mapping.
    String source = "class A { /* 中文🙂 */ void m() { doWork(); } }\n";
    SourceMap map = new SourceMap(parse(source), source);
    long nameStart = byteOffset(source, "doWork");
    long nodeStart = byteOffset(source, "doWork(");
    long nodeEnd = byteOffset(source, ");") + 2;
    SourceMap.Candidate candidate =
        map.locate(site("call", "doWork", nameStart, nameStart + 6, nodeStart, nodeEnd));
    assertNotNull(candidate);
    assertEquals("call", candidate.kind);
  }

  @Test
  void crlfAndTabsPreservePositions() {
    String source = "class A {\r\n\tvoid m() {\r\n\t\twork();\r\n\t}\r\n}\r\n";
    SourceMap map = new SourceMap(parse(source), source);
    long nameStart = byteOffset(source, "work");
    long nodeStart = byteOffset(source, "work(");
    long nodeEnd = byteOffset(source, ");") + 2;
    SourceMap.Candidate candidate =
        map.locate(site("call", "work", nameStart, nameStart + 4, nodeStart, nodeEnd));
    assertNotNull(candidate);
  }

  @Test
  void constructorAndCallNeverMatchEachOther() {
    String source = "class A { void m() { new Widget(); } }\n";
    SourceMap map = new SourceMap(parse(source), source);
    long nameStart = byteOffset(source, "Widget");
    long nodeStart = byteOffset(source, "new Widget()");
    long nodeEnd = nodeStart + "new Widget()".length();
    // Asking for a *call* named Widget must not select the constructor node.
    assertNull(map.locate(site("call", "Widget", nameStart, nameStart + 6, nodeStart, nodeEnd)));
    assertNotNull(map.locate(site("constructor", "Widget", nameStart, nameStart + 6, nodeStart, nodeEnd)));
  }

  @Test
  void unmatchedOffsetsAreRejected() {
    String source = "class A { void m() { foo(); } }\n";
    SourceMap map = new SourceMap(parse(source), source);
    assertNull(map.locate(site("call", "foo", 1, 4, 999, 1200)));
  }
}
