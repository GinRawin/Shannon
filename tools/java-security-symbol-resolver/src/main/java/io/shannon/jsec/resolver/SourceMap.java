// Copyright (C) 2026 Keygraph, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package io.shannon.jsec.resolver;

import com.github.javaparser.Position;
import com.github.javaparser.Range;
import com.github.javaparser.ast.CompilationUnit;
import com.github.javaparser.ast.expr.MethodCallExpr;
import com.github.javaparser.ast.expr.ObjectCreationExpr;
import java.util.ArrayList;
import java.util.List;

/**
 * Maps JavaParser {@link Range} positions to UTF-8 byte offsets over the same unmodified source text
 * Tree-sitter indexed, and indexes every candidate call/constructor node.
 *
 * <p>Tree-sitter offsets are UTF-8 bytes; JavaParser columns are 1-based UTF-16 code-unit positions
 * within a line. Both sides convert from the same decoded text, so the mapping is exact for BMP and
 * astral characters, CRLF and tabs alike.
 */
public final class SourceMap {

  /** One candidate call or constructor node with its byte offsets. */
  public static final class Candidate {
    public final String kind;
    public final String name;
    public final long nameStart;
    public final long nameEnd;
    public final long nodeStart;
    public final long nodeEnd;
    public final MethodCallExpr call;
    public final ObjectCreationExpr ctor;

    Candidate(
        String kind,
        String name,
        long nameStart,
        long nameEnd,
        long nodeStart,
        long nodeEnd,
        MethodCallExpr call,
        ObjectCreationExpr ctor) {
      this.kind = kind;
      this.name = name;
      this.nameStart = nameStart;
      this.nameEnd = nameEnd;
      this.nodeStart = nodeStart;
      this.nodeEnd = nodeEnd;
      this.call = call;
      this.ctor = ctor;
    }

    public boolean isCall() {
      return call != null;
    }
  }

  private final int[] charToByte;
  private final int[] lineStarts;
  private final List<Candidate> candidates = new ArrayList<>();

  public SourceMap(CompilationUnit unit, String content) {
    this.charToByte = charToBytePrefix(content);
    this.lineStarts = lineStarts(content);
    for (MethodCallExpr call : unit.findAll(MethodCallExpr.class)) {
      Range nodeRange = call.getRange().orElse(null);
      Range nameRange = call.getName().getRange().orElse(null);
      if (nodeRange == null || nameRange == null) {
        continue;
      }
      candidates.add(
          new Candidate(
              "call",
              call.getNameAsString(),
              startByte(nameRange),
              endByteExclusive(nameRange),
              startByte(nodeRange),
              endByteExclusive(nodeRange),
              call,
              null));
    }
    for (ObjectCreationExpr ctor : unit.findAll(ObjectCreationExpr.class)) {
      Range nodeRange = ctor.getRange().orElse(null);
      Range nameRange = ctor.getType().getRange().orElse(null);
      if (nodeRange == null || nameRange == null || ctor.getType().getName() == null) {
        continue;
      }
      candidates.add(
          new Candidate(
              "constructor",
              ctor.getType().getNameAsString(),
              startByte(nameRange),
              endByteExclusive(nameRange),
              startByte(nodeRange),
              endByteExclusive(nodeRange),
              null,
              ctor));
    }
  }

  /**
   * Resolve one requested site to a unique node (spec §5.2). The node byte range is the strongest
   * key; the name range corroborates it. A site matches only when exactly one candidate agrees, so a
   * shared line/column can never be mis-associated.
   */
  public Candidate locate(Protocol.SiteRequest site) {
    String kind = site.kind == null ? "call" : site.kind;
    Candidate byNode = unique(matchesByNode(kind, site));
    if (byNode != null) {
      return byNode;
    }
    return unique(matchesByName(kind, site));
  }

  private List<Candidate> matchesByNode(String kind, Protocol.SiteRequest site) {
    List<Candidate> hits = new ArrayList<>(1);
    for (Candidate candidate : candidates) {
      if (candidate.kind.equals(kind)
          && candidate.nodeStart == site.nodeStartByte
          && candidate.nodeEnd == site.nodeEndByte
          && candidate.name.equals(site.name)) {
        hits.add(candidate);
      }
    }
    return hits;
  }

  private List<Candidate> matchesByName(String kind, Protocol.SiteRequest site) {
    List<Candidate> hits = new ArrayList<>(1);
    for (Candidate candidate : candidates) {
      if (candidate.kind.equals(kind)
          && candidate.nameStart == site.nameStartByte
          && candidate.nameEnd == site.nameEndByte
          && candidate.name.equals(site.name)) {
        hits.add(candidate);
      }
    }
    return hits;
  }

  private static Candidate unique(List<Candidate> hits) {
    return hits.size() == 1 ? hits.get(0) : null;
  }

  private long startByte(Range range) {
    return charIndexToByte(offsetOf(range.begin));
  }

  /** JavaParser ranges are inclusive on both ends; the wire format is end-exclusive. */
  private long endByteExclusive(Range range) {
    return charIndexToByte(offsetOf(range.end) + 1);
  }

  private int offsetOf(Position position) {
    if (position == null) {
      return 0;
    }
    int lineIndex = Math.max(0, Math.min(position.line - 1, lineStarts.length - 1));
    int column = Math.max(1, position.column) - 1;
    long raw = (long) lineStarts[lineIndex] + column;
    return (int) Math.max(0, Math.min(raw, charToByte.length - 1));
  }

  private long charIndexToByte(int charIndex) {
    int clamped = Math.max(0, Math.min(charIndex, charToByte.length - 1));
    return charToByte[clamped];
  }

  private static int[] lineStarts(String content) {
    List<Integer> starts = new ArrayList<>();
    starts.add(0);
    for (int i = 0; i < content.length(); i++) {
      if (content.charAt(i) == '\n') {
        starts.add(i + 1);
      }
    }
    int[] result = new int[starts.size()];
    for (int i = 0; i < starts.size(); i++) {
      result[i] = starts.get(i);
    }
    return result;
  }

  /** {@code prefix[i]} is the UTF-8 byte length of {@code content[0..i)}. */
  private static int[] charToBytePrefix(String content) {
    int[] prefix = new int[content.length() + 1];
    int index = 0;
    int bytes = 0;
    while (index < content.length()) {
      int codePoint = content.codePointAt(index);
      int width = Character.charCount(codePoint);
      for (int i = 0; i < width && index + i < content.length(); i++) {
        prefix[index + i] = bytes;
      }
      bytes += utf8Length(codePoint);
      index += width;
    }
    prefix[content.length()] = bytes;
    return prefix;
  }

  private static int utf8Length(int codePoint) {
    if (codePoint <= 0x7F) {
      return 1;
    }
    if (codePoint <= 0x7FF) {
      return 2;
    }
    if (codePoint <= 0xFFFF) {
      return 3;
    }
    return 4;
  }
}
