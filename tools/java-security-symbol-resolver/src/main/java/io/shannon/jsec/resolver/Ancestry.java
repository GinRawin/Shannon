// Copyright (C) 2026 Keygraph, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package io.shannon.jsec.resolver;

import com.github.javaparser.resolution.declarations.ResolvedReferenceTypeDeclaration;
import com.github.javaparser.resolution.types.ResolvedReferenceType;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Transitive ancestors of a resolved type, plus whether that list is complete (spec §5.3).
 *
 * <p>Only a fully traversed, every-parent-resolved hierarchy may be marked complete, because the
 * matcher uses an incomplete list as "cannot prove non-inheritance", never as proof of absence.
 */
public final class Ancestry {

  /** Depth guard so a pathological or cyclic hierarchy cannot run away. */
  private static final int MAX_DEPTH = 64;

  public final boolean complete;
  public final List<String> names;

  private Ancestry(boolean complete, List<String> names) {
    this.complete = complete;
    this.names = names;
  }

  public static Ancestry of(ResolvedReferenceTypeDeclaration declaration) {
    if (declaration == null) {
      return new Ancestry(false, List.of());
    }
    List<ResolvedReferenceType> ancestors = null;
    boolean complete = false;
    try {
      ancestors = declaration.getAncestors(false);
      complete = true;
    } catch (RuntimeException strictFailure) {
      try {
        ancestors = declaration.getAncestors(true);
      } catch (RuntimeException tolerantFailure) {
        ancestors = List.of();
      }
      complete = false;
    }
    Set<String> unique = new LinkedHashSet<>();
    if (ancestors != null) {
      for (ResolvedReferenceType ancestor : ancestors) {
        try {
          unique.add(ancestor.getQualifiedName());
        } catch (RuntimeException ignored) {
          complete = false;
        }
      }
    }
    if (unique.size() > MAX_DEPTH) {
      complete = false;
    }
    List<String> sorted = new ArrayList<>(unique);
    sorted.sort(String::compareTo);
    return new Ancestry(complete, sorted);
  }
}
