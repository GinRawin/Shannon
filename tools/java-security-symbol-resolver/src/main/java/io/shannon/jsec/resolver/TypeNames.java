// Copyright (C) 2026 Keygraph, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package io.shannon.jsec.resolver;

import com.github.javaparser.resolution.types.ResolvedArrayType;
import com.github.javaparser.resolution.types.ResolvedType;

/** Type-name projection for the wire format: fully-qualified, generics erased, arrays preserved. */
public final class TypeNames {

  private TypeNames() {}

  /**
   * A fully-qualified type name for one resolved type. Generic arguments are erased (the matcher
   * compares class identity only) while array dimensions are kept, and a type variable is reported as
   * its own name rather than guessed into a concrete type.
   */
  public static String describe(ResolvedType type) {
    if (type == null) {
      return null;
    }
    if (type.isArray()) {
      ResolvedArrayType array = type.asArrayType();
      String component = describe(array.getComponentType());
      if (component == null) {
        return null;
      }
      return component + "[]";
    }
    if (type.isReferenceType()) {
      try {
        return type.asReferenceType().getQualifiedName();
      } catch (RuntimeException e) {
        return null;
      }
    }
    if (type.isTypeVariable()) {
      return type.asTypeVariable().describe();
    }
    try {
      return type.describe();
    } catch (RuntimeException e) {
      return null;
    }
  }

  /** The element type of a variadic parameter ({@code T...} is represented as {@code T[]}). */
  public static String stripArraySuffix(String type) {
    if (type == null) {
      return null;
    }
    return type.endsWith("[]") ? type.substring(0, type.length() - 2) : type;
  }
}
