// Copyright (C) 2026 Keygraph, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package io.shannon.jsec.resolver;

/** The fixed {@code reason_codes} vocabulary shared with the TypeScript host (spec §5.3). */
public final class Reasons {

  private Reasons() {}

  public static final String MISSING_DEPENDENCY = "missing_dependency";
  public static final String PARSE_ERROR = "parse_error";
  public static final String UNRESOLVED_SYMBOL = "unresolved_symbol";
  public static final String AMBIGUOUS_SYMBOL = "ambiguous_symbol";
  public static final String HIERARCHY_INCOMPLETE = "hierarchy_incomplete";
  public static final String POSITION_UNMATCHED = "position_unmatched";
  public static final String FILE_CHANGED = "file_changed";
  public static final String UNSUPPORTED_SYNTAX = "unsupported_syntax";
  public static final String INTERNAL_ERROR = "internal_error";
}
