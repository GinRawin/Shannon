// Copyright (C) 2026 Keygraph, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.

package io.shannon.jsec.resolver;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.ArrayList;
import java.util.List;

/**
 * The JSON request/response shapes of the resolver protocol (spec §5.2/§5.3). The host sends one
 * {@link Request}; the resolver writes one line per call site plus a final summary line.
 *
 * <p>All offsets are UTF-8 byte offsets of the unmodified source file: {@code start} inclusive,
 * {@code end} exclusive.
 */
public final class Protocol {

  private Protocol() {}

  @JsonIgnoreProperties(ignoreUnknown = true)
  public static final class Request {
    @JsonProperty("protocol_version")
    public int protocolVersion;

    @JsonProperty("source_root")
    public String sourceRoot;

    @JsonProperty("source_roots")
    public List<String> sourceRoots = new ArrayList<>();

    public List<String> jars = new ArrayList<>();

    public List<FileRequest> files = new ArrayList<>();
  }

  @JsonIgnoreProperties(ignoreUnknown = true)
  public static final class FileRequest {
    public String file;
    public String sha256;
    public List<SiteRequest> sites = new ArrayList<>();
  }

  @JsonIgnoreProperties(ignoreUnknown = true)
  public static final class SiteRequest {
    @JsonProperty("site_id")
    public String siteId;

    /** {@code call} or {@code constructor}; the two never match each other. */
    public String kind;

    /** Method name, or the simple constructor type name. */
    public String name;

    @JsonProperty("name_start_byte")
    public long nameStartByte;

    @JsonProperty("name_end_byte")
    public long nameEndByte;

    @JsonProperty("node_start_byte")
    public long nodeStartByte;

    @JsonProperty("node_end_byte")
    public long nodeEndByte;
  }

  /** One validated evidence record for a call site. */
  public static final class SiteRecord {
    public String kind = "site";

    @JsonProperty("site_id")
    public String siteId;

    public String file;

    @JsonProperty("file_sha256")
    public String fileSha256;

    /** {@code resolved}, {@code partial} or {@code unresolved}. */
    public String status;

    @JsonProperty("method_name")
    public String methodName;

    @JsonProperty("receiver_type")
    public String receiverType;

    @JsonProperty("declaring_type")
    public String declaringType;

    @JsonProperty("parameter_types")
    public List<String> parameterTypes;

    public Boolean varargs;

    @JsonProperty("return_type")
    public String returnType;

    @JsonProperty("receiver_ancestors")
    public List<String> receiverAncestors;

    @JsonProperty("declaring_ancestors")
    public List<String> declaringAncestors;

    @JsonProperty("receiver_hierarchy_complete")
    public Boolean receiverHierarchyComplete;

    @JsonProperty("declaring_hierarchy_complete")
    public Boolean declaringHierarchyComplete;

    @JsonProperty("reason_codes")
    public List<String> reasonCodes = new ArrayList<>();
  }

  public static final class SummaryRecord {
    public String kind = "summary";
    public int requested;
    public int emitted;
    public int resolved;
    public int partial;
    public int unresolved;

    @JsonProperty("resolver_version")
    public String resolverVersion;
  }
}
