// SPDX-License-Identifier: BSD-3-Clause
// Implemented by Anthony Kirby (anthony@anthony.org)
// based on SRVRecord.java Copyright (c) 1999-2004 Brian Wellington

package org.xbill.DNS;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;

/**
 * Uniform Resource Identifier (URI) DNS Resource Record
 *
 * <p>Status: Exotic (specialized or rarely deployed).
 *
 * @author Anthony Kirby
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7553">RFC 7553: The Uniform Resource
 *     Identifier (URI) DNS Resource Record</a>
 * @since 2.1.7
 */
public class URIRecord extends Record {
  private int priority;
  private int weight;
  private byte[] target;

  URIRecord() {
    target = new byte[] {};
  }

  /**
   * Creates a URI Record from the given data
   *
   * @param priority The priority of this URI. Records with lower priority are preferred.
   * @param weight The weight, used to select between records at the same priority.
   * @param target The host/port running the service
   */
  public URIRecord(Name name, int dclass, long ttl, int priority, int weight, String target) {
    super(name, Type.URI, dclass, ttl);
    this.priority = checkU16("priority", priority);
    this.weight = checkU16("weight", weight);
    if (target == null || target.isEmpty()) {
      throw new IllegalArgumentException("target must not be empty");
    }

    try {
      this.target = byteArrayFromString(target, -1);
    } catch (TextParseException e) {
      throw new IllegalArgumentException(e.getMessage());
    }
  }

  @Override
  protected void rrFromWire(DNSInput in) throws IOException {
    priority = in.readU16();
    weight = in.readU16();
    target = in.readByteArray();
  }

  @Override
  protected void rdataFromString(Tokenizer st, Name origin) throws IOException {
    priority = st.getUInt16();
    weight = st.getUInt16();
    try {
      target = byteArrayFromString(st.getString(), -1);
    } catch (TextParseException e) {
      throw st.exception(e.getMessage());
    }
  }

  /** Converts rdata to a String */
  @Override
  protected String rrToString() {
    StringBuilder sb = new StringBuilder();
    sb.append(priority).append(" ");
    sb.append(weight).append(" ");
    sb.append(byteArrayToString(target, true));
    return sb.toString();
  }

  /** Returns the priority */
  public int getPriority() {
    return priority;
  }

  /** Returns the weight */
  public int getWeight() {
    return weight;
  }

  /**
   * Returns the target URI as a string, escaped for RR textual representation.
   *
   * <p>Obsolete, use {@link URIRecord#getTargetAsURI()} instead.
   *
   * @deprecated
   */
  @Deprecated
  public String getTarget() {
    return byteArrayToString(target, false);
  }

  /**
   * Returns the target URI as a {@link URI}
   *
   * @since 3.6.5
   */
  public URI getTargetAsURI() throws URISyntaxException {
    return new URI(new String(target, StandardCharsets.UTF_8));
  }

  @Override
  protected void rrToWire(DNSOutput out, Compression c, boolean canonical) {
    out.writeU16(priority);
    out.writeU16(weight);
    out.writeByteArray(target);
  }
}
