// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 1999-2004 Brian Wellington (bwelling@xbill.org)

package org.xbill.DNS;

/**
 * Name Server Record - contains the name server serving the named zone.
 *
 * <p>Status: Common (widely deployed).
 *
 * @author Brian Wellington
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc1035">RFC 1035: Domain Names -
 *     Implementation and Specification</a>
 * @since 0.3.0
 */
public class NSRecord extends SingleCompressedNameBase {
  NSRecord() {}

  /**
   * Creates a new NS Record with the given data.
   *
   * @param target The name server for the given domain.
   */
  public NSRecord(Name name, int dclass, long ttl, Name target) {
    super(name, Type.NS, dclass, ttl, target, "target");
  }

  /** Gets the target of the NS Record. */
  public Name getTarget() {
    return getSingleName();
  }

  @Override
  public Name getAdditionalName() {
    return getSingleName();
  }
}
