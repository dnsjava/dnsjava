// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2004 Brian Wellington (bwelling@xbill.org)

package org.xbill.DNS;

/**
 * Route Through Record - lists a route preference and intermediate host.
 *
 * <p>Status: Exotic (specialized or rarely deployed).
 *
 * @author Brian Wellington
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc1035">RFC 1035: Domain Names -
 *     Implementation and Specification</a>
 * @since 1.6.0
 */
public class RTRecord extends U16NameBase {
  RTRecord() {}

  /**
   * Creates an RT Record from the given data.
   *
   * @param preference The preference of the route. Smaller numbers indicate more preferred routes.
   * @param intermediateHost The domain name of the host to use as a router.
   */
  public RTRecord(Name name, int dclass, long ttl, int preference, Name intermediateHost) {
    super(
        name, Type.RT, dclass, ttl, preference, "preference", intermediateHost, "intermediateHost");
  }

  /** Gets the preference of the route. */
  public int getPreference() {
    return getU16Field();
  }

  /** Gets the host to use as a router. */
  public Name getIntermediateHost() {
    return getNameField();
  }
}
