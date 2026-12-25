// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 1999-2004 Brian Wellington (bwelling@xbill.org)

package org.xbill.DNS;

/**
 * Mail Destination Record - specifies a mail agent which delivers mail for a domain (obsolete).
 *
 * <p>Status: Obsolete (obsolete, deprecated, superseded, or retained only for compatibility).
 *
 * @author Brian Wellington
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc973">RFC 973: Domain System Changes and
 *     Observations</a>
 * @since 1.6.0
 */
public class MDRecord extends SingleNameBase {
  MDRecord() {}

  /**
   * Creates a new MD Record with the given data.
   *
   * @param mailAgent The mail agent that delivers mail for the domain.
   */
  public MDRecord(Name name, int dclass, long ttl, Name mailAgent) {
    super(name, Type.MD, dclass, ttl, mailAgent, "mail agent");
  }

  /** Gets the mail agent for the domain. */
  public Name getMailAgent() {
    return getSingleName();
  }

  @Override
  public Name getAdditionalName() {
    return getSingleName();
  }
}
