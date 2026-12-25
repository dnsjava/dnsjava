// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 1999-2004 Brian Wellington (bwelling@xbill.org)

package org.xbill.DNS;

/**
 * DNAME Record - maps a nonterminal alias (subtree) to a different domain.
 *
 * <p>Status: Common (widely deployed).
 *
 * @author Brian Wellington
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc6672">RFC 6672: DNAME Redirection in the
 *     DNS</a>
 * @since 1.1.0
 */
public class DNAMERecord extends SingleNameBase {
  DNAMERecord() {}

  /**
   * Creates a new DNAMERecord with the given data.
   *
   * @param alias The name to which the DNAME alias points.
   */
  public DNAMERecord(Name name, int dclass, long ttl, Name alias) {
    super(name, Type.DNAME, dclass, ttl, alias, "alias");
  }

  /** Gets the target of the DNAME Record. */
  public Name getTarget() {
    return getSingleName();
  }

  /**
   * Gets the name of this record, aka the <i>alias</i> or <i>label</i> to the <i>delegation
   * name</i> specified in {@link #getTarget()}.
   *
   * @deprecated use {@link #getName()}.
   */
  @Deprecated
  public Name getAlias() {
    return getName();
  }
}
