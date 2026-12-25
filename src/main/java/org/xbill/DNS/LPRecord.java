// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import java.io.IOException;

/**
 * Locator Pointer record for ILNP.
 *
 * <p>Status: Exotic (specialized or rarely deployed).
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc6742">RFC 6742</a>
 * @since 3.7.2
 */
public class LPRecord extends ILNPRecord {
  private Name target;

  LPRecord() {}

  /**
   * Creates an LP record.
   *
   * @param preference the relative preference.
   * @param target the target name containing locator records.
   */
  public LPRecord(Name name, int dclass, long ttl, int preference, Name target) {
    super(name, Type.LP, dclass, ttl, preference);
    this.target = checkName("target", target);
    if (name.equals(target)) {
      throw new IllegalArgumentException("target must not equal the owner name");
    }
  }

  @Override
  protected void rrFromWireData(DNSInput in) throws IOException {
    target = new Name(in);
    if (name.equals(target)) {
      throw new WireParseException("target must not equal the owner name");
    }
  }

  @Override
  protected void rdataFromStringData(Tokenizer st, Name origin) throws IOException {
    target = st.getName(origin);
    if (name.equals(target)) {
      throw st.exception("target must not equal the owner name");
    }
  }

  @Override
  protected String ilnpDataToString() {
    return target.toString();
  }

  @Override
  protected void rrToWireData(DNSOutput out, Compression c, boolean canonical) {
    target.toWire(out, null, canonical);
  }

  /** Returns the target name. */
  public Name getTarget() {
    return target;
  }
}
