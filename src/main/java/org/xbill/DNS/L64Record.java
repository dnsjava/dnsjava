// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import java.io.IOException;

/**
 * 64-bit locator record for ILNP.
 *
 * <p>Status: Exotic (specialized or rarely deployed).
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc6742">RFC 6742</a>
 * @since 3.7.2
 */
public class L64Record extends ILNPRecord {
  private long locator;

  L64Record() {}

  /**
   * Creates an L64 record.
   *
   * @param preference the relative preference.
   * @param locator the 64-bit locator.
   */
  public L64Record(Name name, int dclass, long ttl, int preference, long locator) {
    super(name, Type.L64, dclass, ttl, preference);
    this.locator = locator;
  }

  @Override
  protected void rrFromWireData(DNSInput in) throws IOException {
    locator = (in.readU32() << 32) | in.readU32();
  }

  @Override
  protected void rdataFromStringData(Tokenizer st, Name origin) throws IOException {
    locator = parse64BitHex(st.getString(), st);
  }

  @Override
  protected String ilnpDataToString() {
    return format64BitHex(locator);
  }

  @Override
  protected void rrToWireData(DNSOutput out, Compression c, boolean canonical) {
    out.writeU32(locator >>> 32);
    out.writeU32(locator & 0xFFFFFFFFL);
  }

  /** Returns the locator. */
  public long getLocator() {
    return locator;
  }
}
