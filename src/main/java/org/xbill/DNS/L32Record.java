// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import java.io.IOException;
import java.net.InetAddress;

/**
 * 32-bit locator record for ILNP.
 *
 * <p>Status: Exotic (specialized or rarely deployed).
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc6742">RFC 6742</a>
 * @since 3.7.2
 */
public class L32Record extends ILNPRecord {
  private InetAddress locator;

  L32Record() {}

  /**
   * Creates an L32 record.
   *
   * @param preference the relative preference.
   * @param locator the IPv4 locator.
   */
  public L32Record(Name name, int dclass, long ttl, int preference, InetAddress locator) {
    super(name, Type.L32, dclass, ttl, preference);
    if (locator == null || Address.familyOf(locator) != Address.IPv4) {
      throw new IllegalArgumentException("invalid IPv4 locator");
    }

    this.locator = locator;
  }

  @Override
  protected void rrFromWireData(DNSInput in) throws IOException {
    locator = InetAddress.getByAddress(in.readByteArray(4));
  }

  @Override
  protected void rdataFromStringData(Tokenizer st, Name origin) throws IOException {
    locator = InetAddress.getByAddress(st.getAddressBytes(Address.IPv4));
  }

  @Override
  protected String ilnpDataToString() {
    return locator.getHostAddress();
  }

  @Override
  protected void rrToWireData(DNSOutput out, Compression c, boolean canonical) {
    out.writeByteArray(locator.getAddress());
  }

  /** Returns the IPv4 locator. */
  public InetAddress getLocator() {
    return locator;
  }
}
