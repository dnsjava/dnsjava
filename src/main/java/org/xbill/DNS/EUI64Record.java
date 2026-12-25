// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

/**
 * EUI-64 address record.
 *
 * <p>Status: Exotic (specialized or rarely deployed).
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7043">RFC 7043</a>
 * @since 3.7.2
 */
public class EUI64Record extends EUIRecord {
  EUI64Record() {}

  /**
   * Creates an EUI64 record.
   *
   * @param address the eight-byte EUI-64 address.
   */
  public EUI64Record(Name name, int dclass, long ttl, byte[] address) {
    super(name, Type.EUI64, dclass, ttl, address, 8);
  }

  @Override
  protected int addressLength() {
    return 8;
  }
}
