// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

/**
 * EUI-48 address record.
 *
 * <p>Status: Exotic (specialized or rarely deployed).
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7043">RFC 7043</a>
 * @since 3.7.2
 */
public class EUI48Record extends EUIRecord {
  EUI48Record() {}

  /**
   * Creates an EUI48 record.
   *
   * @param address the six-byte EUI-48 address.
   */
  public EUI48Record(Name name, int dclass, long ttl, byte[] address) {
    super(name, Type.EUI48, dclass, ttl, address, 6);
  }

  @Override
  protected int addressLength() {
    return 6;
  }
}
