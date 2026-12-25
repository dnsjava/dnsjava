// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

/**
 * Bundle Routing Identifier record.
 *
 * <p>Status: Exotic (specialized or rarely deployed).
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc9886">RFC 9886</a>
 * @since 3.7.2
 */
public class BRIDRecord extends Base64Record {
  BRIDRecord() {}

  /**
   * Creates a BRID record.
   *
   * @param data the CBOR-encoded BRID data.
   */
  public BRIDRecord(Name name, int dclass, long ttl, byte[] data) {
    super(name, Type.BRID, dclass, ttl, data);
  }
}
