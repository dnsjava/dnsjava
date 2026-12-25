// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

/**
 * Hierarchical Host Identity Tag record.
 *
 * <p>Status: Exotic (specialized or rarely deployed).
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc9886">RFC 9886</a>
 * @since 3.7.2
 */
public class HHITRecord extends Base64Record {
  HHITRecord() {}

  /**
   * Creates an HHIT record.
   *
   * @param data the CBOR-encoded HHIT data.
   */
  public HHITRecord(Name name, int dclass, long ttl, byte[] data) {
    super(name, Type.HHIT, dclass, ttl, data);
  }
}
