// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import java.util.List;

/**
 * DNS resolver information record, using TXT character-string encoding.
 *
 * <p>Status: Exotic (specialized or rarely deployed).
 *
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc9606">RFC 9606</a>
 * @since 3.7.2
 */
public class RESINFORecord extends TXTBase {
  RESINFORecord() {}

  /**
   * Creates a RESINFO record from a list of strings.
   *
   * @param strings the resolver information strings.
   */
  public RESINFORecord(Name name, int dclass, long ttl, List<String> strings) {
    super(name, Type.RESINFO, dclass, ttl, strings);
  }

  /**
   * Creates a RESINFO record from a string.
   *
   * @param string the resolver information string.
   */
  public RESINFORecord(Name name, int dclass, long ttl, String string) {
    super(name, Type.RESINFO, dclass, ttl, string);
  }
}
