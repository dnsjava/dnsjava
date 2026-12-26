// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import java.util.OptionalLong;

/**
 * EDNS EXPIRE option.
 *
 * <p>This option carries the number of seconds until the primary zone or a specific update record
 * expires.
 *
 * @since 3.7.2
 * @see <a href="https://www.rfc-editor.org/rfc/rfc7314.html">RFC 7314</a>
 */
public class EdnsExpireOption extends EDNSOption {
  private static final long EXPIRE_UNSET = -1;
  private long expire = EXPIRE_UNSET;

  /** Creates an empty EXPIRE option for parsing a response. */
  public EdnsExpireOption() {
    super(Code.EDNS_EXPIRE);
  }

  /**
   * Creates an EXPIRE option with the remaining lifetime in seconds.
   *
   * @param expire the number of seconds until the primary zone or update record expires
   */
  public EdnsExpireOption(long expire) {
    super(Code.EDNS_EXPIRE);
    this.expire = Record.checkU32("expire", expire);
  }

  /**
   * Returns the remaining lifetime in seconds.
   *
   * @return the expire interval, or empty when the response omitted an expire value
   */
  public OptionalLong getExpire() {
    return expire == EXPIRE_UNSET ? OptionalLong.empty() : OptionalLong.of(expire);
  }

  @Override
  void optionFromWire(DNSInput in) throws WireParseException {
    if (in.remaining() == 0) {
      expire = EXPIRE_UNSET;
    } else if (in.remaining() == 4) {
      expire = in.readU32();
    } else {
      throw new WireParseException("EXPIRE data must contain 0 or 4 bytes");
    }
  }

  @Override
  void optionToWire(DNSOutput out) {
    if (expire != EXPIRE_UNSET) {
      out.writeU32(expire);
    }
  }

  @Override
  String optionToString() {
    return expire == EXPIRE_UNSET ? "-" : Long.toString(expire);
  }
}
