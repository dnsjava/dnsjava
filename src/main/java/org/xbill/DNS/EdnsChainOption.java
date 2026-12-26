// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import java.util.Optional;

/**
 * EDNS CHAIN option.
 *
 * <p>This option identifies the closest known trust point for a DNSSEC chain, allowing a resolver
 * to continue validation from that point.
 *
 * @since 3.7.2
 * @see <a href="https://www.rfc-editor.org/rfc/rfc7901.html">RFC 7901</a>
 */
public class EdnsChainOption extends EDNSOption {
  private Name closest;

  /** Creates an empty CHAIN option for parsing a response. */
  public EdnsChainOption() {
    super(Code.CHAIN);
  }

  /**
   * Creates a CHAIN option naming the closest known trust point.
   *
   * @param closest the closest trust anchor or DNSSEC chain point
   */
  public EdnsChainOption(Name closest) {
    super(Code.CHAIN);
    this.closest = closest;
  }

  /**
   * Returns the closest known trust point for starting DNSSEC validation.
   *
   * @return the trust point name, or empty when no name was supplied
   */
  public Optional<Name> getClosestTrustPoint() {
    return Optional.ofNullable(closest);
  }

  @Override
  void optionFromWire(DNSInput in) throws WireParseException {
    if (in.remaining() == 0) {
      closest = null;
    } else {
      try {
        closest = new Name(in);
        if (in.remaining() > 0) {
          throw new WireParseException("Unexpected bytes after CHAIN name");
        }
      } catch (java.io.IOException e) {
        throw new WireParseException("invalid CHAIN name", e);
      }
    }
  }

  @Override
  void optionToWire(DNSOutput out) {
    if (closest != null) {
      closest.toWire(out, null, false);
    }
  }

  @Override
  String optionToString() {
    return closest == null ? "-" : closest.toString();
  }
}
