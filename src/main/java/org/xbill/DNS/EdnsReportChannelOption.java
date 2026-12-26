// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

/**
 * EDNS Report-Channel option.
 *
 * <p>This option names the domain where a resolver can send operational reports about the DNS
 * exchange.
 *
 * @since 3.7.2
 * @see <a href="https://www.rfc-editor.org/rfc/rfc9567.html#section-5">RFC 9567, Section 5</a>
 */
public class EdnsReportChannelOption extends EDNSOption {
  private Name channel;

  /** Creates an empty Report-Channel option for parsing a response. */
  public EdnsReportChannelOption() {
    super(Code.REPORT_CHANNEL);
  }

  /**
   * Creates a Report-Channel option naming the reporting domain.
   *
   * @param channel the domain to which operational reports may be sent
   */
  public EdnsReportChannelOption(Name channel) {
    super(Code.REPORT_CHANNEL);
    this.channel = channel;
  }

  /**
   * Returns the domain named as the report channel.
   *
   * @return the reporting domain name
   */
  public Name getChannel() {
    return channel;
  }

  @Override
  void optionFromWire(DNSInput in) throws WireParseException {
    try {
      channel = new Name(in);
      if (in.remaining() > 0) {
        throw new WireParseException("Unexpected bytes after Report-Channel name");
      }
    } catch (java.io.IOException e) {
      throw new WireParseException("invalid Report-Channel name", e);
    }
  }

  @Override
  void optionToWire(DNSOutput out) {
    if (channel == null) {
      throw new IllegalStateException("Report-Channel name is required");
    }

    channel.toWire(out, null, false);
  }

  @Override
  String optionToString() {
    return channel == null ? "-" : channel.toString();
  }
}
