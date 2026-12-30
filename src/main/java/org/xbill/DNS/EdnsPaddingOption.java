// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import org.xbill.DNS.utils.base16;

/**
 * EDNS Padding option.
 *
 * <p>This option adds opaque bytes to a DNS message to help conceal its size and make response
 * sizes less predictable.
 *
 * @since 3.7.2
 * @see <a href="https://www.rfc-editor.org/rfc/rfc7830.html">RFC 7830</a>
 */
public class EdnsPaddingOption extends EDNSOption {
  private byte[] padding;

  /** Creates an empty Padding option for parsing a response. */
  public EdnsPaddingOption() {
    super(Code.PADDING);
  }

  /**
   * Creates a Padding option containing the supplied opaque bytes.
   *
   * @param padding the padding octets
   */
  public EdnsPaddingOption(byte[] padding) {
    super(Code.PADDING);
    if (padding == null) {
      throw new IllegalArgumentException("padding must not be null");
    }

    this.padding = Record.checkByteArrayLength("padding", padding, 0xFFFF);
  }

  /**
   * Returns the opaque octets used to pad the DNS message.
   *
   * @return a copy of the padding data
   */
  public byte[] getPadding() {
    return padding == null ? Utils.EMPTY_BYTES : padding.clone();
  }

  @Override
  void optionFromWire(DNSInput in) {
    padding = in.readByteArray();
  }

  @Override
  void optionToWire(DNSOutput out) {
    out.writeByteArray(padding == null ? Utils.EMPTY_BYTES : padding);
  }

  @Override
  String optionToString() {
    return padding == null ? "" : base16.toString(padding);
  }
}
