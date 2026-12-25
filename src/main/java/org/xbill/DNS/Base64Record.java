// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import java.io.IOException;
import org.xbill.DNS.utils.base64;

abstract class Base64Record extends Record {
  private byte[] data;

  protected Base64Record() {}

  protected Base64Record(Name name, int type, int dclass, long ttl, byte[] data) {
    super(name, type, dclass, ttl);
    if (data == null || data.length == 0) {
      throw new IllegalArgumentException("empty record data");
    }

    this.data = data.clone();
  }

  @Override
  protected final void rrFromWire(DNSInput in) throws IOException {
    if (in.remaining() == 0) {
      throw new WireParseException("empty record data");
    }

    data = in.readByteArray(in.remaining());
  }

  @Override
  protected final void rdataFromString(Tokenizer st, Name origin) throws IOException {
    data = st.getBase64(true);
    if (data.length == 0) {
      throw st.exception("empty record data");
    }
  }

  @Override
  protected final String rrToString() {
    return base64.toString(data);
  }

  @Override
  protected final void rrToWire(DNSOutput out, Compression c, boolean canonical) {
    out.writeByteArray(data);
  }

  /** Returns the record data. */
  public final byte[] getData() {
    return data.clone();
  }
}
