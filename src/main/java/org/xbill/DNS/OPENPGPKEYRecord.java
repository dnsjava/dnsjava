// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import java.io.IOException;
import lombok.EqualsAndHashCode;
import org.xbill.DNS.utils.base64;

/**
 * OPENPGPKEY Record - Stores an OpenPGP certificate associated with a name.
 *
 * <p>Status: Common (widely deployed).
 *
 * @author Brian Wellington
 * @author Valentin Hauner
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc7929">RFC 7929: DNS-Based Authentication
 *     of Named Entities (DANE) Bindings for OpenPGP</a>
 * @since 2.1.8
 */
@EqualsAndHashCode(callSuper = true, doNotUseGetters = true)
public class OPENPGPKEYRecord extends Record {
  private byte[] cert;

  OPENPGPKEYRecord() {}

  /**
   * Creates an OPENPGPKEY Record from the given data.
   *
   * @param cert Binary data representing the certificate.
   */
  public OPENPGPKEYRecord(Name name, int dclass, long ttl, byte[] cert) {
    super(name, Type.OPENPGPKEY, dclass, ttl);
    if (cert == null || cert.length == 0) {
      throw new IllegalArgumentException("cert is required and must be non-empty");
    }

    this.cert = cert;
  }

  @Override
  protected void rrFromWire(DNSInput in) throws WireParseException {
    cert = in.readByteArray();
    if (cert == null || cert.length == 0) {
      throw new WireParseException("cert is required and must be non-empty");
    }
  }

  @Override
  protected void rdataFromString(Tokenizer st, Name origin) throws IOException {
    cert = st.getBase64();
    if (cert == null || cert.length == 0) {
      throw st.exception("cert is required and must be non-empty");
    }
  }

  /** Converts rdata to a String. */
  @Override
  protected String rrToString() {
    StringBuilder sb = new StringBuilder();
    if (cert != null) {
      if (Options.multiline()) {
        sb.append("(\n");
        sb.append(base64.formatString(cert, 64, "\t", true));
      } else {
        sb.append(base64.toString(cert));
      }
    }
    return sb.toString();
  }

  /** Returns the binary representation of the certificate. */
  public byte[] getCert() {
    return cert;
  }

  @Override
  protected void rrToWire(DNSOutput out, Compression c, boolean canonical) {
    out.writeByteArray(cert);
  }
}
