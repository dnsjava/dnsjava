// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2004 Brian Wellington (bwelling@xbill.org)

package org.xbill.DNS;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.function.Function;
import lombok.EqualsAndHashCode;
import lombok.experimental.UtilityClass;

/**
 * Certification Authority Authorization.
 *
 * <p>Status: Common (widely deployed).
 *
 * @author Brian Wellington
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc8659">RFC 8659: DNS Certification
 *     Authority Authorization (CAA) Resource Record</a>
 * @since 2.1.8
 */
@EqualsAndHashCode(callSuper = true, doNotUseGetters = true)
public class CAARecord extends Record {
  /**
   * Certification Authority Restriction Flags.
   *
   * <p>Note that according to the conventions set out in <a
   * href="https://datatracker.ietf.org/doc/html/rfc1035">RFC 1035</a>, bit 0 is the Most
   * Significant Bit and bit 7 is the Least Significant Bit. Thus, according to those conventions,
   * the Flags value 1 means that bit 7 is set, while a value of 128 means that bit 0 is set.
   *
   * @see <a href="https://datatracker.ietf.org/doc/html/rfc8659">RFC 8659: DNS Certification</a>
   * @see <a href="https://www.iana.org/assignments/pkix-parameters">Public Key Infrastructure using
   *     X.509 (PKIX) Parameters</a>
   */
  @UtilityClass
  public static class Flags {
    /**
     * Issuer Critical Flag (as octet value 128).
     *
     * @deprecated use {@link #ISSUER_CRITICAL}.
     */
    @Deprecated public static final int IssuerCritical = 128;

    /**
     * Issuer Critical Flag.
     *
     * <p>If the value is set to "1", the Property is critical. A CA MUST NOT issue certificates for
     * any FQDN if the Relevant RRset for that FQDN contains a CAA critical Property for an unknown
     * or unsupported Property Tag.
     *
     * @since 3.7.2
     */
    public static final int ISSUER_CRITICAL = 0;

    private static final Mnemonic flagsMnemonic =
        new Mnemonic("Certification Authority Restriction Flags", Mnemonic.CASE_SENSITIVE);

    static {
      flagsMnemonic.setMaximum(7);
      flagsMnemonic.setNumericAllowed(true);

      flagsMnemonic.add(ISSUER_CRITICAL, "IssuerCritical");
    }

    /**
     * Converts a flag bit value into its textual representation.
     *
     * @since 3.7.2
     */
    public static String string(int alg) {
      return flagsMnemonic.getText(alg);
    }

    /**
     * Converts a textual representation of a flag into its numeric code. Integers in the range 0..8
     * are also accepted.
     *
     * @since 3.7.2
     * @param s The textual representation of the algorithm.
     * @return The algorithm code, or -1 on error.
     */
    public static int value(String s) {
      return flagsMnemonic.getValue(s);
    }

    /**
     * Checks that a numeric value is within the range [0..7].
     *
     * @since 3.7.2
     * @param flag the flag bit to validate.
     * @return {@code flag} to use the API fluently.
     * @throws IllegalArgumentException if the flag value is out of range.
     */
    public static int check(int flag) {
      flagsMnemonic.check(flag);
      return flag;
    }
  }

  /**
   * Know tag values in IANA registry Public Key Infrastructure using X.509 (PKIX) Parameters,
   * Certification Authority Restriction Properties.
   *
   * @since 3.7.0
   * @see <a href="https://www.iana.org/assignments/pkix-parameters">Public Key Infrastructure using
   *     X.509 (PKIX) Parameters</a>
   */
  public static class Tags {
    /**
     * Prevents creating an instance of this class.
     *
     * @deprecated utility class, not meant for instantiation. Will be made private in v4.
     */
    @Deprecated
    public Tags() {
      // Intentionally empty
    }

    /**
     * Authorization Entry by Domain.
     *
     * @see <a href="https://datatracker.ietf.org/doc/html/rfc8659#section-7.2">RFC 8659, Section
     *     7.2</a>
     */
    public static final String ISSUE = "issue";

    /**
     * Authorization Entry by Wildcard Domain.
     *
     * @see <a href="https://datatracker.ietf.org/doc/html/rfc8659#section-7.2">RFC 8659, Section
     *     7.2</a>
     */
    public static final String ISSUEWILD = "issuewild";

    /**
     * Report incident by IODEF report.
     *
     * @see <a href="https://datatracker.ietf.org/doc/html/rfc8659#section-7.2">RFC 8659, Section
     *     7.2</a>
     */
    public static final String IODEF = "iodef";

    /**
     * Reserved in RFC 8659.
     *
     * @see <a href="https://datatracker.ietf.org/doc/html/rfc8659#section-7.2">RFC 8659, Section
     *     7.2</a>
     */
    public static final String AUTH = "auth";

    /**
     * Reserved in RFC 8659; Authorization Entry by Signature Path in
     * draft-hallambaker-donotissue-04.
     *
     * @see <a
     *     href="https://datatracker.ietf.org/doc/html/draft-hallambaker-donotissue-04#rfc.section.5.2">draft-hallambaker-donotissue-04,
     *     Section 5.2</a>
     * @see <a href="https://datatracker.ietf.org/doc/html/rfc8659#section-7.2">RFC 8659, Section
     *     7.2</a>
     */
    public static final String PATH = "path";

    /**
     * Reserved in RFC 8659; Authorization Entry by Certificate Policy in
     * draft-hallambaker-donotissue-04.
     *
     * @see <a
     *     href="https://datatracker.ietf.org/doc/html/draft-hallambaker-donotissue-04#rfc.section.5.2">draft-hallambaker-donotissue-04,
     *     Section 5.2</a>
     * @see <a href="https://datatracker.ietf.org/doc/html/rfc8659#section-7.2">RFC 8659, Section
     *     7.2</a>
     */
    public static final String POLICY = "policy";

    /**
     * Authorized e-mail contact for domain validation.
     *
     * @see <a
     *     href="https://cabforum.org/wp-content/uploads/CA-Browser-Forum-BR-1.6.3.pdf">CA/Browser
     *     Forum 1.6.3</a>
     * @see <a href="https://cabforum.org/">CA/Browser Forum</a>
     */
    public static final String CONTACTEMAIL = "contactemail";

    /**
     * Authorized phone contact for DNS validation.
     *
     * @see <a href="https://cabforum.org/pipermail/public/2019-January/014498.html">CA/Browser
     *     Forum Ballot SC14</a>
     * @see <a href="https://cabforum.org/">CA/Browser Forum</a>
     */
    public static final String CONTACTPHONE = "contactphone";

    /**
     * Authorization Entry by Domain for Verified Mark Certificates.
     *
     * @see <a href="https://bimigroup.org/resources/VMC_Guidelines_latest.pdf">VMC Requirements
     *     v1.0</a>
     * @see <a href="mailto:corey.bonnell@digicert.com">Corey Bonnell</a>
     */
    public static final String ISSUEVMC = "issuevmc";

    /**
     * Authorization Entry by Email Address.
     *
     * @see <a href="https://datatracker.ietf.org/doc/html/rfc9495">RFC 9495</a>
     */
    public static final String ISSUEMAIL = "issuemail";
  }

  private int flags;
  private String tag;
  private byte[] value;

  CAARecord() {}

  /**
   * Creates a CAA Record from the given data.
   *
   * <p>Note that according to the conventions set out in <a
   * href="https://datatracker.ietf.org/doc/html/rfc1035">RFC 1035</a>, bit 0 is the Most
   * Significant Bit and bit 7 is the Least Significant Bit. Thus, according to those conventions,
   * the Flags value 1 means that bit 7 is set, while a value of 128 means that bit 0 is set.
   *
   * @param flags The flags as one octet.
   * @param tag The tag.
   * @param value The value.
   * @see CAARecord.Flags
   */
  public CAARecord(Name name, int dclass, long ttl, int flags, String tag, String value) {
    super(name, Type.CAA, dclass, ttl);
    this.flags = checkU8("flags", flags);
    this.tag = validateTag(IllegalArgumentException::new, tag);

    try {
      this.value = byteArrayFromString(value, -1);
    } catch (TextParseException e) {
      throw new IllegalArgumentException(e.getMessage(), e);
    }
  }

  /**
   * Creates a CAA Record from the given data.
   *
   * @param flags The flag list of bit values, e.g. to set {@code Issuer Critical} include {@link
   *     Flags#ISSUER_CRITICAL}.
   * @param tag The tag.
   * @param value The value.
   */
  public CAARecord(Name name, int dclass, long ttl, List<Integer> flags, String tag, String value) {
    super(name, Type.CAA, dclass, ttl);
    if (flags != null) {
      if (flags.size() > 8) {
        throw new IllegalArgumentException("Number of flags exceeds allowed size of 8");
      }

      for (Integer flag : flags) {
        if (flag == null) {
          throw new IllegalArgumentException("Flag value must not be null");
        }

        Flags.check(flag);
        this.flags |= 1 << (7 - flag);
      }
    }

    this.tag = validateTag(IllegalArgumentException::new, tag);

    try {
      this.value = byteArrayFromString(value, -1);
    } catch (TextParseException e) {
      throw new IllegalArgumentException(e.getMessage(), e);
    }
  }

  private static <T extends Throwable> String validateTag(
      Function<String, T> getException, String tag) throws T {
    if (tag == null || tag.isEmpty() || tag.length() > 255) {
      throw getException.apply("invalid tag");
    }

    // rfc8659, section 4.1, Syntax:
    // Tags MAY contain ASCII characters "a" through "z", "A" through "Z",
    // and the numbers 0 through 9. Tags MUST NOT contain any other characters.
    for (int i = 0; i < tag.length(); i++) {
      char c = tag.charAt(i);
      if ((c < '0' || c > '9') && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z')) {
        throw getException.apply("invalid tag; must be ASCII letters and numbers");
      }
    }

    // rfc8659, section 4.1.1, Canonical Presentation Format:
    // Tag: A non-zero-length sequence of ASCII letters and numbers in lowercase.
    return tag.toLowerCase(Locale.ROOT);
  }

  @Override
  protected void rrFromWire(DNSInput in) throws IOException {
    flags = in.readU8();
    tag = validateTag(WireParseException::new, byteArrayToString(in.readCountedString(), false));
    value = in.readByteArray();
  }

  @Override
  protected void rdataFromString(Tokenizer st, Name origin) throws IOException {
    flags = st.getUInt8();

    try {
      tag = validateTag(TextParseException::new, st.getString());
      value = byteArrayFromString(st.getString(), -1);
    } catch (TextParseException | IllegalArgumentException e) {
      throw st.exception(e.getMessage());
    }
  }

  @Override
  protected String rrToString() {
    StringBuilder sb = new StringBuilder();
    sb.append(flags);
    sb.append(" ");
    sb.append(tag);
    sb.append(" ");
    sb.append(byteArrayToString(value, true));
    return sb.toString();
  }

  /** Returns the flags as a byte value. */
  public int getFlags() {
    return flags;
  }

  /**
   * Checks if a {@link Flags flag} is set.
   *
   * @param flagBit The flag value to check.
   * @return {@code true} if the flag is set, {@code false} otherwise.
   */
  public boolean getFlag(int flagBit) {
    int flag = 1 << (7 - flagBit);
    return (flags & flag) == flag;
  }

  /** Returns the tag. */
  public String getTag() {
    return tag;
  }

  /**
   * Returns the value as a string.
   *
   * @param escape if {@code true}, returns the RR textual representation of the underlying bytes.
   *     If {@code false}, returns just the simple string using the UTF-8 charset with no additional
   *     escaping.
   * @since 3.6.5
   */
  public String getValue(boolean escape) {
    return escape ? byteArrayToString(value, false) : new String(value, StandardCharsets.UTF_8);
  }

  /** Returns the value as a string, escaped for RR textual representation. */
  public String getValue() {
    return getValue(true);
  }

  /**
   * Returns the value as a raw byte-array.
   *
   * @since 3.6.5
   */
  public byte[] getValueAsByteArray() {
    return value;
  }

  @Override
  protected void rrToWire(DNSOutput out, Compression c, boolean canonical) {
    out.writeU8(flags);
    out.writeCountedString(tag.getBytes(StandardCharsets.US_ASCII));
    out.writeByteArray(value);
  }
}
