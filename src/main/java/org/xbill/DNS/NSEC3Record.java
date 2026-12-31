// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 1999-2004 Brian Wellington (bwelling@xbill.org)

package org.xbill.DNS;

import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Objects;
import lombok.EqualsAndHashCode;
import org.xbill.DNS.utils.base16;
import org.xbill.DNS.utils.base32;

/**
 * Next SECure name 3 - this record contains the next hashed name in an ordered list of hashed names
 * in the zone, and a set of types for which records exist for this name. The presence of this
 * record in a response signifies a negative response from a DNSSEC-signed zone.
 *
 * <p>This replaces the NSEC and NXT records, when used.
 *
 * <p>Status: Common (widely deployed).
 *
 * @author Brian Wellington
 * @author David Blacka
 * @see <a href="https://datatracker.ietf.org/doc/html/rfc5155">RFC 5155: DNS Security (DNSSEC)
 *     Hashed Authenticated Denial of Existence</a>
 * @since 2.0.7
 */
@EqualsAndHashCode(callSuper = true, doNotUseGetters = true)
public class NSEC3Record extends Record {

  public static class Flags {
    /** NSEC3 flags identifiers. */
    private Flags() {}

    /** Unsigned delegation are not included in the NSEC3 chain. */
    public static final int OPT_OUT = 0x01;
  }

  public static class Digest {
    private Digest() {}

    private static final Mnemonic digests =
        new Mnemonic("DNSSEC NSEC3 Hash Algorithms", Mnemonic.CASE_SENSITIVE);

    static {
      digests.add(1, "SHA-1");
    }

    /** Converts an algorithm into its textual representation. */
    public static String string(int alg) {
      return digests.getText(alg);
    }

    /**
     * Converts a textual representation of an algorithm into its numeric code. Integers in the
     * range 0..255 are also accepted.
     *
     * @param s The textual representation of the algorithm.
     * @return The algorithm code, or -1 on error.
     */
    public static int value(String s) {
      return digests.getValue(s);
    }

    /** SHA-1. */
    public static final int SHA1 = 1;
  }

  public static final int SHA1_DIGEST_ID = Digest.SHA1;

  private int hashAlg;
  private int flags;
  private int iterations;
  private byte[] salt;
  private byte[] next;
  private TypeBitmap types;

  private static final base32 b32 = new base32(base32.Alphabet.BASE32HEX, false, false);

  NSEC3Record() {}

  /**
   * Creates an NSEC3 record from the given data.
   *
   * @param name The owner name of the NSEC3 record (base32'd hash plus zone name).
   * @param dclass The class.
   * @param ttl The TTL.
   * @param hashAlg The hash algorithm.
   * @param flags The value of the flags field.
   * @param iterations The number of hash iterations.
   * @param salt The salt to use (may be {@code null}).
   * @param next The next hash (may not be {@code null}).
   * @param types The types present at the original owner name.
   */
  public NSEC3Record(
      Name name,
      int dclass,
      long ttl,
      int hashAlg,
      int flags,
      int iterations,
      byte[] salt,
      byte[] next,
      int[] types) {
    super(name, Type.NSEC3, dclass, ttl);
    this.hashAlg = checkU8("hashAlg", hashAlg);
    this.flags = checkU8("flags", flags);
    this.iterations = checkU16("iterations", iterations);

    if (salt != null) {
      if (salt.length > 255) {
        throw new IllegalArgumentException("Invalid salt");
      }
      if (salt.length > 0) {
        this.salt = new byte[salt.length];
        System.arraycopy(salt, 0, this.salt, 0, salt.length);
      }
    }

    Objects.requireNonNull(next);
    if (next.length == 0 || next.length > 255) {
      throw new IllegalArgumentException("Invalid next hash length");
    }
    this.next = new byte[next.length];
    System.arraycopy(next, 0, this.next, 0, next.length);
    this.types = new TypeBitmap(types);
  }

  @Override
  protected void rrFromWire(DNSInput in) throws IOException {
    hashAlg = in.readU8();
    flags = in.readU8();
    iterations = in.readU16();

    int saltLength = in.readU8();
    if (saltLength > 0) {
      salt = in.readByteArray(saltLength);
    } else {
      salt = null;
    }

    int nextLength = in.readU8();
    if (nextLength == 0) {
      throw new WireParseException("Invalid next hash length");
    }

    next = in.readByteArray(nextLength);
    types = new TypeBitmap(in);
  }

  @Override
  protected void rrToWire(DNSOutput out, Compression c, boolean canonical) {
    if (next == null || next.length == 0) {
      throw new IllegalStateException("Record is not initialized");
    }

    out.writeU8(hashAlg);
    out.writeU8(flags);
    out.writeU16(iterations);

    if (salt != null) {
      out.writeU8(salt.length);
      out.writeByteArray(salt);
    } else {
      out.writeU8(0);
    }

    out.writeU8(next.length);
    out.writeByteArray(next);
    types.toWire(out);
  }

  @Override
  protected void rdataFromString(Tokenizer st, Name origin) throws IOException {
    hashAlg = st.getUInt8();
    flags = st.getUInt8();
    iterations = st.getUInt16();

    String s = st.getString();
    if (s.equals("-")) {
      salt = null;
    } else {
      st.unget();
      salt = st.getHexString();
      if (salt.length > 255) {
        throw st.exception("salt value too long");
      }
    }

    next = st.getBase32String(b32);
    if (next.length == 0) {
      throw st.exception("Invalid next hash");
    }

    types = new TypeBitmap(st);
  }

  /** Converts rdata to a String. */
  @Override
  protected String rrToString() {
    if (next == null || next.length == 0) {
      throw new IllegalStateException("Record is not initialized");
    }

    StringBuilder sb = new StringBuilder();
    sb.append(hashAlg);
    sb.append(' ');
    sb.append(flags);
    sb.append(' ');
    sb.append(iterations);
    sb.append(' ');
    if (salt == null || salt.length == 0) {
      sb.append('-');
    } else {
      sb.append(base16.toString(salt));
    }
    sb.append(' ');
    sb.append(b32.toString(next));

    if (!types.empty()) {
      sb.append(' ');
      sb.append(types);
    }

    return sb.toString();
  }

  /** Returns the hash algorithm. */
  public int getHashAlgorithm() {
    return hashAlg;
  }

  /** Returns the flags. */
  public int getFlags() {
    return flags;
  }

  /** Returns the number of iterations. */
  public int getIterations() {
    return iterations;
  }

  /** Returns the salt. */
  public byte[] getSalt() {
    return salt;
  }

  /** Returns the next hash. */
  public byte[] getNext() {
    return next;
  }

  /** Returns the set of types defined for this name. */
  public int[] getTypes() {
    return types.toArray();
  }

  /** Returns whether a specific type is in the set of types. */
  public boolean hasType(int type) {
    return types.contains(type);
  }

  static byte[] hashName(Name name, int hashAlg, int iterations, byte[] salt)
      throws NoSuchAlgorithmException {
    MessageDigest digest;
    if (hashAlg == Digest.SHA1) {
      digest = MessageDigest.getInstance("sha-1");
    } else {
      throw new NoSuchAlgorithmException("Unknown NSEC3 algorithm identifier: " + hashAlg);
    }
    byte[] hash = null;
    for (int i = 0; i <= iterations; i++) {
      digest.reset();
      if (i == 0) {
        digest.update(name.toWireCanonical());
      } else {
        digest.update(hash);
      }
      if (salt != null) {
        digest.update(salt);
      }
      hash = digest.digest();
    }
    return hash;
  }

  /**
   * Hashes a name with the parameters of this NSEC3 record.
   *
   * @param name The name to hash.
   * @return The hashed version of the name.
   * @throws NoSuchAlgorithmException The hash algorithm is unknown.
   */
  public byte[] hashName(Name name) throws NoSuchAlgorithmException {
    return hashName(name, hashAlg, iterations, salt);
  }
}
