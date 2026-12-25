// SPDX-License-Identifier: BSD-3-Clause
// Copyright (c) 2005 VeriSign. All rights reserved.
// Copyright (c) 2007-2024 NLnet Labs
// Copyright (c) 2013-2024 Ingo Bauersachs
package org.xbill.DNS.dnssec;

import static org.xbill.DNS.ExtendedErrorCodeOption.DNSSEC_BOGUS;
import static org.xbill.DNS.ExtendedErrorCodeOption.NSEC_MISSING;

import java.security.NoSuchAlgorithmException;
import java.security.interfaces.DSAPublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.HashMap;
import java.util.List;
import java.util.ListIterator;
import java.util.Map;
import java.util.Properties;
import java.util.TreeMap;
import lombok.extern.slf4j.Slf4j;
import org.xbill.DNS.DNSKEYRecord;
import org.xbill.DNS.DNSSEC.Algorithm;
import org.xbill.DNS.DNSSEC.DNSSECException;
import org.xbill.DNS.ExtendedErrorCodeOption;
import org.xbill.DNS.NSEC3Record;
import org.xbill.DNS.NSEC3Record.Flags;
import org.xbill.DNS.Name;
import org.xbill.DNS.NameTooLongException;
import org.xbill.DNS.Record;
import org.xbill.DNS.TextParseException;
import org.xbill.DNS.Type;
import org.xbill.DNS.utils.base32;

/**
 * NSEC3 non-existence proof utilities.
 *
 * @since 3.5
 */
@Slf4j
final class NSEC3ValUtils {
  public static final String NSEC3_MAX_ITERATIONS_PROPERTY_PREFIX =
      "dnsjava.dnssec.nsec3.iterations";
  private static final Name ASTERISK_LABEL = Name.fromConstantString("*");

  private static final int MAX_ITERATION_COUNT = 65536;

  /**
   * Max number of NSEC3 calculations at once. 8 is low enough and allows for cases where multiple
   * proofs are needed.
   */
  private static final int MAX_NSEC3_CALCULATIONS = 8;

  /**
   * When all allowed NSEC3 calculations at once resulted in error treat as bogus. NSEC3 hash errors
   * are not cached and this helps breaks loops with erroneous data.
   */
  private static final int MAX_NSEC3_ERRORS = -1;

  private final TreeMap<Integer, Integer> maxIterations;

  /** Creates a new instance of this class. */
  NSEC3ValUtils() {
    // see RFC5155#10.3 for the max iteration count
    this.maxIterations = new TreeMap<>();
    this.maxIterations.put(1024, 150);
    this.maxIterations.put(2048, 500);
    this.maxIterations.put(4096, 2500);
  }

  /**
   * Loads the configuration data. Supported properties are:
   *
   * <ul>
   *   <li>{@value #NSEC3_MAX_ITERATIONS_PROPERTY_PREFIX}.M=N
   * </ul>
   *
   * @param config The configuration data.
   */
  void init(Properties config) {
    boolean first = true;
    for (Map.Entry<?, ?> s : config.entrySet()) {
      String key = s.getKey().toString();
      if (key.startsWith(NSEC3_MAX_ITERATIONS_PROPERTY_PREFIX)) {
        int keySize = Integer.parseInt(key.substring(key.lastIndexOf(".") + 1));
        int iterations = Integer.parseInt(s.getValue().toString());
        if (iterations > MAX_ITERATION_COUNT) {
          throw new IllegalArgumentException(
              iterations + " iterations is too high, maximum is " + MAX_ITERATION_COUNT);
        }

        if (first) {
          first = false;
          this.maxIterations.clear();
        }

        this.maxIterations.put(keySize, iterations);
      }
    }
  }

  /** This is just a simple class to encapsulate the response to a closest encloser proof. */
  private static final class CEResponse {
    private final Name closestEncloser;
    private final NSEC3Record ceNsec3;
    private NSEC3Record ncNsec3;

    /**
     *
     *
     * <ul>
     *   <li>bogus if no closest encloser could be proven.
     *   <li>secure if a closest encloser could be proven, ce is set.
     *   <li>insecure if the closest-encloser candidate turns out to prove that an insecure
     *       delegation exists above the qname.
     * </ul>
     */
    private SecurityStatus status = SecurityStatus.UNCHECKED;

    private CEResponse(Name ce, NSEC3Record nsec3) {
      this.closestEncloser = ce;
      this.ceNsec3 = nsec3;
    }
  }

  private boolean supportsHashAlgorithm(int alg) {
    return alg == NSEC3Record.SHA1_DIGEST_ID;
  }

  /**
   * Remove all records whose algorithm is unknown.
   *
   * @param nsec3s List of NSEC3 records to check. The list is modified by this method.
   */
  public void stripUnknownAlgNSEC3s(List<SRRset> nsec3s) {
    for (ListIterator<SRRset> i = nsec3s.listIterator(); i.hasNext(); ) {
      NSEC3Record nsec3 = (NSEC3Record) i.next().first();
      if (!this.supportsHashAlgorithm(nsec3.getHashAlgorithm())) {
        i.remove();
      }
    }
  }

  /**
   * Given the name of a closest encloser, return the name *.closest_encloser.
   *
   * @param closestEncloser The name to start with.
   * @return The wildcard name.
   */
  private Name ceWildcard(Name closestEncloser) {
    try {
      return Name.concatenate(ASTERISK_LABEL, closestEncloser);
    } catch (NameTooLongException e) {
      return null;
    }
  }

  /**
   * Given a qname and its proven closest encloser, calculate the "next closest" name. Basically,
   * this is the name that is one label longer than the closest encloser that is still a subdomain
   * of qname.
   *
   * @param qname The qname.
   * @param closestEncloser The closest encloser name.
   * @return The next closer name.
   */
  private Name nextClosest(Name qname, Name closestEncloser) {
    int strip = qname.labels() - closestEncloser.labels() - 1;
    return (strip > 0) ? new Name(qname, strip) : qname;
  }

  /**
   * Find the NSEC3Record that matches a hash of a name.
   *
   * @param name The name to find.
   * @param zonename The name of the zone that the NSEC3s are from.
   * @param nsec3s A list of NSEC3Records from a given message.
   * @param state State to keep track of NSEC3 hashes and calculation count.
   * @return The matching NSEC3Record if one is present, {@code null} otherwise.
   */
  private NSEC3Record findMatchingNSEC3(
      Name name, Name zonename, List<SRRset> nsec3s, Nsec3ValidationState state) {
    for (SRRset set : nsec3s) {
      if (state.numCalc >= MAX_NSEC3_CALCULATIONS) {
        if (state.numCalc == state.numCalcErrors) {
          log.debug("NSEC3 reached max. hash calculation errors");
          state.numCalc = MAX_NSEC3_ERRORS;
        } else {
          log.debug("NSEC3 reached max. hash calculations");
        }
        break;
      }

      try {
        NSEC3Record nsec3 = (NSEC3Record) set.first();
        Nsec3ValidationState.Nsec3CacheEntry hash = state.computeIfAbsent(nsec3, name);
        Name complete = new Name(hash.getHashAsBase32(), zonename);
        if (complete.equals(nsec3.getName())) {
          return nsec3;
        }
      } catch (NoSuchAlgorithmException | TextParseException e) {
        state.numCalcErrors++;
        log.debug("Unrecognized NSEC3 in set: {}", set, e);
      }
    }

    return null;
  }

  /**
   * Given a hash and a candidate NSEC3Record, determine if that NSEC3Record covers the hash. Covers
   * specifically means that the hash is in between the owner and next hashes and does not equal
   * either.
   *
   * @param nsec3 The candidate NSEC3Record.
   * @param zonename The zone name.
   * @param hash The precalculated hash.
   * @return {@code true} if the NSEC3Record covers the hash.
   */
  private boolean nsec3Covers(NSEC3Record nsec3, Name zonename, byte[] hash) {
    if (!new Name(nsec3.getName(), 1).equals(zonename)) {
      return false;
    }

    byte[] owner =
        new base32(base32.Alphabet.BASE32HEX, false, false)
            .fromString(nsec3.getName().getLabelString(0));
    byte[] next = nsec3.getNext();

    // This is the "normal case: owner < next and owner < hash < next
    if (ByteArrayComparator.compare(owner, hash) < 0
        && ByteArrayComparator.compare(hash, next) < 0) {
      return true;
    }

    // this is the end of zone case: next <= owner AND (hash > owner OR hash < next)
    // Otherwise, the NSEC3 does not cover the hash.
    return ByteArrayComparator.compare(next, owner) <= 0
        && (ByteArrayComparator.compare(hash, owner) > 0
            || ByteArrayComparator.compare(hash, next) < 0);
  }

  /**
   * Given a pre-hashed name, find a covering NSEC3 from among a list of NSEC3s.
   *
   * @param name The name to consider.
   * @param zonename The name of the zone.
   * @param nsec3s The list of NSEC3s present in a message.
   * @param state State to keep track of NSEC3 hashes and calculation count.
   * @return A covering NSEC3 if one is present, {@code null} otherwise.
   */
  private NSEC3Record findCoveringNSEC3(
      Name name, Name zonename, List<SRRset> nsec3s, Nsec3ValidationState state) {
    for (SRRset set : nsec3s) {
      // Check if we are allowed more calculations
      if (state.numCalc >= MAX_NSEC3_CALCULATIONS) {
        if (state.numCalcErrors == state.numCalc) {
          state.numCalc = MAX_NSEC3_ERRORS;
        }

        return null;
      }

      try {
        NSEC3Record nsec3 = (NSEC3Record) set.first();
        Nsec3ValidationState.Nsec3CacheEntry hash = state.computeIfAbsent(nsec3, name);
        if (this.nsec3Covers(nsec3, zonename, hash.getHash())) {
          return nsec3;
        }
      } catch (NoSuchAlgorithmException e) {
        // Malformed NSEC3
        state.numCalcErrors++;
        log.debug("Unrecognized NSEC3 in set: {}", set, e);
      }
    }

    return null;
  }

  /**
   * Given a name and a list of NSEC3s, find the candidate closest encloser. This will be the first
   * ancestor of 'name' (including itself) to have a matching NSEC3 RR.
   *
   * @param name The name the start with.
   * @param zonename The name of the zone that the NSEC3s came from.
   * @param nsec3s The list of NSEC3s.
   * @param state State to keep track of NSEC3 hashes and calculation count.
   * @return A CEResponse containing the closest encloser name and the NSEC3 RR that matched it, or
   *     {@code null} if there wasn't one.
   */
  private CEResponse findClosestEncloser(
      Name name, Name zonename, List<SRRset> nsec3s, Nsec3ValidationState state) {
    // This scans from longest name to shortest, so the first match we find
    // is the only viable candidate.
    // FIXME: modify so that the NSEC3 matching the zone apex need not be present
    while (name.labels() >= zonename.labels()) {
      if (state.numCalc >= MAX_NSEC3_CALCULATIONS || state.numCalc == MAX_NSEC3_ERRORS) {
        log.debug("NSEC3 reached max. hash calculations");
        break;
      }

      NSEC3Record nsec3 = this.findMatchingNSEC3(name, zonename, nsec3s, state);
      if (nsec3 != null) {
        return new CEResponse(name, nsec3);
      }

      name = new Name(name, 1);
    }

    return null;
  }

  /**
   * Given a List of nsec3 RRs, find and prove the closest encloser to qname.
   *
   * @param qname The qname in question.
   * @param zonename The name of the zone that the NSEC3 RRs come from.
   * @param nsec3s The list of NSEC3s found the this response (already verified).
   * @param state State to keep track of NSEC3 hashes and calculation count.
   * @return A CEResponse object which contains the closest encloser name and the NSEC3 that matches
   *     it.
   */
  private CEResponse proveClosestEncloser(
      Name qname, Name zonename, List<SRRset> nsec3s, Nsec3ValidationState state) {
    CEResponse candidate = this.findClosestEncloser(qname, zonename, nsec3s, state);
    if (candidate == null) {
      log.debug("Could not find a candidate for the closest encloser");
      candidate = new CEResponse(Name.empty, null);
      candidate.status = SecurityStatus.BOGUS;
      return candidate;
    }

    if (candidate.closestEncloser.equals(qname)) {
      log.debug("Proved that qname existed!");
      candidate.status = SecurityStatus.BOGUS;
      return candidate;
    }

    // If the closest encloser is actually a delegation, then the response
    // should have been a referral. If it is a DNAME, then it should have
    // been a DNAME response.
    if (candidate.ceNsec3.hasType(Type.NS) && !candidate.ceNsec3.hasType(Type.SOA)) {
      if (!candidate.ceNsec3.hasType(Type.DS)) {
        candidate.status = SecurityStatus.INSECURE;
        return candidate;
      }

      log.debug("Closest encloser was a delegation!");
      candidate.status = SecurityStatus.BOGUS;
      return candidate;
    }

    if (candidate.ceNsec3.hasType(Type.DNAME)) {
      log.debug("Closest encloser was a DNAME!");
      candidate.status = SecurityStatus.BOGUS;
      return candidate;
    }

    // Otherwise, we need to show that the next closer name is covered.
    Name nextClosest = this.nextClosest(qname, candidate.closestEncloser);
    candidate.ncNsec3 = this.findCoveringNSEC3(nextClosest, zonename, nsec3s, state);
    if (candidate.ncNsec3 == null) {
      log.debug("Could not find proof that the closest encloser was the closest encloser");
      candidate.status = SecurityStatus.BOGUS;
      return candidate;
    }

    candidate.status = SecurityStatus.SECURE;
    return candidate;
  }

  private boolean validIterations(SRRset nsec, KeyCache keyCache) {
    SRRset dnskeyRrset = keyCache.find(nsec.getSignerName(), nsec.getDClass());
    if (dnskeyRrset == null) {
      return false;
    }

    // for now, we return the maximum iterations based simply on the key
    // algorithms that may have been used to sign the NSEC3 RRsets.
    try {
      // Compute size of smallest ZSK key in the rrset
      int smallestKeySize = Integer.MAX_VALUE;
      for (Record r : dnskeyRrset.rrs(false)) {
        DNSKEYRecord dnskey = (DNSKEYRecord) r;
        if ((dnskey.getFlags() & DNSKEYRecord.Flags.ZONE_KEY) != DNSKEYRecord.Flags.ZONE_KEY) {
          continue;
        }

        int keysize;
        switch (dnskey.getAlgorithm()) {
          case Algorithm.RSAMD5:
            return false; // obsoleted by rfc6725
          case Algorithm.RSASHA1:
          case Algorithm.RSASHA256:
          case Algorithm.RSASHA512:
          case Algorithm.RSA_NSEC3_SHA1:
            keysize = ((RSAPublicKey) dnskey.getPublicKey()).getModulus().bitLength();
            break;
          case Algorithm.DSA:
          case Algorithm.DSA_NSEC3_SHA1:
            keysize = ((DSAPublicKey) dnskey.getPublicKey()).getParams().getP().bitLength();
            break;
          case Algorithm.ECDSAP256SHA256:
          case Algorithm.ECDSAP384SHA384:
            keysize =
                ((ECPublicKey) dnskey.getPublicKey())
                    .getParams()
                    .getCurve()
                    .getField()
                    .getFieldSize();
            break;
          case Algorithm.ECC_GOST:
            keysize = 512;
            break;
          case Algorithm.ED25519:
            keysize = 256;
            break;
          case Algorithm.ED448:
            keysize = 456;
            break;
          default:
            return false;
        }

        if (keysize < smallestKeySize) {
          smallestKeySize = keysize;
        }
      }

      // Round up to nearest config key size
      Integer maxIterationsForKeySet = this.maxIterations.floorKey(smallestKeySize);
      if (maxIterationsForKeySet == null) {
        maxIterationsForKeySet = this.maxIterations.firstKey();
      }

      maxIterationsForKeySet = this.maxIterations.get(maxIterationsForKeySet);
      return ((NSEC3Record) nsec.first()).getIterations() <= maxIterationsForKeySet;
    } catch (DNSSECException e) {
      log.error("Could not get public key from NSEC3 record", e);
      return false;
    }
  }

  /**
   * Determine if all of the NSEC3s in a response are legally ignorable (i.e., their presence should
   * lead to an INSECURE result). Currently, this is solely based on iterations.
   *
   * @param nsec3s The list of NSEC3s. If there is more than one set of NSEC3 parameters present,
   *     this test will not be performed.
   * @param dnskeyRrset The set of validating DNSKEYs.
   * @return {@code true} if all NSEC3s can be legally ignored, {@code false} if not.
   */
  public boolean allNSEC3sIgnorable(List<SRRset> nsec3s, KeyCache dnskeyRrset) {
    Map<Name, NSEC3Record> foundNsecs = new HashMap<>();
    for (SRRset set : nsec3s) {
      for (Record r : set.rrs()) {
        NSEC3Record current = (NSEC3Record) r;
        Name key = new Name(current.getName(), 1);
        NSEC3Record previous = foundNsecs.get(key);
        if (previous != null) {
          if (current.getHashAlgorithm() != previous.getHashAlgorithm()) {
            return true;
          }

          if (current.getIterations() != previous.getIterations()) {
            return true;
          }

          if (current.getSalt() == null ^ previous.getSalt() == null) {
            return true;
          }

          if (current.getSalt() != null
              && ByteArrayComparator.compare(current.getSalt(), previous.getSalt()) != 0) {
            return true;
          }
        } else {
          foundNsecs.put(key, current);
        }
      }
    }

    for (SRRset set : nsec3s) {
      if (this.validIterations(set, dnskeyRrset)) {
        return false;
      }
    }

    return true;
  }

  /**
   * Determine if the set of NSEC3 records provided with a response prove NAME ERROR. This means
   * that the NSEC3s prove a) the closest encloser exists, b) the direct child of the closest
   * encloser towards qname doesn't exist, and c) *.closest encloser does not exist.
   *
   * @param nsec3s The list of NSEC3s.
   * @param qname The query name to check against.
   * @param zonename This is the name of the zone that the NSEC3s belong to. This may be discovered
   *     in any number of ways. A good one is to use the signerName from the NSEC3 record's RRSIG.
   * @param state State to keep track of NSEC3 hashes and calculation count.
   * @return {@link SecurityStatus#SECURE} of the Name Error is proven by the NSEC3 RRs, {@link
   *     SecurityStatus#BOGUS} if not, {@link SecurityStatus#INSECURE} if all of the NSEC3s could be
   *     validly ignored.
   */
  public SecurityStatus proveNameError(
      List<SRRset> nsec3s, Name qname, Name zonename, Nsec3ValidationState state) {
    if (nsec3s == null || nsec3s.isEmpty()) {
      return SecurityStatus.BOGUS;
    }

    // First locate and prove the closest encloser to qname. We will use the
    // variant that fails if the closest encloser turns out to be qname.
    CEResponse ce = this.proveClosestEncloser(qname, zonename, nsec3s, state);

    if (ce.status != SecurityStatus.SECURE) {
      log.debug("Failed to prove a closest encloser");
      return ce.status;
    }

    // At this point, we know that qname does not exist. Now we need to
    // prove that the wildcard does not exist.
    Name wc = this.ceWildcard(ce.closestEncloser);
    if (wc == null) {
      return SecurityStatus.BOGUS;
    }

    NSEC3Record nsec3 = this.findCoveringNSEC3(wc, zonename, nsec3s, state);
    if (nsec3 == null) {
      log.debug("Could not prove that the applicable wildcard did not exist");
      if (state.numCalc == MAX_NSEC3_ERRORS) {
        log.debug("NSEC3 reached max. hash calculation errors");
        return SecurityStatus.BOGUS;
      } else if (state.numCalc == MAX_NSEC3_CALCULATIONS) {
        log.debug("NSEC3 reached max. hash calculations");
        return SecurityStatus.UNCHECKED;
      }

      return SecurityStatus.BOGUS;
    }

    if ((ce.ncNsec3.getFlags() & Flags.OPT_OUT) == Flags.OPT_OUT) {
      log.debug("NSEC3 nameerror proof: nc has optout");
      return SecurityStatus.INSECURE;
    }

    return SecurityStatus.SECURE;
  }

  /**
   * Determine if the NSEC3s provided in a response prove the NOERROR/NODATA status. There are a
   * number of different variants to this:
   *
   * <ol>
   *   <li><b>Normal NODATA</b>: qname is matched to an NSEC3 record, type is not present.
   *   <li><b>ENT NODATA</b>: because there must be NSEC3 record for empty-non-terminals, this is
   *       the same as #1.
   *   <li><b>NSEC3 owner name NODATA</b>: qname matched an existing, lone NSEC3 owner name, but
   *       qtype was not NSEC3. NOTE: as of nsec-05, this case no longer exists.
   *   <li><b>Wildcard NODATA</b>: A wildcard matched the name, but not the type.
   *   <li><b>Opt-In DS NODATA</b>: the qname is covered by an opt-in span and qtype == DS (or maybe
   *       some future record with the same parent-side-only property).
   * </ol>
   *
   * @param nsec3s The NSEC3Records to consider.
   * @param qname The qname in question.
   * @param qtype The qtype in question.
   * @param zonename The name of the zone that the NSEC3s came from.
   * @param state State to keep track of NSEC3 hashes and calculation count.
   * @return {@link SecurityStatus#SECURE} if the NSEC3s prove the proposition, {@link
   *     SecurityStatus#INSECURE} if qname is under opt-out, {@link SecurityStatus#BOGUS} otherwise.
   */
  public JustifiedSecStatus proveNodata(
      List<SRRset> nsec3s, Name qname, int qtype, Name zonename, Nsec3ValidationState state) {
    if (nsec3s == null || nsec3s.isEmpty()) {
      return new JustifiedSecStatus(
          SecurityStatus.BOGUS, ExtendedErrorCodeOption.NSEC_MISSING, R.get("failed.nsec3.none"));
    }

    NSEC3Record nsec3 = this.findMatchingNSEC3(qname, zonename, nsec3s, state);
    // Cases 1 & 2.
    if (nsec3 != null) {
      if (nsec3.hasType(qtype)) {
        log.debug("Matching NSEC3 proved that type existed!");
        return new JustifiedSecStatus(
            SecurityStatus.BOGUS, DNSSEC_BOGUS, R.get("failed.nsec3.type_exists"));
      }

      if (nsec3.hasType(Type.CNAME)) {
        log.debug("Matching NSEC3 proved that a CNAME existed!");
        return new JustifiedSecStatus(
            SecurityStatus.BOGUS, DNSSEC_BOGUS, R.get("failed.nsec3.cname_exists"));
      }

      if (qtype == Type.DS && nsec3.hasType(Type.SOA) && !Name.root.equals(qname)) {
        log.debug("Apex NSEC3 abused for no DS proof, bogus");
        return new JustifiedSecStatus(
            SecurityStatus.BOGUS, DNSSEC_BOGUS, R.get("failed.nsec3.apex_abuse"));
      } else if (qtype != Type.DS && nsec3.hasType(Type.NS) && !nsec3.hasType(Type.SOA)) {
        if (!nsec3.hasType(Type.DS)) {
          log.debug("Matching NSEC3 is insecure delegation");
          return new JustifiedSecStatus(SecurityStatus.INSECURE, -1, null);
        }

        log.debug("Matching NSEC3 is a delegation, bogus");
        return new JustifiedSecStatus(
            SecurityStatus.BOGUS, DNSSEC_BOGUS, R.get("failed.nsec3.delegation"));
      }

      return new JustifiedSecStatus(SecurityStatus.SECURE, -1, null);
    }

    if (state.numCalc == MAX_NSEC3_ERRORS) {
      log.debug("NSEC3 reached max. hash calculation errors");
      return new JustifiedSecStatus(
          SecurityStatus.BOGUS, DNSSEC_BOGUS, R.get("failed.nsec3.hash_errors"));
    } else if (state.numCalc == MAX_NSEC3_CALCULATIONS) {
      log.debug("NSEC3 reached max. hash calculations");
      return new JustifiedSecStatus(SecurityStatus.UNCHECKED, -1, null);
    }

    // For cases 3 - 5, we need the proven closest encloser, and it can't
    // match qname. Although, at this point, we know that it won't since we
    // just checked that.
    CEResponse ce = this.proveClosestEncloser(qname, zonename, nsec3s, state);

    // At this point, not finding a match or a proven closest encloser is a
    // problem.
    if (ce.status == SecurityStatus.BOGUS) {
      log.debug("Did not match qname, nor found a proven closest encloser");
      return new JustifiedSecStatus(
          SecurityStatus.BOGUS, DNSSEC_BOGUS, R.get("failed.nsec3.qname_ce"));
    } else if (ce.status == SecurityStatus.INSECURE && qtype != Type.DS) {
      log.debug("Closest NSEC3 is insecure delegation");
      return new JustifiedSecStatus(SecurityStatus.INSECURE, -1, null);
    } else if (ce.status == SecurityStatus.UNCHECKED) {
      return new JustifiedSecStatus(SecurityStatus.UNCHECKED, -1, null);
    }

    // Case 3: REMOVED

    // Case 4:
    Name wc = this.ceWildcard(ce.closestEncloser);
    nsec3 = this.findMatchingNSEC3(wc, zonename, nsec3s, state);
    if (nsec3 != null) {
      if (nsec3.hasType(qtype)) {
        log.debug("Matching wildcard has qtype {}", Type.string(qtype));
        return new JustifiedSecStatus(
            SecurityStatus.BOGUS, DNSSEC_BOGUS, R.get("failed.nsec3.type_exists_wc"));
      } else if (nsec3.hasType(Type.CNAME)) {
        log.debug("Matching wildcard has a CNAME, bogus");
        return new JustifiedSecStatus(
            SecurityStatus.BOGUS, DNSSEC_BOGUS, R.get("failed.nsec3.cname_exists_wc"));
      }

      if (qtype == Type.DS && qname.labels() != 1 && nsec3.hasType(Type.SOA)) {
        log.debug("Matching wildcard for no DS proof has a SOA, bogus");
        return new JustifiedSecStatus(
            SecurityStatus.BOGUS, DNSSEC_BOGUS, R.get("failed.nsec3.wc_soa"));
      } else if (qtype != Type.DS && nsec3.hasType(Type.NS) && !nsec3.hasType(Type.SOA)) {
        log.debug("Matching wildcard is a delegation, bogus");
        return new JustifiedSecStatus(
            SecurityStatus.BOGUS, DNSSEC_BOGUS, R.get("failed.nsec3.delegation_wc"));
      }

      if (ce.ncNsec3 != null && (ce.ncNsec3.getFlags() & Flags.OPT_OUT) == Flags.OPT_OUT) {
        log.debug("Matching wildcard is in opt-out range, insecure");
        return new JustifiedSecStatus(SecurityStatus.INSECURE, -1, null);
      }

      return new JustifiedSecStatus(SecurityStatus.SECURE, -1, null);
    }

    if (state.numCalc == MAX_NSEC3_ERRORS) {
      log.debug("NSEC3 reached max. hash calculation errors");
      return new JustifiedSecStatus(
          SecurityStatus.BOGUS, DNSSEC_BOGUS, R.get("failed.nsec3.wc.hash_errors"));
    } else if (state.numCalc == MAX_NSEC3_CALCULATIONS) {
      log.debug("NSEC3 reached max. hash calculations");
      return new JustifiedSecStatus(SecurityStatus.UNCHECKED, -1, null);
    }

    // Case 5.
    // Due to forwarders, cnames, and other collating effects, we
    // can see the ordinary unsigned data from a zone beneath an
    // insecure delegation under an optout here */
    if (ce.ncNsec3 == null) {
      log.debug("No next closer NSEC3");
      return new JustifiedSecStatus(
          SecurityStatus.BOGUS, NSEC_MISSING, R.get("failed.nsec3.no_next"));
    }

    // We need to make sure that the covering NSEC3 is opt-out.
    if ((ce.ncNsec3.getFlags() & Flags.OPT_OUT) == 0) {
      if (qtype != Type.DS) {
        log.debug("Covering NSEC3 was not opt-out in an opt-out DS NOERROR/NODATA case");
        return new JustifiedSecStatus(
            SecurityStatus.BOGUS, DNSSEC_BOGUS, R.get("failed.nsec3.not_optout"));
      } else {
        log.debug(
            "Could not find matching NSEC3, nor matching wildcard, and qtype is not DS -- no more options");
        return new JustifiedSecStatus(
            SecurityStatus.BOGUS, NSEC_MISSING, R.get("failed.nsec3.not_found"));
      }
    }

    // RFC5155 section 9.2: if nc has optout then no AD flag set
    return new JustifiedSecStatus(SecurityStatus.INSECURE, -1, null);
  }

  /**
   * Prove that a positive wildcard match was appropriate (no direct match RRset).
   *
   * @param nsec3s The NSEC3 records to work with.
   * @param qname The qname that was matched to the wildcard.
   * @param zonename The name of the zone that the NSEC3s come from.
   * @param wildcard The purported wildcard that matched.
   * @param state State to keep track of NSEC3 hashes and calculation count.
   * @return {@link SecurityStatus#SECURE} if the NSEC3 records prove this case.
   */
  public SecurityStatus proveWildcard(
      List<SRRset> nsec3s, Name qname, Name zonename, Name wildcard, Nsec3ValidationState state) {
    if (nsec3s == null || nsec3s.isEmpty() || qname == null || wildcard == null) {
      return SecurityStatus.BOGUS;
    }

    // We know what the (purported) closest encloser is by just looking at
    // the supposed generating wildcard.
    CEResponse candidate = new CEResponse(new Name(wildcard, 1), null);

    // Now we still need to prove that the original data did not exist.
    // Otherwise, we need to show that the next closer name is covered.
    Name nextClosest = this.nextClosest(qname, candidate.closestEncloser);
    candidate.ncNsec3 = this.findCoveringNSEC3(nextClosest, zonename, nsec3s, state);

    if (candidate.ncNsec3 == null) {
      log.debug(
          "did not find a covering NSEC3 that covered the next closer name to {} from {} (derived from wildcard {})",
          qname,
          candidate.closestEncloser,
          wildcard);
      return SecurityStatus.BOGUS;
    }

    if ((candidate.ncNsec3.getFlags() & Flags.OPT_OUT) == Flags.OPT_OUT) {
      return SecurityStatus.INSECURE;
    }

    return SecurityStatus.SECURE;
  }

  /**
   * Prove that a DS response either had no DS, or wasn't a delegation point.
   *
   * <p>Fundamentally there are two cases here: normal NODATA and Opt-In NODATA.
   *
   * @param nsec3s The NSEC3 RRs to examine.
   * @param qname The name of the DS in question.
   * @param zonename The name of the zone that the NSEC3 RRs come from.
   * @param state State to keep track of NSEC3 hashes and calculation count.
   * @return SecurityStatus.SECURE if it was proven that there is no DS in a secure (i.e., not
   *     opt-in) way, {@link SecurityStatus#INSECURE} if there was no DS in an insecure (i.e.,
   *     opt-in) way, {@link SecurityStatus#INDETERMINATE} if it was clear that this wasn't a
   *     delegation point, and {@link SecurityStatus#BOGUS} if the proofs don't work out.
   */
  public SecurityStatus proveNoDS(
      List<SRRset> nsec3s, Name qname, Name zonename, Nsec3ValidationState state) {
    if (nsec3s == null || nsec3s.isEmpty()) {
      return SecurityStatus.BOGUS;
    }

    // Look for a matching NSEC3 to qname -- this is the normal NODATA case.
    NSEC3Record nsec3 = this.findMatchingNSEC3(qname, zonename, nsec3s, state);

    if (nsec3 != null) {
      // If the matching NSEC3 has the SOA bit set, it is from the wrong
      // zone (the child instead of the parent). If it has the DS bit set,
      // then we were lied to.
      if (nsec3.hasType(Type.SOA) || nsec3.hasType(Type.DS)) {
        return SecurityStatus.BOGUS;
      }

      // If the NSEC3 RR doesn't have the NS bit set, then this wasn't a
      // delegation point.
      if (!nsec3.hasType(Type.NS)) {
        return SecurityStatus.INDETERMINATE;
      }

      // Otherwise, this proves no DS.
      return SecurityStatus.SECURE;
    }

    // Otherwise, we are probably in the opt-out case.
    CEResponse ce = this.proveClosestEncloser(qname, zonename, nsec3s, state);
    if (ce.status != SecurityStatus.SECURE) {
      return SecurityStatus.BOGUS;
    }

    // If we had the closest encloser proof, then we need to check that the
    // covering NSEC3 was opt-in -- the proveClosestEncloser step already
    // checked to see if the closest encloser was a delegation or DNAME.
    if ((ce.ncNsec3.getFlags() & Flags.OPT_OUT) != Flags.OPT_OUT) {
      return SecurityStatus.BOGUS;
    }

    // RFC5155 section 9.2: if nc has optout then no AD flag set
    return SecurityStatus.INSECURE;
  }
}
