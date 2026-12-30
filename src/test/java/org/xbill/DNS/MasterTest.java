// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.xbill.DNS.DNSSEC.DNSSECException;

class MasterTest {

  /**
   * Parse the <a href="https://www.internic.net/domain/root.zone">root zone file</a> to validate
   * that we understand all record types.
   */
  @Test
  @Tag("slow")
  void testRootZoneFile() throws IOException, DNSSECException {
    List<Record> records = new ArrayList<>(26000);
    Map<String, RRset> rrSets = new HashMap<>(13000);
    try (Master zone = new Master(MasterTest.class.getResourceAsStream("/root.zone"))) {
      Record r;
      while ((r = zone.nextRecord()) != null) {
        records.add(r);
        String key =
            r.getName()
                + "/"
                + (r.getType() == Type.RRSIG ? ((RRSIGRecord) r).getTypeCovered() : r.getType());
        RRset set = rrSets.computeIfAbsent(key, n -> new RRset());
        set.addRR(r);
        assertThat(r.getClass().isInstance(EmptyRecord.class))
            .as("EmptyRecord type check")
            .isFalse();
        assertThat(Type.string(r.getType())).isNotEqualTo(Integer.toString(r.getType()));
      }
    }

    assertThat(records).hasSize(25097);

    // Test the signatures
    DNSKEYRecord[] keys =
        records.stream()
            .filter(r -> r.getName().equals(Name.root) && r.getType() == Type.DNSKEY)
            .map(r -> (DNSKEYRecord) r)
            .toArray(DNSKEYRecord[]::new);
    for (RRset set : rrSets.values()) {
      for (RRSIGRecord sig : set.sigs()) {
        int verifyCount = 0;
        for (DNSKEYRecord key : keys) {
          if (key.getFootprint() == sig.getFootprint()) {
            DNSSEC.verify(set, sig, key, Instant.parse("2023-11-05T19:50:00Z"));
            verifyCount++;
          }
        }
        assertThat(verifyCount).isEqualTo(set.sigs().size());
      }
    }
  }

  @Test
  void nextRecord() throws IOException {
    Name exampleComName = Name.fromConstantString("example.com.");
    try (Master zone = new Master(MasterTest.class.getResourceAsStream("/zonefileEx1"))) {
      zone.expandGenerate(false);
      Record rr = zone.nextRecord();
      assertThat(rr.getType()).isEqualTo(Type.SOA);
      rr = zone.nextRecord();
      assertThat(rr.getType()).isEqualTo(Type.NS);
      rr = zone.nextRecord();
      assertThat(rr.getType()).isEqualTo(Type.MX);

      rr = zone.nextRecord();
      // test special '@' resolves name correctly
      assertThat(rr.getName()).isEqualTo(exampleComName);

      rr = zone.nextRecord();
      // test relative host become absolute
      assertThat(rr.getAdditionalName()).isEqualTo(Name.fromConstantString("mail3.example.com."));

      rr = zone.nextRecord();
      assertThat(rr.getType()).isEqualTo(Type.A);

      rr = zone.nextRecord();
      assertThat(rr.getType()).isEqualTo(Type.AAAA);

      rr = zone.nextRecord();
      assertThat(rr.getType()).isEqualTo(Type.CNAME);

      rr = zone.nextRecord();
      assertThat(rr).isNull();
      // $GENERATE directive is last in zonefile
      assertThat(zone.generators().hasNext()).isTrue();
    }
  }

  @Test
  void nextEntry() throws IOException {
    Name exampleComName = Name.fromConstantString("example.com.");
    try (Master zone = new Master(MasterTest.class.getResourceAsStream("/zonefileEx1"))) {
      zone.expandGenerate(false);

      Master.ZoneFileEntry zfe = zone.nextEntry();
      assertThat(zfe.getRecord().getType()).isEqualTo(Type.SOA);
      assertThat(zfe.getOrigin()).isEqualTo(exampleComName);

      zfe = zone.nextEntry();
      assertThat(zfe.getRecord().getType()).isEqualTo(Type.NS);
      assertThat(zfe.getRecord().getName()).isEqualTo(exampleComName);
      assertThat(zfe.getRecord().getAdditionalName()).isEqualTo(new Name("ns", exampleComName));
      assertThat(zfe.getOrigin()).isEqualTo(exampleComName);

      zfe = zone.nextEntry();
      assertThat(zfe.getRecord().getType()).isEqualTo(Type.MX);
      assertThat(zfe.getRecord().getName()).isEqualTo(exampleComName);
      assertThat(zfe.getRecord().getAdditionalName()).isEqualTo(new Name("mail", exampleComName));
      assertThat(zfe.getOrigin()).isEqualTo(exampleComName);

      // test special '@' resolves name correctly
      zfe = zone.nextEntry();
      assertThat(zfe.getRecord().getType()).isEqualTo(Type.MX);
      assertThat(zfe.getRecord().getName()).isEqualTo(exampleComName);
      assertThat(zfe.getRecord().getAdditionalName()).isEqualTo(new Name("mail2", exampleComName));
      assertThat(zfe.getOrigin()).isEqualTo(exampleComName);

      // test relative host become absolute
      zfe = zone.nextEntry();
      assertThat(zfe.getRecord().getType()).isEqualTo(Type.MX);
      assertThat(zfe.getRecord().getName()).isEqualTo(exampleComName);
      assertThat(zfe.getRecord().getAdditionalName())
          .isEqualTo((new Name("mail3", exampleComName)));
      assertThat(zfe.getOrigin()).isEqualTo(exampleComName);

      zfe = zone.nextEntry();
      assertThat(zfe.getRecord().getType()).isEqualTo(Type.A);
      assertThat(zfe.getRecord().getName()).isEqualTo(exampleComName);
      assertThat(zfe.getOrigin()).isEqualTo(exampleComName);

      zfe = zone.nextEntry();
      assertThat(zfe.getRecord().getType()).isEqualTo(Type.AAAA);
      assertThat(zfe.getRecord().getName()).isEqualTo(exampleComName);
      assertThat(zfe.getOrigin()).isEqualTo(exampleComName);

      zfe = zone.nextEntry();
      assertThat(zfe.getRecord().getType()).isEqualTo(Type.CNAME);
      assertThat(zfe.getRecord().getName()).isEqualTo(new Name("www", exampleComName));
      assertThat(zfe.getRecord().getAdditionalName()).isEqualTo(exampleComName);
      assertThat(zfe.getOrigin()).isEqualTo(exampleComName);

      zfe = zone.nextEntry();
      assertThat(zfe).isNull();
      // $GENERATE directive is last in zonefile
      assertThat(zone.generators().hasNext()).isTrue();
    }
  }

  @Test
  void nextEntryTwoOrigins() throws IOException {
    Name origin1ExampleNet = Name.fromConstantString("example.net.");
    Name origin2IpaAmsExampleNet = Name.fromConstantString("ipa1.ams1.example.net.");
    try (Master zone = new Master(MasterTest.class.getResourceAsStream("/zonefileEx4"))) {
      Master.ZoneFileEntry zfe = zone.nextEntry();
      assertThat(zfe.getRecord().getType()).isEqualTo(Type.CNAME);
      assertThat(zfe.getRecord().getName()).isEqualTo(new Name("ipa1.ams1", origin1ExampleNet));
      assertThat(zfe.getRecord().getAdditionalName())
          .isEqualTo(new Name("s5-0-0-4-0.ipa1.ams1", origin1ExampleNet));
      assertThat(zfe.getOrigin()).isEqualTo(origin1ExampleNet);

      zfe = zone.nextEntry();
      assertThat(zfe.getRecord().getType()).isEqualTo(Type.A);
      assertThat(zfe.getRecord().getName())
          .isEqualTo(new Name("s5-0-0-1-0", origin2IpaAmsExampleNet));
      assertThat(zfe.getOrigin()).isEqualTo(origin2IpaAmsExampleNet);

      zfe = zone.nextEntry();
      assertThat(zfe).isNull();
    }
  }

  @Test
  void includeDirective() throws IOException, URISyntaxException {
    try (Master zone =
        new Master(
            Paths.get(MasterTest.class.getResource("/zonefileIncludeDirective").toURI())
                .toString())) {
      Record rr = zone.nextRecord();
      assertThat(rr.getType()).isEqualTo(Type.SOA);
    }
  }

  @Test
  void includeDirectiveComment() throws IOException, URISyntaxException {
    try (Master zone =
        new Master(
            Paths.get(MasterTest.class.getResource("/zonefileIncludeDirectiveComment").toURI())
                .toString())) {
      Record rr = zone.nextRecord();
      assertThat(rr.getType()).isEqualTo(Type.SOA);
    }
  }

  @Test
  void relativeIncludeDirectiveViaStream() throws IOException {
    try (InputStream is = MasterTest.class.getResourceAsStream("/zonefileIncludeDirective");
        Master m = new Master(is)) {
      assertThatExceptionOfType(TextParseException.class).isThrownBy(m::nextRecord);
    }
  }

  @Test
  void relativeOriginDirective() throws IOException {
    String zone =
        "$ORIGIN sub\n"
            + "a 3600 IN A 192.0.2.1\n"
            + "$ORIGIN other.\n"
            + "b 3600 IN A 192.0.2.2\n";
    try (Master master =
        new Master(
            new ByteArrayInputStream(zone.getBytes(StandardCharsets.US_ASCII)),
            Name.fromConstantString("example.com."))) {
      assertThat(master.nextRecord().getName())
          .isEqualTo(Name.fromConstantString("a.sub.example.com."));
      assertThat(master.nextRecord().getName()).isEqualTo(Name.fromConstantString("b.other."));
    }
  }

  @Test
  void relativeIncludeOrigin(@TempDir Path dir) throws IOException {
    Files.write(
        dir.resolve("included"), "a 3600 IN A 192.0.2.1\n".getBytes(StandardCharsets.US_ASCII));
    Path zoneFilePath = dir.resolve("zone");
    Files.write(zoneFilePath, "$INCLUDE included sub\n".getBytes(StandardCharsets.US_ASCII));
    try (Master zone =
        new Master(zoneFilePath.toString(), Name.fromConstantString("example.com."))) {
      assertThat(zone.nextRecord().getName())
          .isEqualTo(Name.fromConstantString("a.sub.example.com."));
    }
  }

  @Test
  void includeDirectiveDisabled() throws IOException {
    try (InputStream is = MasterTest.class.getResourceAsStream("/zonefileIncludeDirective");
        Master m = new Master(is)) {
      m.disableIncludes();
      assertThat(m.nextRecord()).isNull();
    }
  }

  @Test
  void includeDirectiveDisabledStrict() throws IOException {
    try (InputStream is = MasterTest.class.getResourceAsStream("/zonefileIncludeDirective");
        Master m = new Master(is)) {
      m.disableIncludes(true);
      assertThatExceptionOfType(TextParseException.class).isThrownBy(m::nextRecord);
    }
  }

  @Test
  void includeDirectiveDisabledComment() throws IOException {
    try (InputStream is = MasterTest.class.getResourceAsStream("/zonefileIncludeDirectiveComment");
        Master m = new Master(is)) {
      m.disableIncludes();
      assertThat(m.nextRecord()).isNull();
    }
  }

  @Test
  void expandGenerated() throws IOException {
    try (Master zone = new Master(MasterTest.class.getResourceAsStream("/zonefileEx1"))) {
      zone.expandGenerate(true);
      // until we get to the generator directive, it's empty
      assertThat(zone.generators().hasNext()).isFalse();
      Record rr = skipTo(zone, Type.PTR);
      assertThat(zone.generators().hasNext()).isTrue();
      assertThat(rr.getType()).isEqualTo(Type.PTR);
      assertThat(((PTRRecord) rr).getTarget())
          .isEqualTo(Name.fromConstantString("host-1.dsl.example.com."));
    }
  }

  @Test
  void invalidGenRange() {
    try (Master zone = new Master(new ByteArrayInputStream("$GENERATE 3-1".getBytes()))) {
      TextParseException thrown =
          assertThatExceptionOfType(TextParseException.class).isThrownBy(zone::nextRecord).actual();
      assertThat(thrown.getMessage()).contains("Invalid $GENERATE range specifier: 3-1");
    }
  }

  @Test
  void invalidGenType() {
    try (Master zone =
        new Master(
            new ByteArrayInputStream(
                "$TTL 1h\n$GENERATE 1-3 example.com. MX 10 mail.example.com.".getBytes()))) {
      TextParseException thrown =
          assertThatExceptionOfType(TextParseException.class).isThrownBy(zone::nextRecord).actual();
      assertThat(thrown.getMessage()).contains("$GENERATE does not support MX records");
    }
  }

  @Test
  void invalidGenerateRangeSpecifier() {
    try (Master zone = new Master(new ByteArrayInputStream("$GENERATE 1to20".getBytes()))) {
      TextParseException thrown =
          assertThatExceptionOfType(TextParseException.class).isThrownBy(zone::nextRecord).actual();
      assertThat(thrown.getMessage()).contains("Invalid $GENERATE range specifier");
    }
  }

  @Test
  void invalidDirective() {
    try (Master zone = new Master(new ByteArrayInputStream("$INVALID".getBytes()))) {
      TextParseException thrown =
          assertThatExceptionOfType(TextParseException.class).isThrownBy(zone::nextRecord).actual();
      assertThat(thrown.getMessage()).contains("Invalid directive: $INVALID");
    }
  }

  @Test
  void omittedTtlUsesDefaultOrPreviousRecord() throws IOException {
    String zone =
        "a.example. 300 IN A 192.0.2.1\n"
            + "b.example. IN A 192.0.2.2\n"
            + "$TTL 600\n"
            + "c.example. 120 IN A 192.0.2.3\n"
            + "d.example. A 192.0.2.4\n";
    try (Master master =
        new Master(new ByteArrayInputStream(zone.getBytes(StandardCharsets.US_ASCII)))) {
      assertThat(master.nextRecord().getTTL()).isEqualTo(300);
      assertThat(master.nextRecord().getTTL()).isEqualTo(300);
      assertThat(master.nextRecord().getTTL()).isEqualTo(120);
      assertThat(master.nextRecord().getTTL()).isEqualTo(600);
    }
  }

  @Test
  void omittedTtlOnSoaUsesMinimumForFollowingRecord() throws IOException {
    String zone =
        "example. IN SOA ns.example. hostmaster.example. 1 2 3 4 500\n"
            + "www.example. IN A 192.0.2.1\n";
    try (Master master =
        new Master(new ByteArrayInputStream(zone.getBytes(StandardCharsets.US_ASCII)))) {
      assertThat(master.nextRecord().getTTL()).isEqualTo(500);
      assertThat(master.nextRecord().getTTL()).isEqualTo(500);
    }
  }

  @Test
  void missingTTL() {
    try (Master zone = new Master(new ByteArrayInputStream("example.com. IN NS ns".getBytes()))) {
      TextParseException thrown =
          assertThatExceptionOfType(TextParseException.class).isThrownBy(zone::nextRecord).actual();
      assertThat(thrown.getMessage()).contains("missing TTL");
    }
  }

  @Test
  void invalidType() {
    try (Master zone = new Master(new ByteArrayInputStream("example.com. IN INVALID".getBytes()))) {
      TextParseException thrown =
          assertThatExceptionOfType(TextParseException.class).isThrownBy(zone::nextRecord).actual();
      assertThat(thrown.getMessage()).contains("Invalid type");
    }
  }

  @Test
  void noOwner() {
    try (Master zone = new Master(new ByteArrayInputStream(" \n ^".getBytes()))) {
      TextParseException thrown =
          assertThatExceptionOfType(TextParseException.class).isThrownBy(zone::nextRecord).actual();
      assertThat(thrown.getMessage()).contains("no owner");
    }
  }

  @Test
  void invalidOriginNotAbsolute_ctorInputStream() {
    Name notAbsoluteName = Name.fromConstantString("notabsolute");
    RelativeNameException thrown =
        assertThatExceptionOfType(RelativeNameException.class)
            .isThrownBy(() -> new Master((InputStream) null, notAbsoluteName))
            .actual();
    assertThat(thrown.getMessage()).contains("'notabsolute' is not an absolute name");
  }

  @Test
  void invalidOriginNotAbsolute_ctorString() {
    Name notAbsoluteName = Name.fromConstantString("notabsolute");
    RelativeNameException thrown =
        assertThatExceptionOfType(RelativeNameException.class)
            .isThrownBy(() -> new Master("zonefileEx1", notAbsoluteName))
            .actual();
    assertThat(thrown.getMessage()).contains("'notabsolute' is not an absolute name");
  }

  private Record skipTo(Master master, int type) throws IOException {
    Record r;
    do {
      r = master.nextRecord();
    } while (r != null && r.getType() != type);
    return r;
  }
}
