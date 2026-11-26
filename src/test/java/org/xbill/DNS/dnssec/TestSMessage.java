// SPDX-License-Identifier: BSD-3-Clause
package org.xbill.DNS.dnssec;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.xbill.DNS.AAAARecord;
import org.xbill.DNS.ARecord;
import org.xbill.DNS.DClass;
import org.xbill.DNS.Message;
import org.xbill.DNS.Name;
import org.xbill.DNS.OPTRecord;
import org.xbill.DNS.Record;
import org.xbill.DNS.Section;
import org.xbill.DNS.TextParseException;
import org.xbill.DNS.Type;

class TestSMessage {
  @ParameterizedTest
  @ValueSource(ints = {-1, 4, 100})
  void testGetUndefinedSection(int section) {
    SMessage m = new SMessage(0, null);
    assertThatExceptionOfType(IllegalArgumentException.class)
        .isThrownBy(() -> m.getSectionRRsets(section));
  }

  @Test
  void testGetEmptySection() {
    SMessage m = new SMessage(0, null);
    List<SRRset> sets = m.getSectionRRsets(Section.ANSWER);
    assertThat(sets).isEmpty();
  }

  @Test
  void testGetQuestion() {
    Record q = Record.newRecord(Name.root, Type.A, DClass.IN);
    SMessage m = new SMessage(0, q);
    List<SRRset> sets = m.getSectionRRsets(Section.QUESTION);
    assertThat(sets).containsExactly(new SRRset(q));
  }

  @Test
  void opt() {
    Record q = Record.newRecord(Name.root, Type.A, DClass.IN);
    Record opt = new OPTRecord(4096, 0, 0);
    Message m = new Message();
    m.addRecord(q, Section.QUESTION);
    m.addRecord(opt, Section.ADDITIONAL);
    assertThat(m.getOPT()).isEqualTo(opt);
    SMessage sm = new SMessage(m);
    assertThat(sm.getSectionRRsets(Section.ADDITIONAL, Type.OPT)).containsExactly(new SRRset(opt));
  }

  @Test
  void testGetEmptySectionByType() {
    SMessage m = new SMessage(0, null);
    List<SRRset> sets = m.getSectionRRsets(Section.ANSWER, Type.A);
    assertThat(sets).isEmpty();
  }

  @Test
  void testGetSectionByType() throws UnknownHostException {
    Message m = new Message();
    Record r1 =
        new ARecord(Name.root, DClass.IN, 0, InetAddress.getByAddress(new byte[] {0, 0, 0, 0}));
    m.addRecord(r1, Section.ANSWER);
    Record r2 =
        new AAAARecord(
            Name.root,
            DClass.IN,
            0,
            InetAddress.getByAddress(new byte[] {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1}));
    m.addRecord(r2, Section.ANSWER);
    SMessage sm = new SMessage(m);
    List<SRRset> result = sm.getSectionRRsets(Section.ANSWER, Type.A);
    assertThat(result).hasSize(1);
    assertThat(result.get(0).getType()).isEqualTo(Type.A);
  }

  @Test
  void testRecordCountForQuestionIsOne() {
    SMessage m = new SMessage(0, null);
    int count = m.getCount(Section.QUESTION);
    assertThat(count).isOne();
  }

  @Test
  void testRecordCountForEmptySectionIsZero() {
    SMessage m = new SMessage(0, null);
    int count = m.getCount(Section.ADDITIONAL);
    assertThat(count).isZero();
  }

  @Test
  void testRecordCountForIsValid() throws UnknownHostException {
    Message m = new Message();
    m.addRecord(
        new ARecord(Name.root, DClass.IN, 0, InetAddress.getByAddress(new byte[] {0, 0, 0, 0})),
        Section.ANSWER);
    SMessage sm = new SMessage(m);
    int count = sm.getCount(Section.ANSWER);
    assertThat(count).isOne();
  }

  @Test
  void testAnswerSectionSearchFound() throws UnknownHostException {
    Message m = new Message();
    Record r =
        new ARecord(Name.root, DClass.IN, 0, InetAddress.getByAddress(new byte[] {0, 0, 0, 0}));
    m.addRecord(r, Section.ANSWER);
    SMessage sm = new SMessage(m);
    SRRset result = sm.findAnswerRRset(Name.root, Type.A, DClass.IN);
    assertThat(result.first()).isEqualTo(r);
  }

  @Test
  void testAnswerSectionSearchNotFoundDifferentClass() throws UnknownHostException {
    Message m = new Message();
    Record r =
        new ARecord(Name.root, DClass.IN, 0, InetAddress.getByAddress(new byte[] {0, 0, 0, 0}));
    m.addRecord(r, Section.ANSWER);
    SMessage sm = new SMessage(m);
    SRRset result = sm.findAnswerRRset(Name.root, Type.A, DClass.CH);
    assertThat(result).isNull();
  }

  @Test
  void testAnswerSectionSearchNotFoundDifferentType() throws UnknownHostException {
    Message m = new Message();
    Record r =
        new ARecord(Name.root, DClass.IN, 0, InetAddress.getByAddress(new byte[] {0, 0, 0, 0}));
    m.addRecord(r, Section.ANSWER);
    SMessage sm = new SMessage(m);
    SRRset result = sm.findAnswerRRset(Name.root, Type.MX, DClass.IN);
    assertThat(result).isNull();
  }

  @Test
  void testAnswerSectionSearchNotFoundDifferentName()
      throws UnknownHostException, TextParseException {
    Message m = new Message();
    Record r =
        new ARecord(
            Name.fromString("asdf."),
            DClass.IN,
            0,
            InetAddress.getByAddress(new byte[] {0, 0, 0, 0}));
    m.addRecord(r, Section.ANSWER);
    SMessage sm = new SMessage(m);
    SRRset result = sm.findAnswerRRset(Name.root, Type.MX, DClass.IN);
    assertThat(result).isNull();
  }
}
