using System;
using System.IO;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;

namespace Asn1Parser.Tests;

[TestClass]
public class HexStringToBinaryTests {
    [TestMethod]
    [DataRow("0000 01 02 03", EncodingType.HexAddress)]
    [DataRow("0000 01 02 03 XYZ", EncodingType.HexAsciiAddress)]
    [DataRow(":01-02 03", EncodingType.Hex)]
    [DataRow("0102030405", EncodingType.HexRaw)]
    [DataRow("\t0102030405\r\n", EncodingType.HexRaw)]
    [DataRow("\u200301 02 03 XYZ", EncodingType.HexAscii)]
    [DataRow("01020304", EncodingType.Base64)]
    public void DetectsHexInputFormat(String input, EncodingType expected) {
        Assert.AreEqual(expected, AsnFormatter.TestInputString(input));
    }

    [TestMethod]
    [DataRow(" \t0x0000\t41\r\n 0X00001 42", EncodingType.HexAddress)]
    [DataRow("0000 41\r\n 0x00000010 42", EncodingType.HexAddress)]
    [DataRow("0000: 41\r\n 00000010:\t42", EncodingType.HexAddress)]
    [DataRow("0x0000:\t41\r\n 0X00001: 42", EncodingType.HexAddress)]
    [DataRow(" \t0x0000\t41\t!\r\n 0010 42   B", EncodingType.HexAsciiAddress)]
    [DataRow("0x0000: 41\tA\r\n 0010:\t42   B", EncodingType.HexAsciiAddress)]
    public void HexAddressPrefixSupportsAddressFormats(String input, EncodingType expected) {
        Byte[] bytes = { 0x41, 0x42 };
        Assert.AreEqual(expected, AsnFormatter.TestInputString(input));
        Assert.AreSequenceEqual(bytes, AsnFormatter.StringToBinary(input, expected));
        Assert.AreSequenceEqual(bytes, AsnFormatter.StringToBinary(input, EncodingType.HexAny));
    }

    [TestMethod]
    [DataRow("0x4142")]
    [DataRow("0x41424344")]
    [DataRow("0x000 41")]
    [DataRow("0x000000000 41")]
    [DataRow("0x0000:41")]
    [DataRow("0x0000:\r\n41")]
    [DataRow("0x0000 41\r\n42-43")]
    [DataRow("0x0000\t41\tABC")]
    public void HexAddressPrefixRequiresAValidAddressDump(String input) {
        Assert.AreEqual(EncodingType.Binary, AsnFormatter.TestInputString(input));
        Assert.ThrowsExactly<InvalidDataException>(() => AsnFormatter.StringToBinary(input, EncodingType.HexAny));
    }

    [TestMethod]
    [DataRow("0x414243", EncodingType.Base64)]
    [DataRow("0x 0000 41", EncodingType.Base64)]
    [DataRow("0x!\n-----BEGIN TEST-----\nAQID\n-----END TEST-----", EncodingType.Base64Header)]
    public void HexAddressPrefixDoesNotOverrideBase64Detection(String input, EncodingType expected) {
        Assert.AreEqual(expected, AsnFormatter.TestInputString(input));
        Assert.ThrowsExactly<InvalidDataException>(() => AsnFormatter.StringToBinary(input, EncodingType.HexAny));
    }

    [TestMethod]
    [DataRow("41 42   AB", "4142")]
    [DataRow("41 42\tAB", "4142")]
    [DataRow("41  42 ::", "4142")]
    [DataRow("41 42--", "4142")]
    [DataRow("41 20   A ", "4120")]
    [DataRow("20    ", "20")]
    [DataRow("20\t ", "20")]
    [DataRow("41 X\r42\tB\n20    \r\n", "414220")]
    public void HexAsciiUsesColumnBoundaryAndPreservesAsciiSpaces(String input, String expected) {
        Assert.AreSequenceEqual(Convert.FromHexString(expected), AsnFormatter.StringToBinary(input, EncodingType.HexAscii));
    }

    [TestMethod]
    [DataRow("01\t02")]
    [DataRow("41 42   A")]
    [DataRow("41 42   AB ")]
    [DataRow("20   ")]
    [DataRow("20\t  ")]
    [DataRow("41 42")]
    [DataRow("4142   AB")]
    [DataRow("41:42   AB")]
    [DataRow("00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10   .................")]
    public void HexAsciiRejectsInvalidColumnBoundariesOrLengths(String input) {
        Assert.ThrowsExactly<InvalidDataException>(() => AsnFormatter.StringToBinary(input, EncodingType.HexAscii));
    }

    [TestMethod]
    [DataRow("fff0: 41 42   AB\r\n \t0x10000:\t20    ")]
    [DataRow("fff0\t41 42\tAB\r0x10000\t20\t ")]
    [DataRow("fff0 41 42 ::\n0x10000 20    ")]
    public void HexAsciiAddressUsesBothColumnBoundaries(String input) {
        Assert.AreSequenceEqual(new Byte[] { 0x41, 0x42, 0x20 }, AsnFormatter.StringToBinary(input, EncodingType.HexAsciiAddress));
    }

    [TestMethod]
    [DataRow("41    A")]
    [DataRow("000 41    A")]
    [DataRow("000000000 41    A")]
    [DataRow("0000:\n41    A")]
    [DataRow("0000 41    A\r\n42    B")]
    [DataRow("0000 41    A\r\n0010 42")]
    [DataRow("0000\t41\tAB")]
    public void HexAsciiAddressRequiresAnAddressAndAsciiOnEveryRow(String input) {
        Assert.ThrowsExactly<InvalidDataException>(() => AsnFormatter.StringToBinary(input, EncodingType.HexAsciiAddress));
    }

    [TestMethod]
    [DataRow("fff0 0a", "10000\tB1", "\r")]
    [DataRow("001000 0a", "0010010\tB1", "\n")]
    [DataRow("00000000 0a", "00000010\tB1", "\r\n")]
    [DataRow("0000 0a", "0001 B1", "\r\n \t\r\n")]
    public void HexAddressAcceptsIndentedAddressesAndShortRows(String first, String second, String lineBreak) {
        String input = $"\u2003\t{first} \t{lineBreak} \t{second}\u00a0";
        Assert.AreSequenceEqual(new Byte[] { 0x0a, 0xb1 }, AsnFormatter.StringToBinary(input, EncodingType.HexAddress));
    }

    [TestMethod]
    [DataRow("0000")]
    [DataRow("0000 \t")]
    [DataRow("0000\r\n 0a")]
    [DataRow("0000 0a\n0010")]
    [DataRow("000 0a")]
    [DataRow("000000000 0a")]
    [DataRow("0000:0a")]
    [DataRow("0000:: 0a")]
    [DataRow("0000 0 a")]
    [DataRow("0000 0aB1")]
    [DataRow("0000 0a --")]
    [DataRow("0000 0a 0010 B1")]
    [DataRow("0000 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f0010 10")]
    [DataRow("0000 00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10")]
    public void HexAddressRejectsMalformedRows(String input) {
        Assert.ThrowsExactly<InvalidDataException>(() => AsnFormatter.StringToBinary(input, EncodingType.HexAddress));
    }

    [TestMethod]
    public void HexAddressAcceptsSixteenOctetsAndMixedSeparators() {
        const String input = "00000000\t00 01 02 03 04 05 06 07  08 09 0a 0b 0c 0d 0e 0f\r\n00000010\t10 :-\t 11";
        Byte[] expected = Convert.FromHexString("000102030405060708090A0B0C0D0E0F1011");
        Assert.AreSequenceEqual(expected, AsnFormatter.StringToBinary(input, EncodingType.HexAddress));
        Assert.AreEqual(EncodingType.HexAddress, AsnFormatter.TestInputString(input));
    }

    [TestMethod]
    [DataRow("0aB1")]
    [DataRow("\t 0aB1\r\n")]
    [DataRow("\u20030aB1\u00a0")]
    public void HexRawAcceptsContiguousOctets(String input) {
        Assert.AreSequenceEqual(new Byte[] { 0x0a, 0xb1 }, AsnFormatter.StringToBinary(input, EncodingType.HexRaw));
    }

    [TestMethod]
    [DataRow("0a B1")]
    [DataRow("0a-B1")]
    [DataRow("0a:B1")]
    [DataRow("0a\nB1")]
    [DataRow("\u2003\t0a :-\r\n B1\u00a0")]
    [DataRow(":0a--B1:")]
    public void OnlyHexAcceptsOctetSeparators(String input) {
        Assert.ThrowsExactly<InvalidDataException>(() => AsnFormatter.StringToBinary(input, EncodingType.HexRaw));
        Assert.AreSequenceEqual(new Byte[] { 0x0a, 0xb1 }, AsnFormatter.StringToBinary(input, EncodingType.Hex));
    }

    [TestMethod]
    [DataRow("0a")]
    [DataRow(":0a-")]
    [DataRow(":-")]
    [DataRow("0aB1")]
    [DataRow(":0aB1-")]
    [DataRow("012 34567")]
    [DataRow("0a B102f")]
    [DataRow("0a B10 2")]
    [DataRow("0 aB")]
    [DataRow("0a B")]
    [DataRow("0a,B1")]
    public void HexRequiresDelimitedGroupsOfCompleteOctets(String input) {
        Assert.ThrowsExactly<InvalidDataException>(() => AsnFormatter.StringToBinary(input, EncodingType.Hex));
    }

    [TestMethod]
    [DataRow("0a B10203")]
    [DataRow("0aB1 0203")]
    [DataRow(":0a--B102:\t03")]
    [DataRow("0a\nB102 03")]
    public void HexAllowsJoinedOctetsInAnyGroup(String input) {
        Assert.AreSequenceEqual(new Byte[] { 0x0a, 0xb1, 0x02, 0x03 }, AsnFormatter.StringToBinary(input, EncodingType.Hex));
    }

    [TestMethod]
    public void DetectsHexWithJoinedOctetsInEachGroup() {
        Assert.AreEqual(EncodingType.Hex, AsnFormatter.TestInputString("0123-4567-abcd"));
    }

    [TestMethod]
    [DataRow(EncodingType.Hex)]
    [DataRow(EncodingType.HexAny)]
    public void DecodesGroupedHexWithoutDiscardingTheFirstGroup(EncodingType encoding) {
        Assert.AreSequenceEqual(Convert.FromHexString("01234567ABCD"), AsnFormatter.StringToBinary("0123 4567 abcd", encoding));
    }

    [TestMethod]
    public void HexAnyDecodesContiguousOctets() {
        Assert.AreSequenceEqual(new Byte[] { 1, 2, 3, 4, 5 }, AsnFormatter.StringToBinary("0102030405", EncodingType.HexAny));
    }

    [TestMethod]
    [DataRow("0aB")]
    [DataRow("0aG1")]
    [DataRow(":0aB1")]
    [DataRow("0aB1-")]
    public void HexRawRejectsMalformedInput(String input) {
        Assert.ThrowsExactly<InvalidDataException>(() => AsnFormatter.StringToBinary(input, EncodingType.HexRaw));
    }
}
