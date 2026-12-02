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
    [DataRow(":01 02 03 XYZ", EncodingType.HexAscii)]
    [DataRow("01020304", EncodingType.Base64)]
    public void DetectsHexInputFormat(String input, EncodingType expected) {
        Assert.AreEqual(expected, AsnFormatter.TestInputString(input));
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
    [DataRow("0aB1 02")]
    [DataRow("0a B102")]
    [DataRow("0 aB")]
    [DataRow("0a B")]
    [DataRow("0a,B1")]
    public void HexRequiresDelimitedCompleteOctets(String input) {
        Assert.ThrowsExactly<InvalidDataException>(() => AsnFormatter.StringToBinary(input, EncodingType.Hex));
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
