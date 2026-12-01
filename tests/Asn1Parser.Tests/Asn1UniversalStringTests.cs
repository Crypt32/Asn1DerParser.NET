using System;
using System.IO;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.Asn1Parser.Universal;

namespace Asn1Parser.Tests;

[TestClass]
public class Asn1UniversalStringTests {
    [TestMethod]
    [DataRow("", "1C00")]
    [DataRow("A\u0416\u6F22\U0001F600", "1C10000000410000041600006F220001F600")]
    [DataRow("\uD7FF\uE000\uFFFD\U00010000", "1C100000D7FF0000E0000000FFFD00010000")]
    [DataRow("\U0010FFFD", "1C040010FFFD")]
    [DataRow("e\u0301", "1C080000006500000301")]
    public void EncodeAndDecode(String value, String hex) {
        Byte[] raw = Convert.FromHexString(hex);
        var encoded = new Asn1UniversalString(value);
        Assert.AreEqual(value, encoded.Value);
        Assert.AreSequenceEqual(raw, encoded.GetRawDataAsMemory().ToArray());
        Assert.AreEqual(value, new Asn1UniversalString(raw).Value);
        Assert.AreEqual(value, new Asn1UniversalString(new Asn1Reader(raw)).Value);
        Assert.AreEqual(value, Asn1String.DecodeAnyString(raw).Value);
    }

    [TestMethod]
    public void EncodeRejectsUnpairedSurrogates() {
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1UniversalString("\uD800"));
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1UniversalString("\uDC00"));
    }

    [TestMethod]
    [DataRow("1C0100")]
    [DataRow("1C020000")]
    [DataRow("1C0700000041000000")] // Incomplete code point after a valid one
    [DataRow("1C040000D800")]       // High surrogate
    [DataRow("1C040000DFFF")]       // Low surrogate
    [DataRow("1C0400110000")]       // Above U+10FFFF
    [DataRow("1C0441000000")]       // U+0041 in little-endian order
    public void DecodeRejectsInvalidPayload(String hex) {
        Byte[] raw = Convert.FromHexString(hex);
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1UniversalString(raw));
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1UniversalString(new Asn1Reader(raw)));
        Assert.ThrowsExactly<InvalidDataException>(() => Asn1String.DecodeAnyString(raw));
    }

    [TestMethod]
    public void DecodeRejectsWrongTag() {
        Byte[] raw = [0x04, 0x04, 0x00, 0x00, 0x00, 0x41];
        Assert.ThrowsExactly<Asn1InvalidTagException>(() => new Asn1UniversalString(raw));
    }
}
