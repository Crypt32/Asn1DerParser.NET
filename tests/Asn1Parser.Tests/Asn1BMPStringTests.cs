using System;
using System.IO;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.Asn1Parser.Universal;

namespace Asn1Parser.Tests;

[TestClass]
public class Asn1BMPStringTests {
    [TestMethod]
    [DataRow("", "1E00")]
    [DataRow("A\u0416\u6F22", "1E06004104166F22")]
    [DataRow("\t\r\n", "1E060009000D000A")]
    [DataRow("e\u0301", "1E0400650301")]
    [DataRow("\uD7FF\uE000\uFFFD", "1E06D7FFE000FFFD")]
    public void EncodeAndDecode(String value, String hex) {
        Byte[] raw = Convert.FromHexString(hex);
        var encoded = new Asn1BMPString(value);
        Assert.AreEqual(value, encoded.Value);
        Assert.AreSequenceEqual(raw, encoded.GetRawDataAsMemory().ToArray());
        Assert.AreEqual(value, new Asn1BMPString(raw).Value);
        Assert.AreEqual(value, new Asn1BMPString(new Asn1Reader(raw)).Value);
        Assert.AreEqual(value, Asn1String.DecodeAnyString(raw).Value);
    }

    [TestMethod]
    public void EncodeRejectsSurrogates() {
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1BMPString("\uD800"));
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1BMPString("\uDC00"));
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1BMPString("\U0001F600"));
    }

    [TestMethod]
    [DataRow("\uFFFE")]
    [DataRow("\uFFFF")]
    public void EncodeRejectsInvalidBmpCells(String value) {
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1BMPString(value));
    }

    [TestMethod]
    [DataRow("1E03004100")]   // Odd payload length
    [DataRow("1E02D800")]     // High surrogate
    [DataRow("1E02DFFF")]     // Low surrogate
    [DataRow("1E04D83DDE00")] // Surrogate pair
    [DataRow("1E02FFFE")]
    [DataRow("1E02FFFF")]
    public void DecodeRejectsInvalidPayload(String hex) {
        Byte[] raw = Convert.FromHexString(hex);
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1BMPString(raw));
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1BMPString(new Asn1Reader(raw)));
        Assert.ThrowsExactly<InvalidDataException>(() => Asn1String.DecodeAnyString(raw));
    }

    [TestMethod]
    public void DecodeRejectsWrongTag() {
        Byte[] raw = [0x04, 0x02, 0x00, 0x41];
        Assert.ThrowsExactly<Asn1InvalidTagException>(() => new Asn1BMPString(raw));
    }
}
