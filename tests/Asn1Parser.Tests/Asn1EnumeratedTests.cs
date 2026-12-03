using System;
using System.IO;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser.Universal;

namespace Asn1Parser.Tests;

[TestClass]
public class Asn1EnumeratedTests {
    [TestMethod]
    [DataRow("0A0100", 0UL)]
    [DataRow("0A017F", 127UL)]
    [DataRow("0A020080", 128UL)]
    [DataRow("0A09008000000000000000", 1UL << 63)]
    [DataRow("0A0900FFFFFFFFFFFFFFFF", UInt64.MaxValue)]
    public void UsesMinimalEncodingAcrossUInt64Range(String hex, UInt64 expected) {
        Byte[] raw = Convert.FromHexString(hex);
        Assert.AreEqual(expected, new Asn1Enumerated(raw).Value);
        Assert.AreSequenceEqual(raw, new Asn1Enumerated(expected).GetRawDataAsMemory().ToArray());
    }

    [TestMethod]
    [DataRow("0A00")]
    [DataRow("0A02007F")]
    [DataRow("0A02FF80")]
    public void RejectsEmptyOrRedundantContent(String hex) {
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1Enumerated(Convert.FromHexString(hex)));
    }

    [TestMethod]
    [DataRow("0A0180")]
    [DataRow("0A01FF")]
    public void RejectsNegativeValues(String hex) {
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1Enumerated(Convert.FromHexString(hex)));
    }

    [TestMethod]
    public void ThrowsOverflowForValueAboveUInt64MaxValue() {
        Byte[] raw = Convert.FromHexString("0A09010000000000000000");

        Assert.ThrowsExactly<OverflowException>(() => new Asn1Enumerated(raw));
    }
}
