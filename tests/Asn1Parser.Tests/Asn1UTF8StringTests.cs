using System;
using System.IO;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.Asn1Parser.Universal;

namespace Asn1Parser.Tests;

[TestClass]
public class Asn1UTF8StringTests {
    [TestMethod]
    public void DecodeAnyStringRejectsExcludedTag() {
        Byte[] raw = [0x0C, 0x01, 0x41];

        Asn1InvalidTagException exception = Assert.ThrowsExactly<Asn1InvalidTagException>(
            () => Asn1String.DecodeAnyString(raw, [Asn1Type.PrintableString]));

        Assert.AreEqual(0, exception.Offset);
        Assert.AreEqual(Asn1ErrorCode.BadTag, exception.ErrorCode);
        Assert.IsInstanceOfType<Asn1UTF8String>(Asn1String.DecodeAnyString(raw, [Asn1Type.UTF8String]));
    }

    [TestMethod]
    [DataRow("", "0C00")]
    [DataRow("A\0", "0C024100")]
    [DataRow("\u00E9", "0C02C3A9")]
    [DataRow("e\u0301", "0C0365CC81")]
    [DataRow("\u0416", "0C02D096")]
    [DataRow("\u6F22", "0C03E6BCA2")]
    [DataRow("\U0001F600", "0C04F09F9880")]
    [DataRow("\U0010FFFF", "0C04F48FBFBF")]
    [DataRow("\uFFFD", "0C03EFBFBD")]
    [DataRow("\uFEFFA", "0C04EFBBBF41")]
    public void EncodeAndDecode(String value, String hex) {
        Byte[] raw = Convert.FromHexString(hex);
        var encoded = new Asn1UTF8String(value);
        Assert.AreEqual(value, encoded.Value);
        Assert.AreSequenceEqual(raw, encoded.GetRawDataAsMemory().ToArray());
        Assert.AreEqual(value, new Asn1UTF8String(raw).Value);
        Assert.AreEqual(value, new Asn1UTF8String(new Asn1Reader(raw)).Value);
        Assert.AreEqual(value, Asn1String.DecodeAnyString(raw).Value);
    }

    [TestMethod]
    public void EncodeRejectsUnpairedSurrogates() {
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1UTF8String("\uD800"));
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1UTF8String("\uDC00"));
    }

    [TestMethod]
    [DataRow("0C0180")]       // Stray continuation byte
    [DataRow("0C02E282")]     // Truncated sequence
    [DataRow("0C02C341")]     // Invalid continuation byte
    [DataRow("0C02C080")]     // Overlong encoding
    [DataRow("0C03EDA080")]   // Surrogate
    [DataRow("0C04F4908080")] // Above U+10FFFF
    public void DecodeRejectsMalformedUtf8(String hex) {
        Byte[] raw = Convert.FromHexString(hex);
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1UTF8String(raw));
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1UTF8String(new Asn1Reader(raw)));
        Assert.ThrowsExactly<InvalidDataException>(() => Asn1String.DecodeAnyString(raw));
    }

    [TestMethod]
    public void DecodeRejectsWrongTag() {
        Byte[] raw = [0x16, 0x01, 0x41];
        Assert.ThrowsExactly<Asn1InvalidTagException>(() => new Asn1UTF8String(raw));
    }
}
