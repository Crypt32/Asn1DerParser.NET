using System;
using System.Formats.Asn1;
using System.IO;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.Asn1Parser.Universal;
using ParserReader = SysadminsLV.Asn1Parser.Asn1Reader;

namespace Asn1Parser.Tests;

[TestClass]
public class Asn1TeletexStringTests {
    [TestMethod]
    [DataRow("")]
    [DataRow("A?$")]
    [DataRow("\u00A4\u00E9\U0001F600")]
    public void CompatibilityEncodingMatchesDotNet(String value) {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteCharacterString(UniversalTagNumber.T61String, value);
        var encoded = new Asn1TeletexString(value);
        Assert.AreEqual(value, encoded.Value);
        Assert.AreSequenceEqual(writer.Encode(), encoded.GetRawDataAsMemory().ToArray());
    }

    [TestMethod]
    [DataRow("1400", "")]
    [DataRow("140124", "$")]
    [DataRow("1402C3A9", "\u00E9")]
    [DataRow("1401E9", "\u00E9")]
    [DataRow("1403C3A9FF", "\u00C3\u00A9\u00FF")]
    public void CompatibilityDecodingMatchesDotNet(String hex, String value) {
        Byte[] raw = Convert.FromHexString(hex);
        var reader = new System.Formats.Asn1.AsnReader(raw, AsnEncodingRules.DER);
        Assert.AreEqual(value, reader.ReadCharacterString(UniversalTagNumber.T61String));
        Assert.AreEqual(value, new Asn1TeletexString(raw).Value);
        Assert.AreEqual(value, new Asn1TeletexString(new ParserReader(raw)).Value);
        Assert.AreEqual(value, Asn1String.DecodeAnyString(raw).Value);
    }

    [TestMethod]
    public void CompatibilityEncodingRejectsUnpairedSurrogate() {
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1TeletexString("\uD800"));
    }

    [TestMethod]
    [DataRow("", "1400")]
    [DataRow("\u00A4", "140124")]
    [DataRow(" !\"#\u00A4%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]_abcdefghijklmnopqrstuvwxyz|\u007F",
             "145A202122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F404142434445464748494A4B4C4D4E4F505152535455565758595A5B5D5F6162636465666768696A6B6C6D6E6F707172737475767778797A7C7F")]
    public void StrictRoundTrip(String value, String hex) {
        Byte[] raw = Convert.FromHexString(hex);
        var encoded = Asn1TeletexString.EncodeStrict(value);
        Assert.AreEqual(value, encoded.Value);
        Assert.AreSequenceEqual(raw, encoded.GetRawDataAsMemory().ToArray());
        var decoded = Asn1TeletexString.DecodeStrict(raw);
        Assert.AreEqual(value, decoded.Value);
        Assert.AreSequenceEqual(raw, decoded.GetRawDataAsMemory().ToArray());
        Assert.AreEqual(value, Asn1TeletexString.DecodeStrict(new ParserReader(raw)).Value);
    }

    [TestMethod]
    public void StrictFactoriesRejectUnsupportedData() {
        Assert.ThrowsExactly<InvalidDataException>(() => Asn1TeletexString.EncodeStrict("$"));
        Assert.ThrowsExactly<InvalidDataException>(() => Asn1TeletexString.DecodeStrict(Convert.FromHexString("14015C")));
        Assert.ThrowsExactly<InvalidDataException>(() => Asn1TeletexString.DecodeStrict(Convert.FromHexString("14031B2875")));
        Assert.ThrowsExactly<Asn1InvalidTagException>(() => Asn1TeletexString.DecodeStrict(Convert.FromHexString("150124")));
    }
}
