using System;
using System.IO;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.Asn1Parser.Universal;

namespace Asn1Parser.Tests;

[TestClass]
public class Asn1VideotexStringTests {
    [TestMethod]
    [DataRow("", "1500")]
    [DataRow("A?\u007F", "1503413F7F")]
    [DataRow(" #\u00A4[]_|", "15072023245B5D5F7C")]
    [DataRow(" !\"#\u00A4%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]_abcdefghijklmnopqrstuvwxyz|\u007F",
             "155A202122232425262728292A2B2C2D2E2F303132333435363738393A3B3C3D3E3F404142434445464748494A4B4C4D4E4F505152535455565758595A5B5D5F6162636465666768696A6B6C6D6E6F707172737475767778797A7C7F")]
    public void EncodeAndDecode(String value, String hex) {
        Byte[] raw = Convert.FromHexString(hex);
        var encoded = new Asn1VideotexString(value);
        Assert.AreEqual(value, encoded.Value);
        Assert.AreSequenceEqual(raw, encoded.GetRawDataAsMemory().ToArray());
        Assert.AreEqual(value, new Asn1VideotexString(raw).Value);
        Assert.AreEqual(value, new Asn1VideotexString(new Asn1Reader(raw)).Value);
        Assert.AreEqual(value, Asn1String.DecodeAnyString(raw).Value);
    }

    [TestMethod]
    [DataRow("A\u0080")]
    [DataRow("\u00E9")]
    [DataRow("\U0001F600")]
    [DataRow("$")]
    [DataRow("\\")]
    [DataRow("^")]
    [DataRow("`")]
    [DataRow("{")]
    [DataRow("}")]
    [DataRow("~")]
    [DataRow("\0")]
    [DataRow("\n")]
    public void EncodeRejectsUnsupportedCharacters(String value) {
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1VideotexString(value));
    }

    [TestMethod]
    [DataRow("150100")]
    [DataRow("15010E")]
    [DataRow("15015C")]
    [DataRow("15015E")]
    [DataRow("150160")]
    [DataRow("15017B")]
    [DataRow("15017D")]
    [DataRow("15017E")]
    [DataRow("150180")]
    [DataRow("15031B2875")]
    public void DecodeRejectsUnsupportedBytes(String hex) {
        Byte[] raw = Convert.FromHexString(hex);
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1VideotexString(raw));
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1VideotexString(new Asn1Reader(raw)));
        Assert.ThrowsExactly<InvalidDataException>(() => Asn1String.DecodeAnyString(raw));
    }
}
