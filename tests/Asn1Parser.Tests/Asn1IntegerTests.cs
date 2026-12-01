using System;
using System.IO;
using System.Numerics;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser.Universal;

namespace Asn1Parser.Tests;

[TestClass]
public class Asn1IntegerTests {
    [TestMethod]
    [DataRow("020100", "0")]
    [DataRow("02017F", "127")]
    [DataRow("02020080", "128")]
    [DataRow("0201FF", "-1")]
    [DataRow("020180", "-128")]
    [DataRow("0202FF7F", "-129")]
    [DataRow("0209010000000000000000", "18446744073709551616")]
    [DataRow("0209FF0000000000000000", "-18446744073709551616")]
    public void UsesMinimalSignedEncoding(String hex, String decimalValue) {
        Byte[] raw = Convert.FromHexString(hex);
        BigInteger expected = BigInteger.Parse(decimalValue);
        Assert.AreEqual(expected, new Asn1Integer(raw).Value);
        Assert.AreSequenceEqual(raw, new Asn1Integer(expected).GetRawDataAsMemory().ToArray());
    }

    [TestMethod]
    [DataRow("0200")]
    [DataRow("02020000")]
    [DataRow("0202007F")]
    [DataRow("0202FF80")]
    [DataRow("0202FFFF")]
    public void RejectsEmptyOrRedundantContent(String hex) {
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1Integer(Convert.FromHexString(hex)));
    }
}
