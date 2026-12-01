using System;
using System.IO;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser.Universal;

namespace Asn1Parser.Tests;

[TestClass]
public class Asn1VideotexStringTests {
    [TestMethod]
    [DataRow("", "1500")]
    [DataRow("A?\u007F", "1503413F7F")]
    public void EncodeAscii(String value, String hex) {
        var encoded = new Asn1VideotexString(value);
        Assert.AreEqual(value, encoded.Value);
        Assert.AreSequenceEqual(Convert.FromHexString(hex), encoded.GetRawDataAsMemory().ToArray());
    }

    [TestMethod]
    [DataRow("A\u0080")]
    [DataRow("\u00E9")]
    [DataRow("\U0001F600")]
    public void EncodeRejectsNonAscii(String value) {
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1VideotexString(value));
    }
}
