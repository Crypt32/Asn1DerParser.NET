using System;
using System.IO;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.Asn1Parser.Universal;

namespace Asn1Parser.Tests;

[TestClass]
public class Asn1BooleanTests {
    [TestMethod]
    [DataRow("010100", false)]
    [DataRow("0101FF", true)]
    public void UsesCanonicalDerOctet(String hex, Boolean expected) {
        Byte[] raw = Convert.FromHexString(hex);
        Assert.AreEqual(expected, new Asn1Boolean(raw).Value);
        Assert.AreSequenceEqual(raw, new Asn1Boolean(expected).GetRawDataAsMemory().ToArray());
    }

    [TestMethod]
    [DataRow("0100")]
    [DataRow("010200FF")]
    [DataRow("010101")]
    [DataRow("010180")]
    public void RejectsInvalidDerContent(String hex) {
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1Boolean(Convert.FromHexString(hex)));
    }

    [TestMethod]
    public void RejectsEmptyContentBeforeSibling() {
        var reader = new Asn1Reader(Convert.FromHexString("300401000500"));
        Assert.IsTrue(reader.MoveNext());
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1Boolean(reader));
    }
}
