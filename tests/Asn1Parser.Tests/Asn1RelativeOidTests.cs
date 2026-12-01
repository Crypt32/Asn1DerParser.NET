using System;
using System.IO;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.Asn1Parser.Universal;

namespace Asn1Parser.Tests;

[TestClass]
public class Asn1RelativeOidTests {
    [TestMethod, Description("Tests single-arc, single-byte relative oid.")]
    public void TestSingleArcShortOid() {
        testOidBiDirectional("127", "DQF/");
    }
    [TestMethod, Description("Tests single-arc, multi-byte relative oid.")]
    public void TestSingleArcLongOid() {
        testOidBiDirectional("1234567890", "DQWEzNiFUg==");
    }
    [TestMethod, Description("Tests multi-arc, single-byte (each arc) relative oid.")]
    public void TestMultiArcShortOid() {
        testOidBiDirectional("127.127", "DQJ/fw==");
    }
    [TestMethod, Description("Tests multi-arc, single-byte (each arc) relative oid with leading dot.")]
    public void TestMultiArcShortLeadingDotOid() {
        testOidBiDirectional(".127.127", "DQJ/fw==");
    }
    [TestMethod, Description("Tests multi-arc, multi-byte (each arc) relative oid.")]
    public void TestMultiArcLongOid() {
        testOidBiDirectional("1234567890.1234567890", "DQqEzNiFUoTM2IVS");
    }
    [TestMethod, Description("Tests null oid, should throw null reference.")]
    public void TestRelativeOidNull() {
        Assert.ThrowsExactly<ArgumentNullException>(() => testOidBiDirectional(null, String.Empty));
    }
    [TestMethod, Description("Tests junk oid, should throw")]
    public void TestRelativeOidJunk() {
        Assert.ThrowsExactly<FormatException>(() => testOidBiDirectional("junk", String.Empty));
    }

    [TestMethod]
    public void TestArcBelowPowerOf128() {
        testOidBiDirectional("72057594037927935.0", "DQn/////////fwA=");
    }

    [TestMethod]
    public void TestUnterminatedArcBeforeSibling() {
        var reader = new Asn1Reader(new Byte[] { 0x30, 0x05, 0x0d, 0x01, 0x81, 0x05, 0x00 });
        Assert.IsTrue(reader.MoveNext());
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1RelativeOid(reader));
    }

    [TestMethod]
    public void TestNonMinimalArc() {
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1RelativeOid(new Byte[] { 0x0d, 0x02, 0x80, 0x01 }));
    }

    [TestMethod]
    public void TestNegativeArc() {
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1RelativeOid("-1"));
    }

    static void testOidBiDirectional(String oidString, String expectedB64) {
        // test OID string -> binary encoding process
        var oid = new Asn1RelativeOid(oidString);
        String encodedB64 = Convert.ToBase64String(oid.GetRawDataAsMemory().ToArray());
        Assert.AreEqual(expectedB64, encodedB64);
        if (oidString.StartsWith('.')) {
            Assert.AreEqual(oidString, oid.Value);
        } else {
            Assert.AreEqual("." + oidString, oid.Value);
        }
        
        // test binary -> OID string decoding process
        oid = new Asn1RelativeOid(Convert.FromBase64String(expectedB64));
        if (oidString.StartsWith('.')) {
            Assert.AreEqual(oidString, oid.Value);
        } else {
            Assert.AreEqual("." + oidString, oid.Value);
        }
    }
}
