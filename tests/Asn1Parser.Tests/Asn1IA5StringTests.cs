using System;
using System.Formats.Asn1;
using System.IO;
using System.Linq;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.Asn1Parser.Universal;

namespace Asn1Parser.Tests;

[TestClass]
public class Asn1IA5StringTests {
    [TestMethod]
    [DataRow("")]
    [DataRow("pki@example.com")]
    public void EncodeAndDecodeMatchesDotNet(String value) {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteCharacterString(UniversalTagNumber.IA5String, value);
        Byte[] expected = writer.Encode();

        var encoded = new Asn1IA5String(value);
        Byte[] actual = encoded.GetRawDataAsMemory().ToArray();
        Assert.AreEqual(value, encoded.Value);
        Assert.AreSequenceEqual(expected, actual);
        Assert.AreEqual(value, new Asn1IA5String(expected).Value);
        Assert.AreEqual(value, new Asn1IA5String(new Asn1Reader(expected)).Value);
        Assert.AreEqual(value, Asn1String.DecodeAnyString(expected).Value);

        var reader = new AsnReader(actual, AsnEncodingRules.DER);
        Assert.AreEqual(value, reader.ReadCharacterString(UniversalTagNumber.IA5String));
        reader.ThrowIfNotEmpty();
    }

    [TestMethod]
    public void FullAsciiRepertoireMatchesDotNet() {
        var value = new String(Enumerable.Range(0, 128).Select(octet => (Char)octet).ToArray());
        EncodeAndDecodeMatchesDotNet(value);
    }

    [TestMethod]
    public void EncodeRejectsNull() {
        var exception = Assert.ThrowsExactly<ArgumentNullException>(() => new Asn1IA5String((String)null!));
        Assert.AreEqual("inputString", exception.ParamName);
    }

    [TestMethod]
    [DataRow("A\u0100")]
    [DataRow("A\uFF21")]
    [DataRow("A\U0001F600")]
    public void EncodeRejectsNonAsciiCharacters(String value) {
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1IA5String(value));
    }

    [TestMethod]
    public void EncodeAndDecodeRejectValuesAboveAsciiRange() {
        for (Int32 octet = 0x80; octet <= Byte.MaxValue; octet++) {
            String value = "A" + (Char)octet;
            Byte[] raw = [0x16, 0x02, 0x41, (Byte)octet];
            String message = $"Unexpectedly accepted value 0x{octet:X2}.";
            Assert.ThrowsExactly<InvalidDataException>(() => new Asn1IA5String(value), message);
            Assert.ThrowsExactly<InvalidDataException>(() => new Asn1IA5String(raw), message);
            Assert.ThrowsExactly<InvalidDataException>(() => new Asn1IA5String(new Asn1Reader(raw)), message);
            Assert.ThrowsExactly<InvalidDataException>(() => Asn1String.DecodeAnyString(raw), message);
        }
    }
}
