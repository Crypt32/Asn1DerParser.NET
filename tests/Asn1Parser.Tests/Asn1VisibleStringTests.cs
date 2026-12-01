using System;
using System.Formats.Asn1;
using System.IO;
using System.Linq;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.Asn1Parser.Universal;

namespace Asn1Parser.Tests;

[TestClass]
public class Asn1VisibleStringTests {
    [TestMethod]
    [DataRow("")]
    [DataRow(" !}~")]
    public void EncodeAndDecodeMatchesDotNet(String value) {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteCharacterString(UniversalTagNumber.VisibleString, value);
        Byte[] expected = writer.Encode();

        var encoded = new Asn1VisibleString(value);
        Byte[] actual = encoded.GetRawDataAsMemory().ToArray();
        Assert.AreEqual(value, encoded.Value);
        Assert.AreSequenceEqual(expected, actual);
        Assert.AreEqual(value, new Asn1VisibleString(expected).Value);
        Assert.AreEqual(value, new Asn1VisibleString(new Asn1Reader(expected)).Value);
        Assert.AreEqual(value, Asn1String.DecodeAnyString(expected).Value);

        var reader = new AsnReader(actual, AsnEncodingRules.DER);
        Assert.AreEqual(value, reader.ReadCharacterString(UniversalTagNumber.VisibleString));
        reader.ThrowIfNotEmpty();
    }

    [TestMethod]
    public void FullVisibleAsciiRepertoireMatchesDotNet() {
        var value = new String(Enumerable.Range(0x20, 95).Select(octet => (Char)octet).ToArray());
        EncodeAndDecodeMatchesDotNet(value);
    }

    [TestMethod]
    public void EncodeRejectsNull() {
        var exception = Assert.ThrowsExactly<ArgumentNullException>(() => new Asn1VisibleString((String)null!));
        Assert.AreEqual("inputString", exception.ParamName);
    }

    [TestMethod]
    [DataRow("A\u0100")]
    [DataRow("A\uFF21")]
    [DataRow("A\U0001F600")]
    public void EncodeRejectsNonAsciiCharacters(String value) {
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1VisibleString(value));
    }

    [TestMethod]
    public void EncodeAndDecodeRejectValuesOutsideVisibleAsciiRange() {
        for (Int32 octet = Byte.MinValue; octet <= Byte.MaxValue; octet++) {
            if (octet is >= 0x20 and <= 0x7E) {
                continue;
            }

            String value = "A" + (Char)octet;
            Byte[] raw = [0x1A, 0x02, 0x41, (Byte)octet];
            String message = $"Unexpectedly accepted value 0x{octet:X2}.";
            Assert.ThrowsExactly<InvalidDataException>(() => new Asn1VisibleString(value), message);
            Assert.ThrowsExactly<InvalidDataException>(() => new Asn1VisibleString(raw), message);
            Assert.ThrowsExactly<InvalidDataException>(() => new Asn1VisibleString(new Asn1Reader(raw)), message);
            Assert.ThrowsExactly<InvalidDataException>(() => Asn1String.DecodeAnyString(raw), message);
        }
    }
}
