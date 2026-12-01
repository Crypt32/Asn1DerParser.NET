using System;
using System.Formats.Asn1;
using System.IO;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.Asn1Parser.Universal;

namespace Asn1Parser.Tests;

[TestClass]
public class Asn1NumericStringTests {
    [TestMethod]
    [DataRow("", "1200")]
    [DataRow(" ", "120120")]
    [DataRow(" 01234  56789 ", "120E2030313233342020353637383920")]
    public void EncodeAndDecodeMatchesDotNet(String value, String hex) {
        Byte[] raw = Convert.FromHexString(hex);
        var encoded = new Asn1NumericString(value);
        Assert.AreEqual(value, encoded.Value);
        Byte[] actual = encoded.GetRawDataAsMemory().ToArray();
        Assert.AreSequenceEqual(raw, actual);

        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteCharacterString(UniversalTagNumber.NumericString, value);
        Assert.AreSequenceEqual(raw, writer.Encode());

        Assert.AreEqual(value, new Asn1NumericString(raw).Value);
        Assert.AreEqual(value, new Asn1NumericString(new Asn1Reader(raw)).Value);
        Assert.AreEqual(value, Asn1String.DecodeAnyString(raw).Value);

        var reader = new AsnReader(actual, AsnEncodingRules.DER);
        Assert.AreEqual(value, reader.ReadCharacterString(UniversalTagNumber.NumericString));
        reader.ThrowIfNotEmpty();
    }

    [TestMethod]
    public void EncodeRejectsNull() {
        var exception = Assert.ThrowsExactly<ArgumentNullException>(() => new Asn1NumericString((String)null!));
        Assert.AreEqual("inputString", exception.ParamName);
    }

    [TestMethod]
    [DataRow("12A")]
    [DataRow("1/2")]
    [DataRow("1:2")]
    [DataRow("1\t2")]
    [DataRow("1\u00A02")]
    [DataRow("\u0661")]
    [DataRow("\uFF11")]
    public void EncodeRejectsCharactersOutsideAlphabet(String value) {
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1NumericString(value));
    }

    [TestMethod]
    public void DecodeRejectsEveryByteOutsideAlphabet() {
        for (Int32 octet = Byte.MinValue; octet <= Byte.MaxValue; octet++) {
            if (octet is 0x20 or (>= 0x30 and <= 0x39)) {
                continue;
            }

            Byte[] raw = [0x12, 0x02, 0x31, (Byte)octet];
            String message = $"Unexpectedly accepted byte 0x{octet:X2}.";
            Assert.ThrowsExactly<InvalidDataException>(() => new Asn1NumericString(raw), message);
            Assert.ThrowsExactly<InvalidDataException>(() => new Asn1NumericString(new Asn1Reader(raw)), message);
            Assert.ThrowsExactly<InvalidDataException>(() => Asn1String.DecodeAnyString(raw), message);
        }
    }
}
