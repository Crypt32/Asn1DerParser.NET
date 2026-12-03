using System;
using System.Formats.Asn1;
using System.IO;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.Asn1Parser.Universal;

namespace Asn1Parser.Tests;

[TestClass]
public class Asn1PrintableStringTests {
    const String ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 '()+,-./:=?";

    [TestMethod]
    [DataRow("")]
    [DataRow("  CN=Alice  / OU=PKI  ")]
    [DataRow(ALPHABET)]
    public void EncodeAndDecodeMatchesDotNet(String value) {
        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.WriteCharacterString(UniversalTagNumber.PrintableString, value);
        Byte[] expected = writer.Encode();

        var encoded = new Asn1PrintableString(value);
        Byte[] actual = encoded.GetRawDataAsMemory().ToArray();
        Assert.AreEqual(value, encoded.Value);
        Assert.AreSequenceEqual(expected, actual);
        Assert.AreEqual(value, new Asn1PrintableString(expected).Value);
        Assert.AreEqual(value, new Asn1PrintableString(new Asn1Reader(expected)).Value);
        Assert.AreEqual(value, Asn1String.DecodeAnyString(expected).Value);

        var reader = new AsnReader(actual, AsnEncodingRules.DER);
        Assert.AreEqual(value, reader.ReadCharacterString(UniversalTagNumber.PrintableString));
        reader.ThrowIfNotEmpty();
    }

    [TestMethod]
    public void EncodeRejectsNullInput() {
        var exception = Assert.ThrowsExactly<ArgumentNullException>(() => new Asn1PrintableString((String)null!));
        Assert.AreEqual("inputString", exception.ParamName);
    }

    [TestMethod]
    [DataRow("A\u0100")]
    [DataRow("A\uFF21")]
    [DataRow("A\U0001F600")]
    public void EncodeRejectsInvalidInput(String value) {
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1PrintableString(value));
    }

    [TestMethod]
    public void EncodeAndDecodeRejectEveryByteOutsideAlphabet() {
        for (Int32 octet = Byte.MinValue; octet <= Byte.MaxValue; octet++) {
            if (ALPHABET.Contains((Char)octet)) {
                continue;
            }

            String value = "A" + (Char)octet;
            Byte[] raw = [0x13, 0x02, 0x41, (Byte)octet];
            String message = $"Unexpectedly accepted value 0x{octet:X2}.";
            Assert.ThrowsExactly<InvalidDataException>(() => new Asn1PrintableString(value), message);
            Assert.ThrowsExactly<InvalidDataException>(() => new Asn1PrintableString(raw), message);
            Assert.ThrowsExactly<InvalidDataException>(() => new Asn1PrintableString(new Asn1Reader(raw)), message);
            Assert.ThrowsExactly<InvalidDataException>(() => Asn1String.DecodeAnyString(raw), message);
        }
    }
}
