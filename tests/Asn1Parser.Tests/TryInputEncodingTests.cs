using System;
using System.IO;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;

namespace Asn1Parser.Tests;

[TestClass]
public class TryInputEncodingTests {
    [TestMethod]
    [DataRow(" Zg==\r\n", EncodingType.Base64, EncodingType.Base64, 1)]
    [DataRow("Zm8=", EncodingType.Base64Any, EncodingType.Base64, 2)]
    [DataRow("Zm9v", EncodingType.Base64, EncodingType.Base64, 3)]
    [DataRow("01020304", EncodingType.StringAny, EncodingType.Base64, 6)]
    [DataRow("01020304", EncodingType.HexRaw, EncodingType.HexRaw, 4)]
    [DataRow("0123 45 67", EncodingType.HexAny, EncodingType.HexAddress, 2)]
    [DataRow("0123 45 67", EncodingType.Hex, EncodingType.Hex, 4)]
    [DataRow("01 02 03   XYZ", EncodingType.HexAscii, EncodingType.HexAscii, 3)]
    [DataRow("0x0000 41\tA", EncodingType.HexAny, EncodingType.HexAsciiAddress, 1)]
    [DataRow(" \u00ff ", EncodingType.Binary, EncodingType.Binary, 3)]
    [DataRow("0xjunk\n-----BEGIN CERTIFICATE-----\nZg==\n-----END CERTIFICATE-----", EncodingType.StringAny, EncodingType.PemCert, 1)]
    [DataRow("-----BEGIN CERTIFICATE-----\nZm8=\n-----END CERTIFICATE-----", EncodingType.Base64Any, EncodingType.PemCert, 2)]
    [DataRow("-----BEGIN CUSTOM-----\nZg==\n-----END CUSTOM-----", EncodingType.Base64Header, EncodingType.Base64Header, 1)]
    [DataRow("-----BEGIN CERTIFICATE-----\nZg==\n-----END CERTIFICATE-----\n-----BEGIN X509 CRL-----\nZm9v\n-----END X509 CRL-----",
        EncodingType.Base64CrlHeader, EncodingType.Base64CrlHeader, 3)]
    [DataRow("-----BEGIN CERTIFICATE-----\nZg==\n-----END X509 CRL-----\n-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----",
        EncodingType.PemCert, EncodingType.PemCert, 3)]
    [DataRow("-----BEGIN CERTIFICATE-----\nZg==\n-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----",
        EncodingType.PemCert, EncodingType.PemCert, 3)]
    public void ReportsResolvedEncodingAndDecodedLength(String input, EncodingType requested, EncodingType resolved, Int32 length) {
        Assert.IsTrue(AsnFormatter.TryInputEncoding(input, requested, out InputEncodingFields fields));
        Assert.AreEqual(resolved, fields.Encoding);
        Assert.AreEqual(length, fields.BinaryLength);
    }

    [TestMethod]
    [DataRow("Zg==!", EncodingType.Base64)]
    [DataRow("-----BEGIN CERTIFICATE-----\nZg==\n-----END CERTIFICATE-----", EncodingType.Base64)]
    [DataRow("-----BEGIN CERTIFICATE-----\nZg==\n-----END X509 CRL-----", EncodingType.PemCert)]
    [DataRow("0x1234", EncodingType.StringAny)]
    [DataRow("01020304", EncodingType.Hex)]
    [DataRow("abc", EncodingType.HexRaw)]
    [DataRow("\u0100", EncodingType.Binary)]
    public void ClearsOutputsWhenProbeFails(String input, EncodingType requested) {
        Assert.IsFalse(AsnFormatter.TryInputEncoding(input, requested, out InputEncodingFields fields));
        Assert.AreEqual(EncodingType.Binary, fields.Encoding);
        Assert.AreEqual(0, fields.BinaryLength);
        Assert.AreEqual(0, fields.Offset);
        Assert.AreEqual(0, fields.Length);
    }

    [TestMethod]
    [DataRow(" \t", "Zg==", "\r\n", EncodingType.Base64)]
    [DataRow(" \t:-", "01 02", "-:\r\n", EncodingType.Hex)]
    [DataRow(" \t", "0102", "\r\n", EncodingType.HexRaw)]
    [DataRow(" \t", "0000 01", "\r\n", EncodingType.HexAddress)]
    [DataRow(" \t", "41 20\tA ", "", EncodingType.HexAscii)]
    [DataRow("", " \u00ff ", "", EncodingType.Binary)]
    [DataRow("QUJD\n-----BEGIN CERTIFICATE-----\nbad!\n-----END CERTIFICATE-----\n",
        "-----BEGIN CERTIFICATE-----\nZg==\n-----END CERTIFICATE-----", "\r\ntrailer", EncodingType.StringAny)]
    [DataRow("prefix\n", "-----BEGIN CERTIFICATE-----\nZg==\n-----END X509 CRL-----", "\r\ntrailer", EncodingType.Base64Any)]
    public void ReportsLocationRelativeToInputSpan(String prefix, String selected, String suffix, EncodingType requested) {
        String text = "outside" + prefix + selected + suffix;
        ReadOnlySpan<Char> input = text.AsSpan("outside".Length);
        Assert.IsTrue(AsnFormatter.TryInputEncoding(input, requested, out InputEncodingFields fields));
        Assert.AreEqual(prefix.Length, fields.Offset);
        Assert.AreEqual(selected, input.Slice(fields.Offset, fields.Length).ToString());
    }

    [TestMethod]
    public void ThrowsForWhitespaceOnlyInput() {
        Assert.ThrowsExactly<InvalidDataException>(() =>
            AsnFormatter.TryInputEncoding(" \t", EncodingType.StringAny, out _));
    }

    [TestMethod]
    [DataRow("")]
    [DataRow("Zg==")]
    public void RejectsUnknownEncodingRegardlessOfInput(String input) {
        const EncodingType unknown = (EncodingType)UInt32.MaxValue;

        var probeError = Assert.ThrowsExactly<ArgumentOutOfRangeException>(() =>
            AsnFormatter.TryInputEncoding(input, unknown, out _));
        Assert.AreEqual("requestedEncoding", probeError.ParamName);
        Assert.AreEqual(unknown, probeError.ActualValue);

        var decodeError = Assert.ThrowsExactly<ArgumentOutOfRangeException>(() =>
            AsnFormatter.StringToBinary(input, unknown));
        Assert.AreEqual("encoding", decodeError.ParamName);
        Assert.AreEqual(unknown, decodeError.ActualValue);
    }

    [TestMethod]
    [DataRow("")]
    [DataRow("00")]
    public void RejectsProbeOnlyEncodingForFormatting(String hex) {
        Byte[] bytes = Convert.FromHexString(hex);
        var error = Assert.ThrowsExactly<ArgumentOutOfRangeException>(() =>
            AsnFormatter.BinaryToString(bytes, EncodingType.HexAny));

        Assert.AreEqual("encoding", error.ParamName);
        Assert.AreEqual(EncodingType.HexAny, error.ActualValue);
    }
}
