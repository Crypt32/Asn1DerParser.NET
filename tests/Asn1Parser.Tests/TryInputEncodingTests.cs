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
        Assert.IsTrue(AsnFormatter.TryInputEncoding(input, requested, out EncodingType actualEncoding, out Int32 actualLength));
        Assert.AreEqual(resolved, actualEncoding);
        Assert.AreEqual(length, actualLength);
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
        Assert.IsFalse(AsnFormatter.TryInputEncoding(input, requested, out EncodingType actualEncoding, out Int32 actualLength));
        Assert.AreEqual(EncodingType.Binary, actualEncoding);
        Assert.AreEqual(0, actualLength);
    }

    [TestMethod]
    public void ThrowsForWhitespaceOnlyInput() {
        Assert.ThrowsExactly<InvalidDataException>(() =>
            AsnFormatter.TryInputEncoding(" \t", EncodingType.StringAny, out _, out _));
    }

    [TestMethod]
    public void ThrowsForUnsupportedEncoding() {
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() =>
            AsnFormatter.TryInputEncoding("Zg==", (EncodingType)UInt32.MaxValue, out _, out _));
    }
}
