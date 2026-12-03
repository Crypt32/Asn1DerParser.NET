using System;
using System.IO;
using System.Linq;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;

namespace Asn1Parser.Tests;

[TestClass]
public class Base64StringToBinaryTests {
    readonly Byte[] _rawData = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    readonly String _base64;
    readonly EncodingType[] _b64Encodings = [
        EncodingType.Base64Header,
        EncodingType.PemCert,
        EncodingType.PemTrustedCert,
        EncodingType.PemNewReq,
        EncodingType.Base64RequestHeader,
        EncodingType.PemReq,
        EncodingType.Base64CrlHeader,
        EncodingType.PemEvpPrivateKey,
        EncodingType.PemPublicKey,
        EncodingType.PemRsaPrivateKey,
        EncodingType.PemRsaPublicKey,
        EncodingType.PemDsaPrivateKey,
        EncodingType.PemDsaPublicKey,
        EncodingType.PemPkcs7,
        EncodingType.PemPkcs7Signed,
        EncodingType.PemPkcs8Encrypted,
        EncodingType.PemPkcs8Inf,
        EncodingType.PemDHParams,
        EncodingType.PemDHXParams,
        EncodingType.PemSSLSessionParams,
        EncodingType.PemDsaParams,
        EncodingType.PemECDsaPublicKey,
        EncodingType.PemECParams,
        EncodingType.PemECPrivateKey,
        EncodingType.PemParams,
        EncodingType.PemCms
    ];
    public Base64StringToBinaryTests() {
        _base64 = Convert.ToBase64String(_rawData);
    }

    [TestMethod]
    public void TestBase64ToBinary() {
        Byte[] actual = AsnFormatter.StringToBinary(_base64);
        validateBinary(actual);
    }

    [TestMethod]
    [DataRow(" Zg==\r\n", EncodingType.Base64)]
    [DataRow(" Zg==\r\n", EncodingType.Base64Any)]
    [DataRow(" Zg==\r\n", EncodingType.StringAny)]
    [DataRow("prefix\r\n-----BEGIN CERTIFICATE-----\r\nZg==\r\n-----END CERTIFICATE-----", EncodingType.PemCert)]
    [DataRow("prefix\r\n-----BEGIN CUSTOM-----\r\nZg==\r\n-----END CUSTOM-----", EncodingType.Base64Any)]
    public void BothInputOverloadsDecodeBase64AndPem(String input, EncodingType encoding) {
        String text = "outside" + input;
        ReadOnlySpan<Char> slice = text.AsSpan("outside".Length);
        Byte[] expected = [(Byte)'f'];
        Assert.AreSequenceEqual(expected, AsnFormatter.StringToBinary(input, encoding));
        Assert.AreSequenceEqual(expected, AsnFormatter.StringToBinary(slice, encoding));
    }

    [TestMethod]
    [DataRow(EncodingType.Binary)]
    [DataRow(EncodingType.Base64)]
    [DataRow(EncodingType.PemCert)]
    [DataRow(EncodingType.HexRaw)]
    public void BothInputOverloadsTreatWhitespaceAsEmpty(EncodingType encoding) {
        const String whitespace = " \t\r\n\u2003";
        Assert.IsEmpty(AsnFormatter.StringToBinary(whitespace, encoding));
        Assert.IsEmpty(AsnFormatter.StringToBinary(whitespace.AsSpan(), encoding));
    }
    [TestMethod]
    public void TestBase64HeaderToBinaryStrictValid() {
        foreach (EncodingType encoding in _b64Encodings) {
            String input = AsnFormatter.BinaryToString(_rawData, encoding);
            Byte[] actual = AsnFormatter.StringToBinary(input, encoding);

            EncodingType expected = encoding switch {
                EncodingType.Base64Header        => EncodingType.PemCert,
                EncodingType.Base64RequestHeader => EncodingType.PemNewReq,
                _                                => encoding
            };
            EncodingType suggestedEncoding = AsnFormatter.TestInputString(input);
            Assert.AreEqual(expected, suggestedEncoding);
            validateBinary(actual);
        }
    }
    [TestMethod]
    public void TestBase64HeaderToBinaryStrictInvalid() {
        Assert.ThrowsExactly<InvalidDataException>(() => AsnFormatter.StringToBinary(AsnFormatter.BinaryToString(_rawData, EncodingType.Base64CrlHeader), EncodingType.Base64Header));
    }
    [TestMethod]
    public void TestBase64AnyToBinary() {
        foreach (EncodingType encoding in _b64Encodings) {
            Byte[] actual = AsnFormatter.StringToBinary(AsnFormatter.BinaryToString(_rawData, encoding), EncodingType.Base64Any);
            validateBinary(actual);
        }
    }

    void validateBinary(Byte[] actual) {
        Assert.IsTrue(_rawData.SequenceEqual(actual));
    }

    [TestMethod]
    public void TestMismatchHeaderAndFooter() {
        String pem = $"""
                      -----BEGIN CERTIFICATE-----
                      {_base64}
                      -----END PKCS7-----
                      """;
        EncodingType encoding = AsnFormatter.TestInputString(pem);
        Assert.AreEqual(EncodingType.Base64Header, encoding);
    }

    [TestMethod]
    [DataRow("prefix\n-----BEGIN PRIVATE LABEL-----YQ==-----END PRIVATE LABEL-----\nsuffix", EncodingType.Base64Header)]
    [DataRow("AAAA-----BEGIN X509 CRL-----YQ==-----END X509 CRL-----", EncodingType.Base64CrlHeader)]
    [DataRow("Y=Q=-----BEGIN X509 CRL-----YQ==-----END X509 CRL-----", EncodingType.Base64CrlHeader)]
    [DataRow("-----BEGIN X509 CRL-----YQ==-----END X509 CRL-----\n-----BEGIN CERTIFICATE-----YQ==-----END CERTIFICATE-----", EncodingType.Base64CrlHeader)]
    [DataRow("-----BEGIN CERTIFICATE-----Y!Q=-----END CERTIFICATE-----\n-----BEGIN X509 CRL-----YQ==-----END X509 CRL-----", EncodingType.Base64CrlHeader)]
    [DataRow("-----BEGIN CERTIFICATE-----YQ==\n-----BEGIN X509 CRL-----YQ==-----END X509 CRL-----", EncodingType.Base64CrlHeader)]
    public void TestPemProbingUsesFirstValidBlock(String pem, EncodingType expected) {
        Assert.AreEqual(expected, AsnFormatter.TestInputString(pem));
    }
    [TestMethod]
    [DataRow("")]
    [DataRow("Y Q=\r\n=")]
    [DataRow("YWI=")]
    [DataRow("YWJj")]
    [DataRow("/x==")]
    [DataRow("\u00a0YQ==\u00a0")]
    [DataRow("YQ=\u00a0=")]
    [DataRow("YQ===")]
    [DataRow("Y=Q=")]
    [DataRow("YQ")]
    public void Base64ProbingAgreesWithDecoding(String body) {
        String pem = $"-----BEGIN X509 CRL-----\n{body}\n-----END X509 CRL-----";
        if (String.IsNullOrWhiteSpace(body)) {
            Assert.ThrowsExactly<InvalidDataException>(() => AsnFormatter.TestInputString(body));
        } else {
            Assert.AreEqual(
                canDecodeBase64(body.Trim()),
                AsnFormatter.TestInputString(body) == EncodingType.Base64);
        }
        Assert.AreEqual(
            canDecodeBase64(body),
            AsnFormatter.TestInputString(pem) == EncodingType.Base64CrlHeader);
        assertBase64Decoding(body.Trim(), body, EncodingType.Base64);
        assertBase64Decoding(body, pem, EncodingType.Base64CrlHeader);
    }

    static void assertBase64Decoding(String body, String input, EncodingType encoding) {
        if (canDecodeBase64(body)) {
            CollectionAssert.AreEqual(Convert.FromBase64String(body), AsnFormatter.StringToBinary(input, encoding));
        } else {
            Assert.ThrowsExactly<InvalidDataException>(() => AsnFormatter.StringToBinary(input, encoding));
        }
    }

    static Boolean canDecodeBase64(String input) {
        try {
            Convert.FromBase64String(input);
            return true;
        } catch (FormatException) {
            return false;
        }
    }

    [TestMethod]
    [DataRow(null, EncodingType.Base64)]
    [DataRow("", EncodingType.Base64CrlHeader)]
    [DataRow(" \t\r\n\u00a0", EncodingType.HexRaw)]
    [DataRow(" ", EncodingType.Binary)]
    public void TestStringToBinaryReturnsEmptyArrayForBlankInput(String? input, EncodingType encoding) {
        Assert.AreEqual(0, AsnFormatter.StringToBinary(input, encoding).Length);
    }

    [TestMethod]
    public void TestInvalidBase64() {
        String base64 = "Xblue";
        EncodingType encoding = AsnFormatter.TestInputString(base64);
        Assert.AreEqual(EncodingType.Binary, encoding);
    }
}
