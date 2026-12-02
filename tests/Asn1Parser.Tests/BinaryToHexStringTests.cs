using System;
using System.Collections.Generic;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;

namespace Asn1Parser.Tests;

[TestClass]
public class BinaryToHexStringTests {
    const String FullHexRow = "01 02 03 04 05 06 07 08  09 0a 0b 0c 0d 0e 0f 10";
    const String FullAsciiColumn = "   ................";

    static readonly EncodingType[] HexEncodings = [
        EncodingType.HexRaw,
        EncodingType.Hex,
        EncodingType.HexAddress,
        EncodingType.HexAscii,
        EncodingType.HexAsciiAddress
    ];

    [TestMethod]
    [DynamicData(nameof(FormatCases))]
    public void FormatsHex(HexTestCaseRow testCase) {
        String actual = AsnFormatter.BinaryToString(testCase.Input, testCase.Encoding, testCase.Format, testCase.Uppercase);
        Assert.AreEqual(testCase.Expected, actual, testCase.ToString());
    }

    public static IEnumerable<TestDataRow<HexTestCaseRow>> FormatCases() {
        Byte[] input = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 0x61, 0x5a, 0x7e, 0x7f, 0x20];
        const String tailHex = "61 5a 7e 7f 20";
        String tailAscii = new String(' ', 37) + "aZ~. ";

        foreach (FormatExpectation expectation in new[] {
            new FormatExpectation(EncodingFormat.CRLF, "\r\n", "\r\n", FullHexRow + "\r\n" + tailHex),
            new FormatExpectation(EncodingFormat.NOCR, "\n", "\n", FullHexRow + "\n" + tailHex),
            new FormatExpectation(EncodingFormat.NOCRLF, "\r\n", "", "01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 " + tailHex)
        }) {
            foreach (Boolean uppercase in (Boolean[])[false, true]) {
                String firstRow = uppercase ? FullHexRow.ToUpperInvariant() : FullHexRow;
                String lastRow = uppercase ? tailHex.ToUpperInvariant() : tailHex;
                EncodingFormat format = expectation.Format;
                String separator = expectation.RowSeparator;
                String suffix = expectation.Suffix;
                String hexBody = expectation.HexBody;
                const String rawHex = "0102030405060708090a0b0c0d0e0f10615a7e7f20";

                yield return testDataRow(new HexTestCaseRow(input, EncodingType.HexRaw, format, uppercase, (uppercase ? rawHex.ToUpperInvariant() : rawHex) + suffix));
                yield return testDataRow(new HexTestCaseRow(input, EncodingType.Hex, format, uppercase, (uppercase ? hexBody.ToUpperInvariant() : hexBody) + suffix));
                yield return testDataRow(new HexTestCaseRow(input, EncodingType.HexAddress, format, uppercase, "0000    " + firstRow + separator + "0010    " + lastRow + suffix));
                yield return testDataRow(new HexTestCaseRow(input, EncodingType.HexAscii, format, uppercase, firstRow + FullAsciiColumn + separator + lastRow + tailAscii + suffix));
                yield return testDataRow(new HexTestCaseRow(input, EncodingType.HexAsciiAddress, format, uppercase, "0000    " + firstRow + FullAsciiColumn + separator + "0010    " + lastRow + tailAscii + suffix));
            }
        }
    }

    [TestMethod]
    [DynamicData(nameof(BoundaryCases))]
    public void FormatsRowsAtByteCountBoundaries(HexTestCaseRow testCase) {
        String actual = AsnFormatter.BinaryToString(testCase.Input, testCase.Encoding, testCase.Format, testCase.Uppercase);
        Assert.AreEqual(testCase.Expected, actual, testCase.ToString());
    }

    public static IEnumerable<TestDataRow<HexTestCaseRow>> BoundaryCases() {
        Byte[] input = [
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
            1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16
        ];

        foreach (BoundaryExpectation expectation in new[] {
            new BoundaryExpectation(8, "01 02 03 04 05 06 07 08", 28, "........"),
            new BoundaryExpectation(9, "01 02 03 04 05 06 07 08  09", 24, "........."),
            new BoundaryExpectation(15, "01 02 03 04 05 06 07 08  09 0a 0b 0c 0d 0e 0f", 6, "..............."),
            new BoundaryExpectation(16, FullHexRow, 3, "................"),
            new BoundaryExpectation(17, "01", 49, "."),
            new BoundaryExpectation(32, FullHexRow, 3, "................")
        }) {
            Int32 length = expectation.Length;
            String lastRow = expectation.HexRow;
            Byte[] bytes = input[..length];
            String previousRow = length > 16 ? FullHexRow + "\r\n" : "";
            String previousAsciiRow = length > 16 ? FullHexRow + FullAsciiColumn + "\r\n" : "";
            String address = length > 16 ? "0010    " : "0000    ";
            String asciiColumn = new String(' ', expectation.AsciiPadding) + expectation.Ascii;

            yield return testDataRow(new HexTestCaseRow(bytes, EncodingType.Hex, EncodingFormat.CRLF, false, previousRow + lastRow + "\r\n"));
            yield return testDataRow(new HexTestCaseRow(bytes, EncodingType.HexAddress, EncodingFormat.CRLF, false, addressRows(previousRow, address, lastRow)));
            yield return testDataRow(new HexTestCaseRow(bytes, EncodingType.HexAscii, EncodingFormat.CRLF, false, previousAsciiRow + lastRow + asciiColumn + "\r\n"));
            yield return testDataRow(new HexTestCaseRow(bytes, EncodingType.HexAsciiAddress, EncodingFormat.CRLF, false, addressRows(previousAsciiRow, address, lastRow + asciiColumn)));
        }
    }

    [TestMethod]
    [DynamicData(nameof(EmptyInputCases))]
    public void FormatsEmptyInputAsEmptyString(HexTestCaseRow testCase) {
        String actual = AsnFormatter.BinaryToString(testCase.Input, testCase.Encoding, testCase.Format, testCase.Uppercase);
        Assert.AreEqual(testCase.Expected, actual, testCase.ToString());
    }

    public static IEnumerable<TestDataRow<HexTestCaseRow>> EmptyInputCases() {
        foreach (EncodingType encoding in HexEncodings) {
            foreach (EncodingFormat format in new[] { EncodingFormat.CRLF, EncodingFormat.NOCR, EncodingFormat.NOCRLF }) {
                yield return testDataRow(new HexTestCaseRow([], encoding, format, false, String.Empty));
            }
        }
    }

    [TestMethod]
    [DataRow(EncodingType.HexRaw, "ab\r\n")]
    [DataRow(EncodingType.Hex, "ab\r\n")]
    [DataRow(EncodingType.HexAddress, "0000    ab\r\n")]
    public void FormatsSingleByte(EncodingType encoding, String expected) {
        Assert.AreEqual(expected, AsnFormatter.BinaryToString([0xab], encoding));
    }

    [TestMethod]
    [DataRow(EncodingType.HexAscii, "")]
    [DataRow(EncodingType.HexAsciiAddress, "0000    ")]
    public void FormatsSingleByteAscii(EncodingType encoding, String prefix) {
        String padding = new String(' ', 49);
        Assert.AreEqual(prefix + "41" + padding + "A\r\n", AsnFormatter.BinaryToString([0x41], encoding));
        Assert.AreEqual(prefix + "ab" + padding + ".\r\n", AsnFormatter.BinaryToString([0xab], encoding));
    }

    [TestMethod]
    [DataRow(EncodingType.HexAddress, false, "00a0    00")]
    [DataRow(EncodingType.HexAddress, true, "00A0    00")]
    [DataRow(EncodingType.HexAsciiAddress, false, "00a0    00")]
    [DataRow(EncodingType.HexAsciiAddress, true, "00A0    00")]
    public void UsesRequestedCaseInAddress(EncodingType encoding, Boolean uppercase, String expectedPrefix) {
        String actual = AsnFormatter.BinaryToString(new Byte[162], encoding, forceUpperCase: uppercase);
        String lastRow = actual.Split("\r\n")[10];
        String expectedRow = encoding == EncodingType.HexAsciiAddress
            ? expectedPrefix + " 00" + new String(' ', 46) + ".."
            : expectedPrefix + " 00";

        Assert.AreEqual(expectedRow, lastRow);
    }

    [TestMethod]
    public void DefaultsToLowercaseHexRawWithCrlf() {
        Assert.AreEqual("abc0\r\n", AsnFormatter.BinaryToString([0xab, 0xc0]));
    }

    [TestMethod]
    public void HexAddressUsesFixedWidthForLastOffset() {
        String actual = AsnFormatter.BinaryToString(new Byte[0x10001], EncodingType.HexAddress);
        Assert.IsTrue(actual.StartsWith("000000    00", StringComparison.Ordinal));
        Assert.Contains("\r\n00fff0    ", actual);
        Assert.EndsWith("\r\n010000    00\r\n", actual);
    }

    [TestMethod]
    public void HexAsciiColumnStaysAlignedAcrossAddressBoundary() {
        String actual = AsnFormatter.BinaryToString(new Byte[0x10001], EncodingType.HexAsciiAddress);
        Assert.AreEqual(61, actual.IndexOf('.'));
        Assert.EndsWith("\r\n010000    00" + new String(' ', 49) + ".\r\n", actual);
    }

    static TestDataRow<HexTestCaseRow> testDataRow(HexTestCaseRow testCase) {
        return new TestDataRow<HexTestCaseRow>(testCase) { DisplayName = testCase.ToString() };
    }

    sealed record FormatExpectation(EncodingFormat Format, String RowSeparator, String Suffix, String HexBody);

    sealed record BoundaryExpectation(Int32 Length, String HexRow, Int32 AsciiPadding, String Ascii);

    [Serializable]
    public sealed record HexTestCaseRow(Byte[] Input, EncodingType Encoding, EncodingFormat Format, Boolean Uppercase, String Expected) {
        public override String ToString() {
            String casing = Uppercase ? "uppercase" : "lowercase";
            return $"{Encoding}, {Format}, {casing}, {Input.Length} bytes";
        }
    }

    static String addressRows(String previousRow, String address, String lastRow) {
        String firstRow = previousRow.Length == 0 ? "" : "0000    " + previousRow;
        return firstRow + address + lastRow + "\r\n";
    }
}
