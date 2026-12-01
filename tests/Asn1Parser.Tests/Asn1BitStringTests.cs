using System;
using System.IO;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser.Universal;

namespace Asn1Parser.Tests; 
[TestClass]
public class Asn1BitStringTests {
    [TestMethod]
    public void TestUnusedBitsCalculator() {
        Byte unusedBits = Asn1BitString.CalculateUnusedBits([0x1]);
        Assert.AreEqual(0, unusedBits);
        unusedBits = Asn1BitString.CalculateUnusedBits([0x2]);
        Assert.AreEqual(1, unusedBits);
        unusedBits = Asn1BitString.CalculateUnusedBits([0x4]);
        Assert.AreEqual(2, unusedBits);
        unusedBits = Asn1BitString.CalculateUnusedBits([0x8]);
        Assert.AreEqual(3, unusedBits);
        unusedBits = Asn1BitString.CalculateUnusedBits([0x10]);
        Assert.AreEqual(4, unusedBits);
        unusedBits = Asn1BitString.CalculateUnusedBits([0x20]);
        Assert.AreEqual(5, unusedBits);
        unusedBits = Asn1BitString.CalculateUnusedBits([0x40]);
        Assert.AreEqual(6, unusedBits);
        unusedBits = Asn1BitString.CalculateUnusedBits([0x80]);
        Assert.AreEqual(7, unusedBits);
    }
    [TestMethod]
    public void TestBitStringDecodeFromByteArray() {
        Byte[] array = [3, 2, 5, 0xa0];
        var bitString = new Asn1BitString(array);
        Assert.AreEqual(5, bitString.UnusedBits);
        Assert.IsTrue(array.AsSpan().Slice(3,1).SequenceEqual(bitString.GetValue().Span));
        Assert.IsTrue(array.AsSpan().Slice(2, 2).SequenceEqual(bitString.GetPayloadAsMemory().Span));
        Assert.IsTrue(array.AsSpan().SequenceEqual(bitString.GetRawDataAsMemory().Span));
    }

    [TestMethod]
    [DataRow("0300")]
    [DataRow("030101")]
    [DataRow("03020800")]
    public void RejectsMissingOrInvalidUnusedBitCount(String hex) {
        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1BitString(Convert.FromHexString(hex)));
    }

    [TestMethod]
    public void RejectsInvalidExplicitUnusedBitCount() {
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new Asn1BitString([], (Byte)1));
        Assert.ThrowsExactly<ArgumentOutOfRangeException>(() => new Asn1BitString([0x00], (Byte)8));
    }

    [TestMethod]
    public void EmptyBitStringUsesZeroUnusedBits() {
        Byte[] raw = [0x03, 0x01, 0x00];
        var decoded = new Asn1BitString(raw);
        Assert.AreEqual((Byte)0, decoded.UnusedBits);
        Assert.IsTrue(decoded.GetValue().IsEmpty);
        Assert.AreEqual((Byte)0, Asn1BitString.CalculateUnusedBits(ReadOnlySpan<Byte>.Empty));
        Assert.AreSequenceEqual(raw, new Asn1BitString([], true).GetRawDataAsMemory().ToArray());
        Assert.AreSequenceEqual(raw, new Asn1BitString([], (Byte)0).GetRawDataAsMemory().ToArray());
    }

    [TestMethod]
    [DataRow("A000", "030205A0")]
    [DataRow("A0010000", "030300A001")]
    [DataRow("0000", "030100")]
    public void AutoCalculationRemovesAllTrailingZeroBits(String input, String expected) {
        var bitString = new Asn1BitString(Convert.FromHexString(input), true);
        Assert.AreSequenceEqual(Convert.FromHexString(expected), bitString.GetRawDataAsMemory().ToArray());
    }

    [TestMethod]
    public void ExplicitCountPreservesTheDeclaredBitLength() {
        var bitString = new Asn1BitString([0xa0, 0x00], (Byte)0);
        Assert.AreSequenceEqual(Convert.FromHexString("030300A000"), bitString.GetRawDataAsMemory().ToArray());
    }

    [TestMethod]
    public void AcceptsNonzeroUnusedBitsInBer() {
        Byte[] raw = [0x03, 0x02, 0x07, 0xff];
        Assert.AreEqual((Byte)7, new Asn1BitString(raw).UnusedBits);
        Assert.AreSequenceEqual(raw, new Asn1BitString(raw).GetRawDataAsMemory().ToArray());
    }

    [TestMethod]
    [DataRow(0, "030300FFA7")]
    [DataRow(3, "030303FFA0")]
    [DataRow(7, "030307FF80")]
    public void ClearsOnlyUnusedBitsWhenEncoding(Int32 unusedBits, String expectedHex) {
        Byte[] input = [0xff, 0xa7];
        Byte[] expected = Convert.FromHexString(expectedHex);
        var bitString = new Asn1BitString(input, (Byte)unusedBits);
        Assert.AreSequenceEqual(expected, bitString.GetRawDataAsMemory().ToArray());
        Assert.AreSequenceEqual(expected.AsSpan(3).ToArray(), bitString.GetValue().ToArray());
        Assert.AreSequenceEqual(new Byte[] { 0xff, 0xa7 }, input);
    }
}
