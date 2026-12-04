using System;
using System.IO;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using SysadminsLV.Asn1Parser;
using SysadminsLV.Asn1Parser.Universal;

namespace Asn1Parser.Tests;

[TestClass]
public class Asn1ReaderTests {
    [TestMethod]
    [DataRow("0480")]
    [DataRow("048201")]
    [DataRow("04850100000000")]
    public void IncompleteOrUnsupportedLengthFieldThrowsOverflow(String hex) {
        Byte[] data = Convert.FromHexString(hex);

        Assert.ThrowsExactly<OverflowException>(() => new Asn1Reader(data));
        Assert.ThrowsExactly<OverflowException>(() => Asn1Utils.CalculatePayloadLength(data.AsSpan(1)));
    }

    [TestMethod]
    public void LengthExceedingReaderRangeThrowsOverflow() {
        Byte[] data = Convert.FromHexString("048480000000");

        Assert.AreEqual(2147483648L, Asn1Utils.CalculatePayloadLength(data.AsSpan(1)));
        Assert.ThrowsExactly<OverflowException>(() => new Asn1Reader(data));
    }

    [TestMethod]
    public void TruncatedNestedLengthThrowsOverflowWhenMovingToTag() {
        var reader = new Asn1Reader(Convert.FromHexString("3003048201"));

        Assert.ThrowsExactly<OverflowException>(() => reader.MoveNext());
    }

    [TestMethod]
    [DataRow("")]
    [DataRow("0C")]
    public void ShortTlvThrowsInvalidDataException(String hex) {
        Byte[] data = Convert.FromHexString(hex);

        Assert.ThrowsExactly<InvalidDataException>(() => new Asn1Reader(data));
        Assert.ThrowsExactly<InvalidDataException>(() => Asn1String.DecodeAnyString(data));
        Assert.ThrowsExactly<InvalidDataException>(() => Asn1Builder.Create().AddImplicit(0, data, mustEncode: false));
    }

    [TestMethod]
    public void UnexpectedNestedTagReportsItsStartOffset() {
        var root = new Asn1Reader(new Byte[] { 0x30, 0x09, 0x05, 0x00, 0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x01 });
        Assert.IsTrue(root.MoveNext());
        Assert.IsTrue(root.MoveNextSibling());
        Asn1Reader branch = root.GetReader();
        Assert.AreEqual(0, branch.Offset);
        Assert.AreEqual(4, branch.GetAbsoluteOffset());
        Assert.IsTrue(branch.MoveNext());
        Asn1Reader reader = branch.GetReader();

        var error = Assert.ThrowsExactly<Asn1InvalidTagException>(() => reader.MoveNextAndExpectTags(Asn1Type.NULL));

        Assert.AreEqual(2, reader.Offset);
        Assert.AreEqual(8, reader.GetAbsoluteOffset());
        Assert.AreEqual(8, error.Offset);
    }

    [TestMethod]
    [DataRow(false)]
    [DataRow(true)]
    public void MissingExpectedTagReportsEndOfData(Boolean sibling) {
        var reader = new Asn1Reader(Convert.FromHexString("30020500"));
        Assert.IsTrue(reader.MoveNext());

        var error = Assert.ThrowsExactly<Asn1InvalidTagException>(() => {
            if (sibling) {
                reader.MoveNextSiblingAndExpectTags(Asn1Type.NULL);
            } else {
                reader.MoveNextAndExpectTags(Asn1Type.NULL);
            }
        });

        Assert.AreEqual(Asn1ErrorCode.EndOfData, error.ErrorCode);
        Assert.AreEqual(4, error.Offset);
        Assert.AreEqual(2, reader.Offset);
    }

    [TestMethod]
    public void TagExtendingPastEnclosingValueReportsCorruptData() {
        var reader = new Asn1Reader(Convert.FromHexString("30020401"));

        var error = Assert.ThrowsExactly<Asn1InvalidTagException>(() => reader.MoveNextAndExpectTags(Asn1Type.OCTET_STRING));

        Assert.AreEqual(Asn1ErrorCode.CorruptData, error.ErrorCode);
        Assert.AreEqual(2, error.Offset);
    }

    [TestMethod]
    public void ThrowIfHasNextSiblingReportsAbsoluteOffsetWithoutMoving() {
        var root = new Asn1Reader(Convert.FromHexString("30080500300405000500"));
        Assert.IsTrue(root.MoveNext());
        Assert.IsTrue(root.MoveNextSibling());
        Asn1Reader branch = root.GetReader();
        branch.ThrowIfHasNextSibling();
        Assert.IsTrue(branch.MoveNext());

        var error = Assert.ThrowsExactly<Asn1InvalidTagException>(branch.ThrowIfHasNextSibling);
        Assert.AreEqual(8, error.Offset);
        Assert.AreEqual(Asn1ErrorCode.ExpectedEndOfData, error.ErrorCode);
        Assert.AreEqual(2, branch.Offset);

        Assert.IsTrue(branch.MoveNextSibling());
        branch.ThrowIfHasNextSibling();
        Assert.AreEqual(4, branch.Offset);
    }

    [TestMethod]
    public void ChildReaderSharesSnapshotAndKeepsItsOwnPosition() {
        Byte[] source = [0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0xff];
        var parent = new Asn1Reader(source);
        source[4] = 0xff;

        Assert.AreEqual(8, parent.Length);
        Assert.IsTrue(parent.MoveNext());
        ReadOnlyMemory<Byte> firstTag = parent.GetTagRawDataAsMemory();
        Asn1Reader child = parent.GetReader();
        Assert.AreEqual(firstTag, child.GetRawDataAsMemory());
        Assert.IsTrue(parent.MoveNextSibling());
        Assert.AreEqual((Byte)2, parent.GetPayloadAsMemory().Span[0]);
        Assert.AreEqual(0, child.Offset);
        Assert.AreEqual((Byte)1, child.GetPayloadAsMemory().Span[0]);
    }

    [TestMethod]
    [DataRow(0, true, 5)]
    [DataRow(1, false, 7)]
    public void DetectsNestedAsn1OnlyInOctetAlignedBitStrings(Int32 unusedBits, Boolean isConstructed, Int32 nextOffset) {
        Byte[] raw = [0x30, 0x07, 0x03, 0x03, (Byte)unusedBits, 0x05, 0x00, 0x05, 0x00];
        var reader = new Asn1Reader(raw);
        Assert.IsTrue(reader.MoveNext());
        Assert.AreEqual((Byte)Asn1Type.BIT_STRING, reader.Tag);
        Assert.AreEqual(isConstructed, reader.IsConstructed);
        Assert.IsTrue(reader.MoveNext());
        Assert.AreEqual(nextOffset, reader.Offset);
        Assert.AreEqual((Byte)Asn1Type.NULL, reader.Tag);
    }

    [TestMethod]
    public void TestTruncatedSource() {
        var bb = new Byte[] { 48, 2, 5, 0 };
        var asn = new Asn1Reader(bb.AsMemory());
        bb[3] = 1;
    }
}
