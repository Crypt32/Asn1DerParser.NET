using System;
using System.IO;
using System.Text;
using SysadminsLV.Asn1Parser.Universal;
using SysadminsLV.Asn1Parser.Utils.CLRExtensions;

namespace SysadminsLV.Asn1Parser;

/// <summary>
/// Contains utility methods for ASN.1 data.
/// </summary>
/// <remarks>
/// Static methods of this class provides an encoders and decoders for the generic .NET types and unmanaged
/// structures.
/// <para>Static methods (except <see cref="Encode(ReadOnlySpan{Byte}, Byte)">Encode(ReadOnlySpan&lt;Byte&gt;, Byte)</see>
/// and <see cref="Encode(ReadOnlySpan{Byte}, Asn1Type)">Encode(ReadOnlySpan&lt;Byte&gt;, Asn1Type)</see>) strictly verify
/// whether the encoded or source data is valid for the specific ASN.1 type. If the data is not appropriate
/// for the method, it throws <see cref="InvalidDataException"/>
/// </para>
/// </remarks>
public static class Asn1Utils {
    #region ASN.1 helper methods
    /// <summary>
    /// Generates tag length header for specified size.
    /// </summary>
    /// <param name="payloadLength">A projected tag length.</param>
    /// <returns>Encoded tag length header. Return value do not contain tag and payload.</returns>
    public static Byte[] GetLengthBytes(Int32 payloadLength) {
        Byte[] result = new Byte[GetLengthByteCount(payloadLength)];
        WriteLengthBytes(payloadLength, result);
        return result;
    }

    internal static Int32 GetLengthByteCount(Int32 payloadLength) {
        if (payloadLength < 128) {
            return 1;
        }
        Int32 length = 2;
        while (payloadLength >= 256) {
            payloadLength >>= 8;
            length++;
        }
        return length;
    }

    // The destination is the exact length field, including the long-form prefix.
    internal static void WriteLengthBytes(Int32 payloadLength, Span<Byte> destination) {
        if (destination.Length == 1) {
            destination[0] = (Byte)payloadLength;
            return;
        }
        destination[0] = (Byte)(0x80 | (destination.Length - 1));
        for (Int32 i = destination.Length - 1; i > 0; i--) {
            destination[i] = (Byte)(payloadLength & 0xff);
            payloadLength >>= 8;
        }
    }
    /// <summary>
    /// Calculates the ASN.1 payload length from a given ASN.1 length header.
    /// </summary>
    /// <param name="asnHeader">A byte array that represents ASN.1 length header excluding tag and payload.</param>
    /// <exception cref="OverflowException">
    /// The length field is incomplete, indefinite, or uses more than four bytes for the length value.
    /// </exception>
    /// <returns>ASN.1 payload length in bytes.</returns>
    public static Int64 CalculatePayloadLength(ReadOnlySpan<Byte> asnHeader) {
        if (asnHeader.Length == 0) {
            return 0;
        }
        if (!TryReadLength(asnHeader, out Int32 _, out Int64 payloadLength)) {
            throw new OverflowException("The ASN.1 length field is incomplete or unsupported.");
        }

        return payloadLength;
    }

    internal static Boolean TryReadLength(ReadOnlySpan<Byte> data, out Int32 fieldLength, out Int64 payloadLength) {
        fieldLength = 0;
        payloadLength = 0;
        if (data.IsEmpty) {
            return false;
        }
        if (data[0] < 128) {
            fieldLength = 1;
            payloadLength = data[0];
            return true;
        }

        Int32 lengthBytes = data[0] - 128;
        if (lengthBytes is < 1 or > 4 || data.Length <= lengthBytes) {
            return false;
        }
        fieldLength = 1 + lengthBytes;
        for (Int32 i = 1; i < fieldLength; i++) {
            payloadLength = (payloadLength << 8) | data[i];
        }

        return true;
    }
    /// <summary>
    /// Wraps encoded data to an ASN.1 type/structure.
    /// </summary>
    /// <remarks>This method do not check whether the data in <strong>rawData</strong> is valid data for specified enclosing type.</remarks>
    /// <param name="rawData">A byte array to wrap.</param>
    /// <param name="type">An enumeration of <see cref="Asn1Type"/>.</param>
    /// <returns>Wrapped encoded byte array.</returns>
    /// <remarks>If <strong>rawData</strong> is null, an empty tag is encoded.</remarks>
    [Obsolete("Consider the use of other overloads that accept 'ReadOnlySpan' as a parameter.")]
    public static Byte[] Encode(Byte[] rawData, Asn1Type type) {
        return Encode(rawData.AsSpan(), type);
    }
    /// <summary>
    /// Wraps encoded data to an ASN.1 type/structure.
    /// </summary>
    /// <remarks>This method do not check whether the data in <strong>rawData</strong> is valid data for specified enclosing type.</remarks>
    /// <param name="rawData">A byte array to wrap.</param>
    /// <param name="enclosingTag">An enumeration of <see cref="Asn1Type"/>.</param>
    /// <returns>Wrapped encoded byte array.</returns>
    /// <remarks>If <strong>rawData</strong> is null, an empty tag is encoded.</remarks>
    [Obsolete("Consider the use of other overloads that accept 'ReadOnlySpan' as a parameter.")]
    public static Byte[] Encode(Byte[] rawData, Byte enclosingTag) {
        return Encode(rawData.AsSpan(), enclosingTag);
    }
    /// <summary>
    /// Wraps encoded data to an ASN.1 type/structure.
    /// </summary>
    /// <remarks>This method do not check whether the data in <strong>rawData</strong> is valid data for specified enclosing type.</remarks>
    /// <param name="rawData">A byte array to wrap.</param>
    /// <param name="enclosingTag">An enumeration of <see cref="Asn1Type"/> type represented as byte.</param>
    /// <returns>Wrapped encoded byte array.</returns>
    /// <remarks>If <strong>rawData</strong> is null, an empty tag is encoded.</remarks>
    public static Byte[] Encode(ReadOnlySpan<Byte> rawData, Byte enclosingTag) {
        Int32 lengthByteCount = GetLengthByteCount(rawData.Length);
        Int32 headerLength = 1 + lengthByteCount;
        Byte[] result = new Byte[headerLength + rawData.Length];
        result[0] = enclosingTag;
        WriteLengthBytes(rawData.Length, result.AsSpan(1, lengthByteCount));
        rawData.CopyTo(result.AsSpan(headerLength));

        return result;
    }
    /// <summary>
    /// Wraps encoded data to an ASN.1 type/structure.
    /// </summary>
    /// <remarks>This method do not check whether the data in <strong>rawData</strong> is valid data for specified enclosing type.</remarks>
    /// <param name="rawData">A byte array to wrap.</param>
    /// <param name="type">An enumeration of <see cref="Asn1Type"/>.</param>
    /// <returns>Wrapped encoded byte array.</returns>
    /// <remarks>If <strong>rawData</strong> is null, an empty tag is encoded.</remarks>
    public static Byte[] Encode(ReadOnlySpan<Byte> rawData, Asn1Type type) {
        return Encode(rawData, (Byte)type);
    }
    /// <summary>
    /// Wraps encoded data to an ASN.1 type/structure and returns ASN.1 reader instance.
    /// </summary>
    /// <remarks>This method do not check whether the data in <strong>rawData</strong> is valid data for specified enclosing type.</remarks>
    /// <param name="rawData">A byte array to wrap.</param>
    /// <param name="type">An enumeration of <see cref="Asn1Type"/>.</param>
    /// <returns>ASN.1 reader that represents encoded type.</returns>
    /// <remarks>If <strong>rawData</strong> is null, an empty tag is encoded.</remarks>
    public static Asn1Reader EncodeAsReader(ReadOnlySpan<Byte> rawData, Asn1Type type) {
        return Asn1Reader.FromOwnedBuffer(Encode(rawData, (Byte)type));
    }
    /// <summary>
    /// Wraps encoded data to an ASN.1 type/structure and returns ASN.1 reader instance.
    /// </summary>
    /// <remarks>This method do not check whether the data in <strong>rawData</strong> is valid data for specified enclosing type.</remarks>
    /// <param name="rawData">A byte array to wrap.</param>
    /// <param name="enclosingTag">An enumeration of <see cref="Asn1Type"/>.</param>
    /// <returns>ASN.1 reader that represents encoded type.</returns>
    /// <remarks>If <strong>rawData</strong> is null, an empty tag is encoded.</remarks>
    public static Asn1Reader EncodeAsReader(ReadOnlySpan<Byte> rawData, Byte enclosingTag) {
        return Asn1Reader.FromOwnedBuffer(Encode(rawData, enclosingTag));
    }
    #endregion

    #region internal
    public static String GetViewValue(Asn1Reader asn) {
        if (asn is null) {
            throw new ArgumentNullException(nameof(asn));
        }

        if (asn.PayloadLength == 0 && asn.Tag != (Byte)Asn1Type.NULL) {
            return "NULL";
        }

        return asn.Tag switch {
            (Byte)Asn1Type.BOOLEAN           => new Asn1Boolean(asn).Value.ToString(),
            (Byte)Asn1Type.INTEGER           => new Asn1Integer(asn).Value.ToString(),
            (Byte)Asn1Type.BIT_STRING        => decodeBitString(asn),
            (Byte)Asn1Type.OCTET_STRING      => decodeOctetString(asn),
            (Byte)Asn1Type.NULL              => null,
            (Byte)Asn1Type.OBJECT_IDENTIFIER => new Asn1ObjectIdentifier(asn).GetDisplayValue(),
            (Byte)Asn1Type.UTF8String        => new Asn1UTF8String(asn).Value,
            (Byte)Asn1Type.NumericString
                or (Byte)Asn1Type.PrintableString
                or (Byte)Asn1Type.TeletexString
                or (Byte)Asn1Type.VideotexString
                or (Byte)Asn1Type.IA5String => decodeAsciiString(asn),
            (Byte)Asn1Type.UTCTime          => decodeUtcTime(asn),
            (Byte)Asn1Type.BMPString        => new Asn1BMPString(asn).Value,
            (Byte)Asn1Type.GeneralizedTime  => decodeGeneralizedTime(asn),
            _                               => (asn.Tag & (Byte)Asn1Type.TAG_MASK) == 6
                ? new Asn1UTF8String(asn).Value
                : decodeOctetString(asn)
        };
    }
    static String decodeBitString(Asn1Reader asn) {
        return String.Format(
            "Unused bits: {0} : {1}",
            asn[asn.PayloadStartOffset],
            AsnFormatter.BinaryToString(
                asn.GetRawDataAsMemory().Slice(asn.PayloadStartOffset + 1, asn.PayloadLength - 1).Span,
                EncodingType.HexRaw,
                EncodingFormat.NOCRLF)
        );
    }
    static String decodeOctetString(Asn1Reader asn) {
        return AsnFormatter.BinaryToString(
            asn.GetRawDataAsMemory().Slice(asn.PayloadStartOffset, asn.PayloadLength).Span,
            EncodingType.HexRaw,
            EncodingFormat.NOCRLF);
    }
    static String decodeAsciiString(Asn1Reader asn) {
        return Encoding.ASCII.GetString(asn.GetRawDataAsMemory().Slice(asn.PayloadStartOffset, asn.PayloadLength).Span);
    }
    static String decodeUtcTime(Asn1Reader asn) {
        DateTime dt = new Asn1UtcTime(asn).Value;

        return dt.ToShortDateString() + " " + dt.ToShortTimeString();
    }
    static String decodeGeneralizedTime(Asn1Reader asn) {
        DateTime dt = new Asn1GeneralizedTime(asn).Value;

        return dt.ToShortDateString() + " " + dt.ToShortTimeString();
    }
    #endregion
}
