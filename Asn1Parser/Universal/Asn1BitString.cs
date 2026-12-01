using System;
using System.IO;
using System.Text;
using System.Threading;

namespace SysadminsLV.Asn1Parser.Universal;

/// <summary>
/// Represents a <strong>BIT_STRING</strong> ASN.1 tag object.
/// </summary>
public sealed class Asn1BitString : Asn1Universal {
    const Asn1Type TYPE = Asn1Type.BIT_STRING;
    Byte[]? localValue;

    /// <summary>
    /// Initializes a new instance of the <strong>Asn1BitString</strong> class from an <see cref="Asn1Reader"/>
    /// object.
    /// </summary>
    /// <param name="asn">Existing <see cref="Asn1Reader"/> object.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// Current position in the <strong>ASN.1</strong> object is not <strong>BIT_STRING</strong> data type.
    /// </exception>
    public Asn1BitString(Asn1Reader asn) : base(asn, TYPE) {
        ReadOnlySpan<Byte> payload = asn.GetPayloadAsMemory().Span;
        if (payload.IsEmpty || !isValidUnusedBitCount(payload[0], payload.Length - 1)) {
            throw new InvalidDataException(String.Format(InvalidType, TYPE.ToString()));
        }
        UnusedBits = payload[0];
    }
    /// <summary>
    /// Initializes a new instance of <strong>Asn1BitString</strong> from an ASN.1-encoded memory buffer.
    /// </summary>
    /// <param name="rawData">ASN.1-encoded memory buffer.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// <strong>rawData</strong> is not <strong>BIT_STRING</strong> data type.
    /// </exception>
    public Asn1BitString(ReadOnlyMemory<Byte> rawData) : this(new Asn1Reader(rawData)) { }
    /// <summary>
    /// Initializes a new instance of <strong>Asn1BitString</strong> from a raw memory buffer to encode and parameter that indicates
    /// whether the bit length is decremented to exclude trailing zero bits.
    /// </summary>
    /// <param name="valueToEncode">Raw value to encode.</param>
    /// <param name="calculateUnusedBits">
    /// <strong>True</strong> if the bit length is decremented to exclude trailing zero bits. Otherwise <strong>False</strong>.
    /// </param>
    public Asn1BitString(ReadOnlySpan<Byte> valueToEncode, Boolean calculateUnusedBits) : base(TYPE) {
        m_encode(valueToEncode, calculateUnusedBits, 0);
    }
    ///  <summary>
    /// Initializes a new instance of <strong>Asn1BitString</strong> from a raw memory buffer to encode and a number of unused bits
    /// in a current bit string.
    /// </summary>
    /// <param name="valueToEncode">Raw value to encode.</param>
    /// <param name="unusedBits">Number of unused bits in the final byte. These bits are cleared during encoding.</param>
    /// <exception cref="ArgumentOutOfRangeException">
    /// <paramref name="unusedBits"/> exceeds seven or is nonzero for an empty value.
    /// </exception>
    public Asn1BitString(ReadOnlySpan<Byte> valueToEncode, Byte unusedBits) : base(TYPE) {
        m_encode(valueToEncode, false, unusedBits);
    }

    /// <summary>
    /// Gets the count of unused bits in the current <strong>BIT_STRING</strong>.
    /// </summary>
    public Byte UnusedBits { get; private set; }
    /// <summary>
    /// Gets a mutable copy of the value. Subsequent calls return the same array.
    /// </summary>
    [Obsolete("Use 'GetValue()' method instead.")]
    public Byte[] Value => Volatile.Read(ref localValue) ?? getValueCopy();

    Byte[] getValueCopy() {
        Byte[] copy = GetValue().ToArray();
        return Interlocked.CompareExchange(ref localValue, copy, null) ?? copy;
    }

    void m_encode(ReadOnlySpan<Byte> value, Boolean calc, Byte unusedBits) {
        if (calc) {
            Int32 length = value.Length;
            while (length > 0 && value[length - 1] == 0) {
                length--;
            }
            value = value.Slice(0, length);
            unusedBits = CalculateUnusedBits(value);
        }
        if (!isValidUnusedBitCount(unusedBits, value.Length)) {
            throw new ArgumentOutOfRangeException(nameof(unusedBits), unusedBits,
                "The unused bit count must be between zero and seven and must be zero for an empty value.");
        }
        UnusedBits = unusedBits;
        Span<Byte> v = new Byte[value.Length + 1];
        v[0] = UnusedBits;
        value.CopyTo(v.Slice(1));
        if (unusedBits != 0) {
            Int32 unusedMask = (1 << unusedBits) - 1;
            v[v.Length - 1] = (Byte)(v[v.Length - 1] & ~unusedMask);
        }
        Initialize(Asn1Utils.EncodeAsReader(v, TYPE));
    }

    static Boolean isValidUnusedBitCount(Byte unusedBits, Int32 valueLength) {
        return unusedBits <= 7 && (valueLength != 0 || unusedBits == 0);
    }

    /// <summary>
    /// Gets formatted tag value.
    /// </summary>
    /// <returns>Formatted tag value.</returns>
    public override String GetDisplayValue() {
        var SB = new StringBuilder();
        SB.AppendFormat("Unused bits={0}\r\n", UnusedBits);
        String tempString = AsnFormatter.BinaryToString(GetValue().Span, EncodingType.HexAddress);
        SB.AppendFormat("{0}\r\n", tempString.Replace("\r\n", "\r\n    ").TrimEnd());

        return SB.ToString();
    }
    /// <summary>
    /// Gets raw value of BIT_STRING without unused bits identifier.
    /// </summary>
    /// <returns>A read-only slice of the internal payload, excluding the unused-bit count.</returns>
    public ReadOnlyMemory<Byte> GetValue() {
        return GetPayloadAsMemory().Slice(1);
    }

    /// <summary>
    /// Calculates the number of bits left unused in the final byte of content.
    /// </summary>
    /// <param name="bytes">A byte array to process.</param>
    /// <returns>The number of unused bits, or zero if <paramref name="bytes"/> is empty.</returns>
    public static Byte CalculateUnusedBits(ReadOnlySpan<Byte> bytes) {
        return bytes.IsEmpty ? (Byte)0 : CalculateUnusedBits(bytes[bytes.Length - 1]);
    }
    /// <summary>
    /// Calculates the number of bits left unused in the specified byte.
    /// </summary>
    /// <param name="b">The final byte of content</param>
    /// <returns>The number of unused bits.</returns>
    public static Byte CalculateUnusedBits(Byte b) {
        Byte unused = 0;
        Byte mask = 1;
        while ((mask & b) == 0 && mask < 128) {
            unused++;
            mask <<= 1;
        }

        return unused;
    }
}
