using System;
using System.Buffers.Binary;
using System.IO;
using System.Text;
using SysadminsLV.Asn1Parser.Utils.CLRExtensions;

namespace SysadminsLV.Asn1Parser.Universal;

/// <summary>
/// Represents an ASN.1 <strong>BMPString</strong>, with each character encoded as two big-endian bytes.
/// </summary>
public sealed class Asn1BMPString : Asn1String {
    const Asn1Type TYPE = Asn1Type.BMPString;

    /// <summary>
    /// Initializes a new instance of the <strong>Asn1BMPString</strong> class from an <see cref="Asn1Reader"/>
    /// object.
    /// </summary>
    /// <param name="asn">Existing <see cref="Asn1Reader"/> object.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// Current position in the <strong>ASN.1</strong> object is not <strong>BMPString</strong>.
    /// </exception>
    /// <exception cref="InvalidDataException">The payload has an odd length or an invalid BMP code unit.</exception>
    public Asn1BMPString(Asn1Reader asn) : base(asn, TYPE) { }
    /// <summary>
    /// Initializes a new instance of <strong>Asn1BMPString</strong> from an ASN.1-encoded memory buffer.
    /// </summary>
    /// <param name="rawData">ASN.1-encoded memory buffer.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// <strong>rawData</strong> is not <strong>BMPString</strong> data type.
    /// </exception>
    /// <exception cref="InvalidDataException">The payload has an odd length or an invalid BMP code unit.</exception>
    public Asn1BMPString(ReadOnlyMemory<Byte> rawData) : this(new Asn1Reader(rawData)) { }
    /// <summary>
    /// Initializes a new instance of the <strong>Asn1BMPString</strong> class from a Unicode Basic Multilingual Plane string.
    /// </summary>
    /// <param name="inputString">The Unicode string to encode.</param>
    /// <exception cref="ArgumentNullException"><paramref name="inputString"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="inputString"/> contains a surrogate, U+FFFE, or U+FFFF.
    /// </exception>
    public Asn1BMPString(String inputString) : base(TYPE) {
        if (inputString is null) {
            throw new ArgumentNullException(nameof(inputString));
        }
        foreach (Char codeUnit in inputString) {
            if (!isValidCodeUnit(codeUnit)) {
                throw new ArgumentException(String.Format(InvalidType, TYPE), nameof(inputString));
            }
        }

        Initialize(Asn1Utils.EncodeAsReader(Encoding.BigEndianUnicode.GetBytes(inputString), TYPE));
        Value = inputString;
    }

    protected override Boolean IsValidString(ReadOnlySpan<Byte> payload) {
        if (payload.Length % 2 != 0) {
            return false;
        }
        for (Int32 offset = 0; offset < payload.Length; offset += 2) {
            Char codeUnit = (Char)BinaryPrimitives.ReadUInt16BigEndian(payload.Slice(offset, 2));
            if (!isValidCodeUnit(codeUnit)) {
                return false;
            }
        }
        return true;
    }

    protected override String Decode(ReadOnlySpan<Byte> payload) {
        return Encoding.BigEndianUnicode.GetString(payload);
    }

    static Boolean isValidCodeUnit(Char codeUnit) {
        return !Char.IsSurrogate(codeUnit) && codeUnit < '\uFFFE';
    }
}
