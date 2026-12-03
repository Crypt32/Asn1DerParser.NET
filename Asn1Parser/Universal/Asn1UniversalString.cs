using System;
using System.IO;
using System.Text;
using SysadminsLV.Asn1Parser.Utils.CLRExtensions;

namespace SysadminsLV.Asn1Parser.Universal;

/// <summary>
/// Represents an ASN.1 <strong>UniversalString</strong>, with each Unicode code point encoded as four big-endian bytes.
/// </summary>
public sealed class Asn1UniversalString : Asn1String {
    const Asn1Type TYPE = Asn1Type.UniversalString;
    static readonly UTF32Encoding utf32be = new(bigEndian: true, byteOrderMark: false, throwOnInvalidCharacters: true);

    /// <summary>
    /// Initializes a new instance of the <strong>Asn1UniversalString</strong> class from an <see cref="Asn1Reader"/>
    /// object.
    /// </summary>
    /// <param name="asn">Existing <see cref="Asn1Reader"/> object.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// Current position in the <strong>ASN.1</strong> object is not <strong>UniversalString</strong> data type.
    /// </exception>
    /// <exception cref="InvalidDataException">The payload is not well-formed UTF-32BE.</exception>
    public Asn1UniversalString(Asn1Reader asn) : base(asn, TYPE) { }
    /// <summary>
    /// Initializes a new instance of <strong>Asn1UniversalString</strong> from an ASN.1-encoded memory buffer.
    /// </summary>
    /// <param name="rawData">ASN.1-encoded memory buffer.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// <strong>rawData</strong> is not <strong>UniversalString</strong> data type.
    /// </exception>
    /// <exception cref="InvalidDataException">The payload is not well-formed UTF-32BE.</exception>
    public Asn1UniversalString(ReadOnlyMemory<Byte> rawData) : this(new Asn1Reader(rawData)) { }
    /// <summary>
    /// Initializes a new instance of the <strong>Asn1UniversalString</strong> class from a Unicode string.
    /// </summary>
    /// <param name="inputString">The Unicode string to encode.</param>
    /// <exception cref="ArgumentNullException"><paramref name="inputString"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="inputString"/> contains an unpaired UTF-16 surrogate.
    /// </exception>
    public Asn1UniversalString(String inputString) : base(TYPE) {
        if (inputString is null) {
            throw new ArgumentNullException(nameof(inputString));
        }

        Byte[] payload;
        try {
            payload = utf32be.GetBytes(inputString);
        } catch (EncoderFallbackException e) {
            throw new ArgumentException(String.Format(InvalidType, TYPE), nameof(inputString), e);
        }

        Initialize(Asn1Utils.EncodeAsReader(payload, TYPE));
        Value = inputString;
    }

    protected override String Decode(ReadOnlySpan<Byte> payload) {
        try {
            return utf32be.GetString(payload);
        } catch (DecoderFallbackException e) {
            throw new InvalidDataException(String.Format(InvalidType, TYPE), e);
        }
    }
}
