using System;
using System.IO;
using System.Text;
using SysadminsLV.Asn1Parser.Utils.CLRExtensions;

namespace SysadminsLV.Asn1Parser.Universal;

/// <summary>
/// Represents an ASN.1 <strong>UTF8String</strong>, a Unicode string encoded as UTF-8.
/// </summary>
public sealed class Asn1UTF8String : Asn1String {
    const Asn1Type TYPE = Asn1Type.UTF8String;
    static readonly UTF8Encoding _utf8 = new(false, true);

    /// <summary>
    /// Initializes a new instance of the <strong>Asn1UTF8String</strong> class from an <see cref="Asn1Reader"/>
    /// object.
    /// </summary>
    /// <param name="asn">Existing <see cref="Asn1Reader"/> object.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// Current position in the <strong>ASN.1</strong> object is not <strong>UTF8String</strong> data type.
    /// </exception>
    /// <exception cref="InvalidDataException">
    /// Input data contains invalid UTF8String character.
    /// </exception>
    public Asn1UTF8String(Asn1Reader asn) : base(asn, TYPE) { }
    /// <summary>
    /// Initializes a new instance of <strong>Asn1UTF8String</strong> from an ASN.1-encoded memory buffer.
    /// </summary>
    /// <param name="rawData">ASN.1-encoded memory buffer.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// <strong>rawData</strong> is not <strong>UTF8String</strong> data type.
    /// </exception>
    /// <exception cref="InvalidDataException">
    /// Input data contains invalid UTF8String character.
    /// </exception>
    public Asn1UTF8String(ReadOnlyMemory<Byte> rawData) : this(new Asn1Reader(rawData)) { }
    /// <summary>
    /// Initializes a new instance of the <strong>Asn1UTF8String</strong> class from a .NET string.
    /// </summary>
    /// <param name="inputString">The Unicode string to encode.</param>
    /// <exception cref="ArgumentNullException"><paramref name="inputString"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="inputString"/> contains an unpaired UTF-16 surrogate.
    /// </exception>
    public Asn1UTF8String(String inputString) : base(TYPE) {
        if (inputString is null) {
            throw new ArgumentNullException(nameof(inputString));
        }

        Byte[] payload;
        try {
            payload = _utf8.GetBytes(inputString);
        } catch (EncoderFallbackException e) {
            throw new ArgumentException(String.Format(InvalidType, TYPE), nameof(inputString), e);
        }

        Initialize(Asn1Utils.EncodeAsReader(payload, TYPE));
        Value = inputString;
    }

    protected override String Decode(ReadOnlySpan<Byte> payload) {
        try {
            return _utf8.GetString(payload);
        } catch (DecoderFallbackException e) {
            throw new InvalidDataException(String.Format(InvalidType, TYPE), e);
        }
    }
}