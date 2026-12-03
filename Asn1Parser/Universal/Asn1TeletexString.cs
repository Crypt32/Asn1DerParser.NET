using System;
using System.IO;
using System.Text;
using SysadminsLV.Asn1Parser.Utils.CLRExtensions;

namespace SysadminsLV.Asn1Parser.Universal;

/// <summary>
/// Represents an ASN.1 TeletexString (T61String).
/// </summary>
/// <remarks>
/// The public constructors use the .NET T61String compatibility convention for legacy data:
/// they write UTF-8 under the TeletexString tag and read UTF-8 with an ISO-8859-1 fallback.
/// The strict factories support the initial ISO-IR 102 graphic set, SPACE, and DELETE.
/// Additional T.61 sets, control sets, and ISO/IEC 2022 escape sequences are outside that repertoire.
/// For new X.509 DirectoryString values, RFC 5280 specifies UTF8String or PrintableString
/// subject to its legacy interoperability exceptions.
/// </remarks>
public sealed class Asn1TeletexString : Asn1String {
    const Asn1Type TYPE = Asn1Type.TeletexString;
    static readonly UTF8Encoding _utf8 = new(false, true);
    static readonly Encoding _latin1 = Encoding.GetEncoding("iso-8859-1");
    static readonly String _invalidValueMessage = String.Format(InvalidType, TYPE);

    /// <summary>
    /// Reads a TeletexString as UTF-8, falling back to ISO-8859-1 for the entire payload if UTF-8 decoding fails.
    /// </summary>
    /// <param name="asn">Existing <see cref="Asn1Reader"/> object.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// Current position in the <strong>ASN.1</strong> object is not <strong>TeletexString</strong>.
    /// </exception>
    public Asn1TeletexString(Asn1Reader asn) : base(asn, TYPE) { }
    /// <summary>
    /// Reads an encoded TeletexString as UTF-8, falling back to ISO-8859-1 for the entire payload if UTF-8 decoding fails.
    /// </summary>
    /// <param name="rawData">ASN.1-encoded memory buffer.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// <strong>rawData</strong> parameter represents different data type.
    /// </exception>
    public Asn1TeletexString(ReadOnlyMemory<Byte> rawData) : this(new Asn1Reader(rawData)) { }
    /// <summary>
    /// Writes a string as UTF-8 under the TeletexString tag for .NET compatibility.
    /// </summary>
    /// <param name="inputString">The string to encode.</param>
    /// <exception cref="ArgumentNullException"><paramref name="inputString"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="inputString"/> contains an unpaired UTF-16 surrogate.
    /// </exception>
    public Asn1TeletexString(String inputString) : this(inputString, encodeUtf8(inputString)) { }

    Asn1TeletexString(String inputString, Byte[] payload) : base(TYPE) {
        Initialize(Asn1Utils.EncodeAsReader(payload, TYPE));
        Value = inputString;
    }

    Asn1TeletexString(Asn1Reader asn, PayloadDecoder decoder) : base(asn, TYPE, decoder) { }

    /// <summary>Encodes a string using the initial ISO-IR 102 graphic set, SPACE, and DELETE.</summary>
    /// <param name="inputString">The string to encode.</param>
    /// <returns>The encoded TeletexString.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="inputString"/> is null.</exception>
    /// <exception cref="ArgumentException">The string contains a character outside the supported repertoire.</exception>
    public static Asn1TeletexString EncodeStrict(String inputString) {
        if (inputString is null) {
            throw new ArgumentNullException(nameof(inputString));
        }
        return new Asn1TeletexString(inputString, IsoIr102.Encode(inputString, _invalidValueMessage));
    }

    /// <summary>Decodes a TeletexString using the initial ISO-IR 102 graphic set, SPACE, and DELETE.</summary>
    /// <param name="asn">The reader positioned on the TeletexString.</param>
    /// <returns>The decoded TeletexString.</returns>
    /// <exception cref="ArgumentNullException"><paramref name="asn"/> is null.</exception>
    /// <exception cref="Asn1InvalidTagException">The current tag is not TeletexString.</exception>
    /// <exception cref="InvalidDataException">The payload contains a byte outside the supported repertoire.</exception>
    public static Asn1TeletexString DecodeStrict(Asn1Reader asn) {
        return new Asn1TeletexString(asn, payload => IsoIr102.Decode(payload, _invalidValueMessage));
    }

    /// <summary>Decodes a TeletexString using the initial ISO-IR 102 graphic set, SPACE, and DELETE.</summary>
    /// <param name="rawData">The ASN.1-encoded TeletexString.</param>
    /// <returns>The decoded TeletexString.</returns>
    /// <exception cref="Asn1InvalidTagException">The encoded tag is not TeletexString.</exception>
    /// <exception cref="InvalidDataException">The payload contains a byte outside the supported repertoire.</exception>
    public static Asn1TeletexString DecodeStrict(ReadOnlyMemory<Byte> rawData) {
        return DecodeStrict(new Asn1Reader(rawData));
    }

    protected override String Decode(ReadOnlySpan<Byte> payload) {
        try {
            return _utf8.GetString(payload);
        } catch (DecoderFallbackException) {
            return _latin1.GetString(payload);
        }
    }

    static Byte[] encodeUtf8(String inputString) {
        if (inputString is null) {
            throw new ArgumentNullException(nameof(inputString));
        }
        try {
            return _utf8.GetBytes(inputString);
        } catch (EncoderFallbackException e) {
            throw new ArgumentException(_invalidValueMessage, nameof(inputString), e);
        }
    }
}
