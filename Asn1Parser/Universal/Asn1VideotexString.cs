using System;
using System.IO;

namespace SysadminsLV.Asn1Parser.Universal;
/// <summary>
/// Represents an ASN.1 <strong>VideotexString</strong> data type.
/// This implementation supports the initial ISO-IR 102 graphic set, SPACE, and DELETE.
/// </summary>
/// <remarks>Control sets and ISO/IEC 2022 escape sequences are unsupported.</remarks>
public sealed class Asn1VideotexString : Asn1String {
    const Asn1Type TYPE = Asn1Type.VideotexString;
    static readonly String _invalidValueMessage = String.Format(InvalidType, TYPE);

    /// <summary>
    /// Initializes a new instance of the <strong>Asn1VideotexString</strong> class from an <see cref="Asn1Reader"/>
    /// object.
    /// </summary>
    /// <param name="asn">Existing <see cref="Asn1Reader"/> object.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// Current position in the <strong>ASN.1</strong> object is not <strong>VideotexString</strong> data type.
    /// </exception>
    /// <exception cref="InvalidDataException">
    /// The payload contains a byte outside the supported repertoire.
    /// </exception>
    public Asn1VideotexString(Asn1Reader asn) : base(asn, TYPE) { }
    /// <summary>
    /// Initializes a new instance of <strong>Asn1VideotexString</strong> from a ASN.1-encoded memory buffer.
    /// </summary>
    /// <param name="rawData">ASN.1-encoded memory buffer.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// <strong>rawData</strong> is not <strong>VideotexString</strong> data type.
    /// </exception>
    /// <exception cref="InvalidDataException">
    /// The payload contains a byte outside the supported repertoire.
    /// </exception>
    public Asn1VideotexString(ReadOnlyMemory<Byte> rawData) : base(new Asn1Reader(rawData), TYPE) { }
    /// <summary>
    /// Initializes a new instance of the <strong>Asn1VideotexString</strong> class from a string.
    /// </summary>
    /// <param name="inputString">The string to encode.</param>
    /// <exception cref="ArgumentNullException"><paramref name="inputString"/> is null.</exception>
    /// <exception cref="InvalidDataException">
    /// <paramref name="inputString"/> contains characters outside the supported repertoire.
    /// </exception>
    public Asn1VideotexString(String inputString) : base(TYPE) {
        if (inputString is null) {
            throw new ArgumentNullException(nameof(inputString));
        }

        Initialize(Asn1Utils.EncodeAsReader(IsoIr102.Encode(inputString, _invalidValueMessage), TYPE));
        Value = inputString;
    }
    protected override String Decode(ReadOnlySpan<Byte> payload) {
        return IsoIr102.Decode(payload, _invalidValueMessage);
    }
}
