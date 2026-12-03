using System;
using System.IO;
using System.Linq;
using System.Text;
using SysadminsLV.Asn1Parser.Utils.CLRExtensions;

namespace SysadminsLV.Asn1Parser.Universal;

/// <summary>
/// Represents an ASN.1 <strong>IA5String</strong> data type. Its alphabet is the full ASCII
/// repertoire (U+0000 through U+007F), including control characters.
/// </summary>
public sealed class Asn1IA5String : Asn1String {
    const Asn1Type TYPE = Asn1Type.IA5String;
    const Byte MAX_ASCII = 0x7F;

    /// <summary>
    /// Initializes a new instance of the <strong>Asn1IA5String</strong> class from an <see cref="Asn1Reader"/>
    /// object.
    /// </summary>
    /// <param name="asn">Existing <see cref="Asn1Reader"/> object.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// Current position in the <strong>ASN.1</strong> object is not <strong>IA5String</strong> data type.
    /// </exception>
    /// <exception cref="InvalidDataException">
    /// Input data contains invalid IA5String character.
    /// </exception>
    public Asn1IA5String(Asn1Reader asn) : base(asn, TYPE) { }
    /// <summary>
    /// Initializes a new instance of <strong>Asn1IA5String</strong> from a ASN.1-encoded memory buffer.
    /// </summary>
    /// <param name="rawData">ASN.1-encoded memory buffer.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// <strong>rawData</strong> is not <strong>IA5String</strong> data type.
    /// </exception>
    /// <exception cref="InvalidDataException">
    /// Input data contains invalid IA5String character.
    /// </exception>
    public Asn1IA5String(ReadOnlyMemory<Byte> rawData) : this(new Asn1Reader(rawData)) { }
    /// <summary>
    /// Initializes a new instance of the <strong>Asn1IA5String</strong> class from a Unicode string.
    /// </summary>
    /// <param name="inputString">The string to encode.</param>
    /// <exception cref="ArgumentNullException"><paramref name="inputString"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// Input data contains invalid IA5String character.
    /// </exception>
    public Asn1IA5String(String inputString) : base(TYPE) {
        if (inputString is null) {
            throw new ArgumentNullException(nameof(inputString));
        }
        if (inputString.Any(c => c > MAX_ASCII)) {
            throw new ArgumentException(String.Format(InvalidType, TYPE), nameof(inputString));
        }
        Value = inputString;
        Initialize(Asn1Utils.EncodeAsReader(Encoding.ASCII.GetBytes(inputString).AsSpan(), TYPE));
    }
    protected override Boolean IsValidString(ReadOnlySpan<Byte> value) {
        foreach (Byte octet in value) {
            if (octet > MAX_ASCII) {
                return false;
            }
        }
        return true;
    }

    protected override String Decode(ReadOnlySpan<Byte> payload) {
        return Encoding.ASCII.GetString(payload);
    }
}
