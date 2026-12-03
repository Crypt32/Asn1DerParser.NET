using System;
using System.IO;
using System.Linq;
using System.Text;
using SysadminsLV.Asn1Parser.Utils.CLRExtensions;

namespace SysadminsLV.Asn1Parser.Universal;

/// <summary>
/// Represents the ASN.1 <strong>VisibleString</strong> (ISO646String) data type.
/// Its alphabet consists of ASCII characters U+0020 (space) through U+007E (tilde), inclusive.
/// </summary>
public sealed class Asn1VisibleString : Asn1String {
    const Asn1Type TYPE = Asn1Type.VisibleString;
    const Byte MIN_VISIBLE = 0x20;
    const Byte MAX_VISIBLE = 0x7E;

    /// <summary>
    /// Initializes a new instance of the <strong>Asn1VisibleString</strong> class from an <see cref="Asn1Reader"/>
    /// object.
    /// </summary>
    /// <param name="asn">Existing <see cref="Asn1Reader"/> object.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// Current position in the <strong>ASN.1</strong> object is not <strong>VisibleString</strong> data type.
    /// </exception>
    /// <exception cref="InvalidDataException">
    /// Input data contains invalid VisibleString character.
    /// </exception>
    public Asn1VisibleString(Asn1Reader asn) : base(asn, TYPE) { }
    /// <summary>
    /// Initializes a new instance of <strong>Asn1VisibleString</strong> from a ASN.1-encoded memory buffer.
    /// </summary>
    /// <param name="rawData">ASN.1-encoded memory buffer.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// <strong>rawData</strong> is not <strong>VisibleString</strong> data type.
    /// </exception>
    /// <exception cref="InvalidDataException">
    /// Input data contains invalid VisibleString character.
    /// </exception>
    public Asn1VisibleString(ReadOnlyMemory<Byte> rawData) : this(new Asn1Reader(rawData)) { }
    /// <summary>
    /// Initializes a new instance of the <strong>Asn1VisibleString</strong> class from a unicode string.
    /// </summary>
    /// <param name="inputString">The string to encode.</param>
    /// <exception cref="ArgumentNullException"><paramref name="inputString"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// <strong>inputString</strong> contains invalid VisibleString characters
    /// </exception>
    public Asn1VisibleString(String inputString) : base(TYPE) {
        if (inputString is null) {
            throw new ArgumentNullException(nameof(inputString));
        }
        if (inputString.Any(c => !isVisibleCharacter(c))) {
            throw new ArgumentException(String.Format(InvalidType, TYPE), nameof(inputString));
        }
        Value = inputString;
        Initialize(Asn1Utils.EncodeAsReader(Encoding.ASCII.GetBytes(inputString).AsSpan(), TYPE));
    }

    protected override Boolean IsValidString(ReadOnlySpan<Byte> value) {
        foreach (Byte octet in value) {
            if (!isVisibleCharacter(octet)) {
                return false;
            }
        }
        return true;
    }

    protected override String Decode(ReadOnlySpan<Byte> payload) {
        return Encoding.ASCII.GetString(payload);
    }

    static Boolean isVisibleCharacter(Int32 value) {
        return value is >= MIN_VISIBLE and <= MAX_VISIBLE;
    }
}
