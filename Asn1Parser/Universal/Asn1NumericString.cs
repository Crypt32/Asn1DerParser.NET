using System;
using System.IO;
using System.Text;
using SysadminsLV.Asn1Parser.Utils.CLRExtensions;

namespace SysadminsLV.Asn1Parser.Universal;

/// <summary>
/// Represents an ASN.1 <strong>NumericString</strong> data type. Its alphabet consists of ASCII digits
/// (0-9) and the ASCII space (U+0020).
/// </summary>
public sealed class Asn1NumericString : Asn1String {
    const Asn1Type TYPE = Asn1Type.NumericString;

    /// <summary>
    /// Initializes a new instance of the <strong>Asn1NumericString</strong> class from an <see cref="Asn1Reader"/>
    /// object.
    /// </summary>
    /// <param name="asn">Existing <see cref="Asn1Reader"/> object.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// Current position in the <strong>ASN.1</strong> object is not <strong>NumericString</strong> data type.
    /// </exception>
    /// <exception cref="InvalidDataException">
    /// Input data contains invalid NumericString character.
    /// </exception>
    public Asn1NumericString(Asn1Reader asn) : base(asn, TYPE) { }
    /// <summary>
    /// Initializes a new instance of <strong>Asn1NumericString</strong> from an ASN.1-encoded memory buffer.
    /// </summary>
    /// <param name="rawData">ASN.1-encoded memory buffer.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// <strong>rawData</strong> is not <strong>NumericString</strong> data type.
    /// </exception>
    /// <exception cref="InvalidDataException">
    /// Input data contains invalid NumericString character.
    /// </exception>
    public Asn1NumericString(ReadOnlyMemory<Byte> rawData) : this(new Asn1Reader(rawData)) { }
    /// <summary>
    /// Initializes a new instance of the <strong>Asn1NumericString</strong> class from a Unicode string.
    /// </summary>
    /// <param name="inputString">The string to encode.</param>
    /// <exception cref="ArgumentNullException"><paramref name="inputString"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// Input data contains invalid NumericString character.
    /// </exception>
    public Asn1NumericString(String inputString) : base(TYPE) {
        if (inputString is null) {
            throw new ArgumentNullException(nameof(inputString));
        }
        foreach (Char character in inputString) {
            if (!isNumericCharacter(character)) {
                throw new ArgumentException(String.Format(InvalidType, TYPE), nameof(inputString));
            }
        }
        Initialize(Asn1Utils.EncodeAsReader(Encoding.ASCII.GetBytes(inputString).AsSpan(), TYPE));
        Value = inputString;
    }

    protected override Boolean IsValidString(ReadOnlySpan<Byte> value) {
        foreach (Byte octet in value) {
            if (!isNumericCharacter(octet)) {
                return false;
            }
        }
        return true;
    }

    protected override String Decode(ReadOnlySpan<Byte> payload) {
        return Encoding.ASCII.GetString(payload);
    }

    static Boolean isNumericCharacter(Int32 value) {
        return value is ' ' or (>= '0' and <= '9');
    }
}
