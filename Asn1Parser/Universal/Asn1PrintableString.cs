using System;
using System.IO;
using System.Text;
using SysadminsLV.Asn1Parser.Utils.CLRExtensions;

namespace SysadminsLV.Asn1Parser.Universal;

/// <summary>
/// Represents an ASN.1 <strong>PrintableString</strong> data type. Its alphabet consists of ASCII letters,
/// digits, space, and the punctuation <c>'()+,-./:=?</c>.
/// </summary>
public sealed class Asn1PrintableString : Asn1String {
    const Asn1Type TYPE = Asn1Type.PrintableString;
    const String PUNCTUATION_AND_SPACE = " '()+,-./:=?";

    /// <summary>
    /// Initializes a new instance of the <strong>Asn1PrintableString</strong> class from an <see cref="Asn1Reader"/>
    /// object.
    /// </summary>
    /// <param name="asn">Existing <see cref="Asn1Reader"/> object.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// Current position in the <strong>ASN.1</strong> object is not <strong>PrintableString</strong> data type.
    /// </exception>
    /// <exception cref="InvalidDataException">
    /// Input data contains invalid PrintableString character.
    /// </exception>
    public Asn1PrintableString(Asn1Reader asn) : base(asn, TYPE) { }
    /// <summary>
    /// Initializes a new instance of <strong>Asn1PrintableString</strong> from an ASN.1-encoded memory buffer.
    /// </summary>
    /// <param name="rawData">ASN.1-encoded memory buffer.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// <strong>rawData</strong> is not <strong>PrintableString</strong> data type.
    /// </exception>
    /// <exception cref="InvalidDataException">
    /// Input data contains invalid PrintableString character.
    /// </exception>
    public Asn1PrintableString(ReadOnlyMemory<Byte> rawData) : this(new Asn1Reader(rawData)) { }
    /// <summary>
    /// Initializes a new instance of the <strong>Asn1PrintableString</strong> class from a string.
    /// </summary>
    /// <param name="inputString">The string to encode.</param>
    /// <exception cref="ArgumentNullException"><paramref name="inputString"/> is null.</exception>
    /// <exception cref="ArgumentException">
    /// <paramref name="inputString"/> contains characters outside the PrintableString alphabet.
    /// </exception>
    public Asn1PrintableString(String inputString) : base(TYPE) {
        if (inputString is null) {
            throw new ArgumentNullException(nameof(inputString));
        }
        foreach (Char character in inputString) {
            if (!isPrintableCharacter(character)) {
                throw new ArgumentException(String.Format(InvalidType, TYPE), nameof(inputString));
            }
        }
        Initialize(Asn1Utils.EncodeAsReader(Encoding.ASCII.GetBytes(inputString).AsSpan(), TYPE));
        Value = inputString;
    }

    protected override Boolean IsValidString(ReadOnlySpan<Byte> value) {
        foreach (Byte octet in value) {
            if (!isPrintableCharacter((Char)octet)) {
                return false;
            }
        }
        return true;
    }

    protected override String Decode(ReadOnlySpan<Byte> payload) {
        return Encoding.ASCII.GetString(payload);
    }

    static Boolean isPrintableCharacter(Char value) {
        return value is (>= 'A' and <= 'Z') or (>= 'a' and <= 'z') or (>= '0' and <= '9')
            || PUNCTUATION_AND_SPACE.IndexOf(value) >= 0;
    }
}
