using System;
using System.IO;
using System.Text;

namespace SysadminsLV.Asn1Parser.Universal;
/// <summary>
/// Represents an ASN.1 <strong>VideotexString</strong> data type.
/// This implementation supports the initial ISO-IR 102 graphic set, SPACE, and DELETE.
/// </summary>
/// <remarks>Control sets and ISO/IEC 2022 escape sequences are unsupported.</remarks>
public sealed class Asn1VideotexString : Asn1String {
    const Asn1Type TYPE = Asn1Type.VideotexString;
    const Int32 FIRST_CODE = 0x20;
    // ISO-IR 102 (RFC 1345, T.61-7bit), plus SPACE and DELETE.
    // Each row starts at the indicated byte value. NUL marks an unassigned position.
    const String CHARACTERS =
        " !\"#\u00A4%&'()*+,-./" +  // 0x20
        "0123456789:;<=>?" +        // 0x30
        "@ABCDEFGHIJKLMNO" +        // 0x40
        "PQRSTUVWXYZ[\0]\0_" +      // 0x50
        "\0abcdefghijklmno" +       // 0x60
        "pqrstuvwxyz\0|\0\0\u007F"; // 0x70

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

        Byte[] payload = new Byte[inputString.Length];
        for (Int32 i = 0; i < inputString.Length; i++) {
            Char character = inputString[i];
            Int32 index = CHARACTERS.IndexOf(character);
            if (index < 0 || character == '\0') {
                throw new InvalidDataException(String.Format(InvalidType, TYPE));
            }
            payload[i] = (Byte)(FIRST_CODE + index);
        }

        Initialize(Asn1Utils.EncodeAsReader(payload, TYPE));
        Value = inputString;
    }
    protected override String Decode(ReadOnlySpan<Byte> payload) {
        var sb = new StringBuilder(payload.Length);
        foreach (Byte code in payload) {
            Int32 index = code - FIRST_CODE;
            if (index < 0 || index >= CHARACTERS.Length || CHARACTERS[index] == '\0') {
                throw new InvalidDataException(String.Format(InvalidType, TYPE));
            }
            sb.Append(CHARACTERS[index]);
        }

        return sb.ToString();
    }
}
