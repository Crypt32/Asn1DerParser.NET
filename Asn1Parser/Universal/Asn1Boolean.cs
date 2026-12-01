using System;
using System.IO;

namespace SysadminsLV.Asn1Parser.Universal;

/// <summary>
/// Represents an ASN.1 <strong>BOOLEAN</strong> data type.
/// </summary>
public sealed class Asn1Boolean : Asn1Universal {
    const Asn1Type TYPE = Asn1Type.BOOLEAN;

    /// <summary>
    /// Initializes a new instance of the <strong>Asn1Boolean</strong> class from an <see cref="Asn1Reader"/>
    /// object.
    /// </summary>
    /// <param name="asn">Existing <see cref="Asn1Reader"/> object.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// Current position in the <strong>ASN.1</strong> object is not valid <strong>BOOLEAN</strong> data type.
    /// </exception>
    public Asn1Boolean(Asn1Reader asn) : base(asn, TYPE) {
        m_decode(asn);
    }
    /// <summary>
    /// Initializes a new instance of <strong>Asn1Boolean</strong> from a ASN.1-encoded memory buffer.
    /// </summary>
    /// <param name="rawData">ASN.1-encoded memory buffer.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// <strong>rawData</strong> is not valid <strong>BOOLEAN</strong> data type.
    /// </exception>
    public Asn1Boolean(ReadOnlyMemory<Byte> rawData) : this(new Asn1Reader(rawData)) { }
    /// <summary>
    /// Initializes a new instance of the <strong>Asn1Boolean</strong> class from a boolean value.
    /// </summary>
    /// <param name="fValue">Boolean value to encode.</param>
    public Asn1Boolean(Boolean fValue) : base(TYPE) {
        m_encode(fValue);
    }
    /// <summary>
    /// Gets value associated with the current object.
    /// </summary>
    public Boolean Value { get; private set; }

    void m_encode(Boolean fValue) {
        Value = fValue;
        Byte value = (Byte)(fValue ? 255 : 0);
        Initialize(Asn1Utils.EncodeAsReader([value], TYPE));
    }
    void m_decode(Asn1Reader asn) {
        ReadOnlySpan<Byte> payload = asn.GetPayloadAsMemory().Span;
        if (payload.Length != 1 || payload[0] is not (0x00 or 0xff)) {
            throw new InvalidDataException(String.Format(InvalidType, TYPE.ToString()));
        }
        Value = payload[0] == 0xff;
    }
}
