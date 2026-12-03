using System;
using System.IO;
using System.Threading;

namespace SysadminsLV.Asn1Parser.Universal;

/// <summary>
/// Represents an ASN.1 <strong>OCTET_STRING</strong> data type.
/// </summary>
public sealed class Asn1OctetString : Asn1Universal {
    const Asn1Type TYPE = Asn1Type.OCTET_STRING;
    Byte[]? value;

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
    public Asn1OctetString(Asn1Reader asn) : base(asn, TYPE) { }
    /// <summary>
    /// Initializes a new instance of <strong>Asn1NumericString</strong> from a ASN.1-encoded memory buffer.
    /// </summary>
    /// <param name="rawData">ASN.1-encoded memory buffer.</param>
    /// <param name="tagged">Boolean value that indicates whether the byte array in <strong>rawData</strong> parameter is encoded or not.</param>
    /// <exception cref="Asn1InvalidTagException">
    /// <strong>rawData</strong> is not <strong>NumericString</strong> data type.
    /// </exception>
    /// <exception cref="InvalidDataException">
    /// Input data contains invalid NumericString character.
    /// </exception>
    public Asn1OctetString(ReadOnlyMemory<Byte> rawData, Boolean tagged) : base(TYPE) {
        if (tagged) {
            var asn = new Asn1Reader(rawData);
            if (asn.Tag != Tag) {
                throw new Asn1InvalidTagException(asn.GetAbsoluteOffset(), String.Format(InvalidType, TYPE.ToString()));
            }
            Initialize(asn);
        } else {
            Initialize(Asn1Utils.EncodeAsReader(rawData.Span, TYPE));
        }
    }

    /// <summary>
    /// Gets a mutable copy of the value. Subsequent calls return the same array.
    /// </summary>
    [Obsolete("Use 'GetValue()' method instead.")]
    public Byte[] Value => Volatile.Read(ref value) ?? getValueCopy();

    Byte[] getValueCopy() {
        Byte[] copy = GetValue().ToArray();
        return Interlocked.CompareExchange(ref value, copy, null) ?? copy;
    }

    /// <summary>
    /// Gets value associated with the current object.
    /// </summary>
    /// <returns>A read-only slice of the internal buffer containing the payload.</returns>
    public ReadOnlyMemory<Byte> GetValue() {
        return GetPayloadAsMemory();
    }
}
