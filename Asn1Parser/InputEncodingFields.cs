using System;

namespace SysadminsLV.Asn1Parser;

/// <summary>
/// Describes the encoded fragment selected by <see cref="AsnFormatter.TryInputEncoding"/>.
/// </summary>
public readonly struct InputEncodingFields {
    internal InputEncodingFields(EncodingType encoding, Int32 binaryLength, Int32 offset, Int32 length) {
        Encoding = encoding;
        BinaryLength = binaryLength;
        Offset = offset;
        Length = length;
    }

    /// <summary>
    /// Gets the resolved encoding.
    /// </summary>
    public EncodingType Encoding { get; }
    /// <summary>
    /// Gets the decoded size in bytes.
    /// </summary>
    public Int32 BinaryLength { get; }
    /// <summary>
    /// Gets the character offset of the fragment relative to the supplied input span.
    /// </summary>
    public Int32 Offset { get; }
    /// <summary>
    /// Gets the length of the encoded fragment in characters, including any PEM markers or HEX metadata.
    /// </summary>
    public Int32 Length { get; }
}
