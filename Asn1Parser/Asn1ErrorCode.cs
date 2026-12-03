using System;

namespace SysadminsLV.Asn1Parser;

/// <summary>
/// ASN.1 status codes defined by Windows CryptoAPI.
/// </summary>
public enum Asn1ErrorCode : Int32 {
    /// <summary>
    /// The base ASN.1 encoding or decoding error code.
    /// </summary>
    Error = unchecked((Int32)0x80093100),
    /// <summary>
    /// An internal encoding or decoding error.
    /// </summary>
    InternalError = unchecked((Int32)0x80093101),
    /// <summary>
    /// Unexpected end of data.
    /// </summary>
    EndOfData = unchecked((Int32)0x80093102),
    /// <summary>
    /// Corrupted data.
    /// </summary>
    CorruptData = unchecked((Int32)0x80093103),
    /// <summary>
    /// A value is too large.
    /// </summary>
    ValueTooLarge = unchecked((Int32)0x80093104),
    /// <summary>
    /// An ASN.1 constraint was violated.
    /// </summary>
    ConstraintViolation = unchecked((Int32)0x80093105),
    /// <summary>
    /// Insufficient memory.
    /// </summary>
    OutOfMemory = unchecked((Int32)0x80093106),
    /// <summary>
    /// A buffer overflow.
    /// </summary>
    BufferOverflow = unchecked((Int32)0x80093107),
    /// <summary>
    /// The operation is unsupported for this PDU.
    /// </summary>
    UnsupportedPdu = unchecked((Int32)0x80093108),
    /// <summary>
    /// Invalid arguments.
    /// </summary>
    BadArguments = unchecked((Int32)0x80093109),
    /// <summary>
    /// An invalid REAL value.
    /// </summary>
    BadReal = unchecked((Int32)0x8009310a),
    /// <summary>
    /// An invalid tag value.
    /// </summary>
    BadTag = unchecked((Int32)0x8009310b),
    /// <summary>
    /// An invalid CHOICE value.
    /// </summary>
    BadChoice = unchecked((Int32)0x8009310c),
    /// <summary>
    /// An invalid encoding rule.
    /// </summary>
    BadEncodingRule = unchecked((Int32)0x8009310d),
    /// <summary>
    /// Invalid UTF-8 data.
    /// </summary>
    BadUtf8 = unchecked((Int32)0x8009310e),
    /// <summary>
    /// An invalid PDU type.
    /// </summary>
    BadPduType = unchecked((Int32)0x80093133),
    /// <summary>
    /// The operation is not implemented.
    /// </summary>
    NotImplemented = unchecked((Int32)0x80093134),
    /// <summary>
    /// Unknown extensions were skipped.
    /// </summary>
    UnknownExtensions = unchecked((Int32)0x80093201),
    /// <summary>
    /// End of data was expected.
    /// </summary>
    ExpectedEndOfData = unchecked((Int32)0x80093202),
}
