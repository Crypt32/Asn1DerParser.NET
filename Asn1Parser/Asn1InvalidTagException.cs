using System;
using System.Runtime.InteropServices;

namespace SysadminsLV.Asn1Parser;

/// <summary>
/// The exception that is thrown when a data stream contains invalid ASN.1 type or type is not the one client expects.
/// </summary>
[Serializable]
[ComVisible(true)]
public sealed class Asn1InvalidTagException : Exception {
    /// <inheritdoc />
    public Asn1InvalidTagException(Int32 offset, Exception innerException)
        : base($"ASN1 bad tag value met at offset:{offset}.", innerException) {
        HResult = (Int32)Asn1ErrorCode.BadTag;
        Offset = offset;
        ErrorCode = Asn1ErrorCode.BadTag;
    }
    /// <inheritdoc />
    public Asn1InvalidTagException(Int32 offset, String message, Exception innerException) : base(message, innerException) {
        Offset = offset;
        ErrorCode = Asn1ErrorCode.BadTag;
    }

    /// <summary>Initializes an exception for an invalid or unexpected ASN.1 tag.</summary>
    /// <param name="offset">The zero-based position of the first byte of the invalid tag.</param>
    /// <param name="message">The error message. If null, a default message is used.</param>
    /// <param name="errorCode">The associated CryptoAPI ASN.1 code, or null if unavailable.</param>
    public Asn1InvalidTagException(Int32 offset, String? message = null, Asn1ErrorCode? errorCode = Asn1ErrorCode.BadTag)
        : base(message ?? $"ASN1 bad tag value met at offset:{offset}.") {
        HResult = (Int32)Asn1ErrorCode.BadTag;
        Offset = offset;
        ErrorCode = errorCode;
    }

    /// <summary>
    /// Gets the zero-based offset of the first byte of the invalid ASN.1 tag in the original input.
    /// </summary>
    public Int32 Offset { get; }
    /// <summary>
    /// Gets the CryptoAPI ASN.1 code associated with the error, if available.
    /// </summary>
    public Asn1ErrorCode? ErrorCode { get; }
}
