using System;
using System.Runtime.InteropServices;

namespace SysadminsLV.Asn1Parser;

/// <summary>
/// The exception that is thrown when a data stream contains invalid ASN.1 type or type is not the one client expects.
/// </summary>
[Serializable]
[ComVisible(true)]
public sealed class Asn1InvalidTagException : Exception {
    /// <summary>
    /// Initializes a new instance of the <see cref="Asn1InvalidTagException"/> class with a specified offset 
    /// and a reference to the inner exception that is the cause of this exception.
    /// </summary>
    /// <param name="offset">The zero-based position of the first byte of the invalid tag.</param>
    /// <param name="innerException">The exception that is the cause of the current exception, or a null reference if no inner exception is specified.</param>
    public Asn1InvalidTagException(Int32 offset, Exception innerException) : base($"ASN1 bad tag value met at offset:{offset}.", innerException) {
        HResult = (Int32)Asn1ErrorCode.BadTag;
        Offset = offset;
        ErrorCode = Asn1ErrorCode.BadTag;
    }
    /// <summary>
    /// Initializes a new instance of the <see cref="Asn1InvalidTagException"/> class with a specified error message, 
    /// the zero-based position of the invalid tag, and a reference to the inner exception that is the cause of this exception.
    /// </summary>
    /// <param name="offset">The zero-based position of the first byte of the invalid tag.</param>
    /// <param name="message">The error message that explains the reason for the exception.</param>
    /// <param name="innerException">The exception that is the cause of the current exception, or a null reference if no inner exception is specified.</param>
    public Asn1InvalidTagException(Int32 offset, String message, Exception innerException) : base(message, innerException) {
        Offset = offset;
        ErrorCode = Asn1ErrorCode.BadTag;
    }

    /// <summary>Initializes an exception for an invalid or unexpected ASN.1 tag.</summary>
    /// <param name="offset">The zero-based position where the invalid tag starts or a missing tag was expected.</param>
    /// <param name="message">The error message. If null, a default message is used.</param>
    /// <param name="errorCode">The associated CryptoAPI ASN.1 code, or null if unavailable.</param>
    public Asn1InvalidTagException(Int32 offset, String? message = null, Asn1ErrorCode? errorCode = Asn1ErrorCode.BadTag)
        : base(message ?? $"ASN1 bad tag value met at offset:{offset}.") {
        HResult = (Int32)Asn1ErrorCode.BadTag;
        Offset = offset;
        ErrorCode = errorCode;
    }

    /// <summary>
    /// Gets the zero-based offset in the original input where the invalid ASN.1 tag starts or a missing tag was expected.
    /// </summary>
    public Int32 Offset { get; }
    /// <summary>
    /// Gets the CryptoAPI ASN.1 code associated with the error, if available.
    /// </summary>
    public Asn1ErrorCode? ErrorCode { get; }
}
