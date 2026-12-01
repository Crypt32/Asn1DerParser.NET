using System;
using System.IO;
using System.Numerics;

namespace SysadminsLV.Asn1Parser.Utils.CLRExtensions;

/// <summary>
/// Extension class for <see cref="BigInteger"/> class.
/// </summary>
internal static class BigIntegerExtensions {
    /// <summary>
    /// Gets a byte array in the big-endian order.
    /// </summary>
    /// <param name="bigInteger">An <see cref="BigInteger"/> class instance.</param>
    /// <returns>Byte array in a big-endian order.</returns>
    public static ReadOnlySpan<Byte> GetAsnBytes(this BigInteger bigInteger) {
        Byte[] bytes = bigInteger.ToByteArray();
        Array.Reverse(bytes); // In-place reverse, single allocation
        return bytes;
    }

    public static BigInteger FromAsnBytes(ReadOnlySpan<Byte> payload) {
        if (payload.IsEmpty) {
            throw new InvalidDataException("ASN.1 integer content must contain at least one byte.");
        }
        if (payload.Length > 1) {
            Int32 sign = payload[1] & 0x80;
            if ((payload[0] == 0x00 && sign == 0) || (payload[0] == 0xff && sign != 0)) {
                throw new InvalidDataException("ASN.1 integer content contains a redundant sign byte.");
            }
        }

#if NET8_0_OR_GREATER
        return new BigInteger(payload, isUnsigned: false, isBigEndian: true);
#else
        Byte[] bytes = payload.ToArray();
        Array.Reverse(bytes);
        return new BigInteger(bytes);
#endif
    }
}
