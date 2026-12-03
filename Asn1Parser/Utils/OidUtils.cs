using System;
using System.Collections.Generic;
using System.IO;
using System.Numerics;

namespace SysadminsLV.Asn1Parser.Utils;
static class OidUtils {
    public static IEnumerable<Byte> EncodeOidArc(BigInteger arcValue) {
        if (arcValue.Sign < 0) {
            throw new ArgumentOutOfRangeException(nameof(arcValue), "Object identifier arcs must be non-negative.");
        }

        // The least significant group goes last and has no continuation bit.
        List<Byte> rawOid = [(Byte)(arcValue & 0x7f)];
        while ((arcValue >>= 7) > 0) {
            rawOid.Add((Byte)(0x80 | (arcValue & 0x7f)));
        }
        rawOid.Reverse();
        return rawOid;
    }
    public static BigInteger DecodeOidArc(ReadOnlySpan<Byte> payload, ref Int32 offset) {
        if (payload[offset] == 0x80) {
            throw new InvalidDataException("Object identifier arc has a leading zero group.");
        }

        BigInteger value = BigInteger.Zero;
        while (offset < payload.Length) {
            Byte current = payload[offset++];
            value = (value << 7) | (current & 0x7f);
            if ((current & 0x80) == 0) {
                return value;
            }
        }
        throw new InvalidDataException("Object identifier arc extends beyond the payload.");
    }
}
