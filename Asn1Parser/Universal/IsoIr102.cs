using System;
using System.IO;
using System.Text;

namespace SysadminsLV.Asn1Parser.Universal;

static class IsoIr102 {
    const Int32 FIRST_CODE = 0x20;
    // ISO-IR 102 (RFC 1345, T.61-7bit), plus SPACE and DELETE.
    // NUL marks an unassigned position.
    const String CHARACTERS =
        " !\"#\u00A4%&'()*+,-./" +
        "0123456789:;<=>?" +
        "@ABCDEFGHIJKLMNO" +
        "PQRSTUVWXYZ[\0]\0_" +
        "\0abcdefghijklmno" +
        "pqrstuvwxyz\0|\0\0\u007F";

    internal static Byte[] Encode(String inputString, String errorMessage) {
        Byte[] payload = new Byte[inputString.Length];
        for (Int32 i = 0; i < inputString.Length; i++) {
            Char character = inputString[i];
            Int32 index = CHARACTERS.IndexOf(character);
            if (index < 0 || character == '\0') {
                throw new ArgumentException(errorMessage, nameof(inputString));
            }
            payload[i] = (Byte)(FIRST_CODE + index);
        }
        return payload;
    }

    internal static String Decode(ReadOnlySpan<Byte> payload, String errorMessage) {
        var result = new StringBuilder(payload.Length);
        foreach (Byte code in payload) {
            Int32 index = code - FIRST_CODE;
            if (index < 0 || index >= CHARACTERS.Length || CHARACTERS[index] == '\0') {
                throw new InvalidDataException(errorMessage);
            }
            result.Append(CHARACTERS[index]);
        }
        return result.ToString();
    }
}
