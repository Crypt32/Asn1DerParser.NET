using System;
using System.Buffers.Text;
using System.Text;
using SysadminsLV.Asn1Parser.Utils.CLRExtensions;

namespace SysadminsLV.Asn1Parser;

static class BinaryToBase64Formatter {
    public static String ToBase64(ReadOnlySpan<Byte> rawData, EncodingType encoding, EncodingFormat format) {
        const Int32 encodedRowLength = 64;
        const Int32 inputRowLength = encodedRowLength / 4 * 3;

        Int32 b64Length = Base64.GetMaxEncodedToUtf8Length(rawData.Length);
        String eol = format.GetEndOfLine();
        PemHeader? pem = encoding == EncodingType.Base64 ? null : getPemHeader(encoding);
        String? header = pem?.GetHeader();
        String? footer = pem?.GetFooter();

        Int32 totalLength = checked(b64Length + (b64Length / encodedRowLength + 1) * eol.Length);
        if (pem is not null) {
            totalLength = checked(totalLength + header!.Length + footer!.Length + 2 * eol.Length);
        }

        var sb = new StringBuilder(totalLength);
        if (pem is not null) {
            sb.Append(header).Append(eol);
        }

        Span<Byte> encodedRow = stackalloc Byte[encodedRowLength];
        Char[] textRow = new Char[encodedRowLength];
        while (!rawData.IsEmpty) {
            Int32 inputLength = Math.Min(rawData.Length, inputRowLength);
            _ = Base64.EncodeToUtf8(rawData.Slice(0, inputLength), encodedRow, out _, out Int32 written);
            for (Int32 i = 0; i < written; i++) {
                textRow[i] = (Char)encodedRow[i];
            }

            sb.Append(textRow, 0, written);
            if (written == encodedRowLength) {
                sb.Append(eol);
            }
            rawData = rawData.Slice(inputLength);
        }

        if (pem is not null) {
            sb.Append(eol).Append(footer);
        }

        return sb.Append(eol).ToString();
    }

    static PemHeader getPemHeader(EncodingType encoding) {
        if (PemHeader.ContainsEncoding(encoding)) {
            return PemHeader.GetHeader(encoding);
        }

        throw new ArgumentOutOfRangeException(nameof(encoding), encoding, "The encoding does not specify a supported PEM header.");
    }
}
