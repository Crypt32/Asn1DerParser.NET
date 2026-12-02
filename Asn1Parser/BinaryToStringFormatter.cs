using System;
using System.Buffers.Text;
using System.Text;
using SysadminsLV.Asn1Parser.Utils.CLRExtensions;

namespace SysadminsLV.Asn1Parser;

static class BinaryToStringFormatter {
    public static String ToHexRaw(ReadOnlySpan<Byte> rawData, EncodingFormat format, Boolean forceUpperCase) {
        String eol = format.GetEndOfLine();
        Int32 length = checked(rawData.Length * 2 + eol.Length);
#if NET10_0_OR_GREATER
        return String.Create(length, new HexRawState(rawData, eol, forceUpperCase), static (destination, state) => {
            Int32 written;
            if (state.ForceUpperCase) {
                _ = Convert.TryToHexString(state.Data, destination, out written);
            } else {
                _ = Convert.TryToHexStringLower(state.Data, destination, out written);
            }
            state.EndOfLine.AsSpan().CopyTo(destination.Slice(written));
        });
#else
        var sb = new StringBuilder(length);
        foreach (Byte b in rawData) {
            sb.AppendHexOctet(b, forceUpperCase);
        }

        return sb.Append(eol).ToString();
#endif
    }

#if NET10_0_OR_GREATER
    readonly ref struct HexRawState(ReadOnlySpan<Byte> data, String endOfLine, Boolean forceUpperCase) {
        public readonly ReadOnlySpan<Byte> Data = data;
        public readonly String EndOfLine = endOfLine;
        public readonly Boolean ForceUpperCase = forceUpperCase;
    }
#endif

    public static String ToHex(ReadOnlySpan<Byte> rawData, EncodingFormat format, Boolean forceUpperCase) {
        String eol = format.GetEndOfLine();
        Int32 separators = Math.Max(0, rawData.Length - 1);
        Int32 rowBreaks = separators / 16;
        Int32 extraSpaces = eol.Length == 0 ? 0 : separators / 8 - rowBreaks;
        Int32 length = checked(rawData.Length * 2 + separators + extraSpaces
            + rowBreaks * (Math.Max(1, eol.Length) - 1) + eol.Length);
        var sb = new StringBuilder(length);
        for (Int32 index = 0; index < rawData.Length; index++) {
            sb.AppendHexOctet(rawData[index], forceUpperCase);
            
            Boolean isLast = index + 1 == rawData.Length;
            if (isLast) {
                continue; // no trailing space/newline chunk before final format.GetEndOfLine()
            }
            
            if (index == 0) {
                sb.Append(' ');
                continue;
            }
            if ((index + 1) % 16 == 0) {
                // if current octet is the last octet in a row, append EOL format
                switch (format) {
                    case EncodingFormat.NOCRLF:
                        sb.Append(' ');
                        break;
                    case EncodingFormat.CRLF:
                        sb.Append("\r\n"); break;
                    case EncodingFormat.NOCR:
                        sb.Append('\n'); break;
                }
            } else if ((index + 1) % 8 == 0 && format != EncodingFormat.NOCRLF) {
                sb.Append("  ");
            } else {
                sb.Append(' ');
            }
        }

        return sb.Append(eol).ToString();
    }
    public static String ToHexAddress(ReadOnlySpan<Byte> rawData, EncodingFormat format, Boolean forceUpperCase) {
        Int32 addrLength = getAddrLength(rawData.Length);
        String eol = format == EncodingFormat.NOCR ? "\n" : "\r\n";
        String eof = format.GetEndOfLine();
        Int32 separators = Math.Max(0, rawData.Length - 1);
        Int32 rowBreaks = separators / 16;
        Int32 totalRows = rawData.IsEmpty ? 0 : rowBreaks + 1;
        Int32 extraSpaces = separators / 8 - rowBreaks;
        Int32 bufferSize = checked(rawData.Length * 2 + separators + extraSpaces
            + rowBreaks * (eol.Length - 1) + getAddressPaneLength(rawData.Length, totalRows, addrLength) + eof.Length);
        String digits = forceUpperCase ? "0123456789ABCDEF" : "0123456789abcdef";

        var sb = new StringBuilder(bufferSize);
        Int32 addressShift = (addrLength - 1) * 4;
        for (Int32 index = 0; index < rawData.Length; index++) {
            if (index % 16 == 0) {
                appendAddress(sb, index, digits, ref addressShift);
            }
            sb.AppendHexOctet(rawData[index], forceUpperCase);

            Boolean isLast = index + 1 == rawData.Length;
            if (isLast) {
                continue; // no trailing space/newline chunk before final format.GetEndOfLine()
            }

            if (index == 0) {
                sb.Append(' ');
                continue;
            }

            if ((index + 1) % 16 == 0) {
                // if current octet is the last octet in a row, append EOL format
                sb.Append(eol);
            } else if ((index + 1) % 8 == 0) {
                // if current octet is center octet in a row, append extra space
                sb.Append("  ");
            } else {
                sb.Append(' ');
            }
        }

        return sb.Append(eof).ToString();
    }
    public static String ToHexAscii(ReadOnlySpan<Byte> rawData, EncodingFormat format, Boolean forceUpperCase) {
        return toHexWithAscii(rawData, format, forceUpperCase, includeAddress: false);
    }

    public static String ToHexAddressAndAscii(ReadOnlySpan<Byte> rawData, EncodingFormat format, Boolean forceUpperCase) {
        return toHexWithAscii(rawData, format, forceUpperCase, includeAddress: true);
    }

    // unified function to write hex and ascii with or without address prefix. This is used to avoid code duplication between ToHexAscii and ToHexAddressAndAscii.
    static String toHexWithAscii(ReadOnlySpan<Byte> rawData, EncodingFormat format, Boolean forceUpperCase, Boolean includeAddress) {
        const Int32 bytesPerRow = 16;
        const Int32 halfRowWidth = bytesPerRow / 2;
        const Int32 asciiColumn = 51;

        String eof = format.GetEndOfLine();
        String eol = format == EncodingFormat.NOCR ? "\n" : "\r\n";
        Int32 rowCount = rawData.IsEmpty ? 0 : (rawData.Length - 1) / bytesPerRow + 1;
        Int32 addrLength = includeAddress ? getAddrLength(rawData.Length) : 0;
        Int32 addressPaneLength = includeAddress ? getAddressPaneLength(rawData.Length, rowCount, addrLength) : 0;
        Int32 length = checked(rawData.Length + rowCount * asciiColumn + Math.Max(0, rowCount - 1) * eol.Length
            + addressPaneLength + eof.Length);
        var sb = new StringBuilder(length);
        String digits = forceUpperCase ? "0123456789ABCDEF" : "0123456789abcdef";
        Int32 addressShift = (addrLength - 1) * 4;
        Int32 offset = 0;

        while (!rawData.IsEmpty) {
            if (includeAddress) {
                appendAddress(sb, offset, digits, ref addressShift);
            }
            Int32 hexStart = sb.Length;
            ReadOnlySpan<Byte> row = rawData.Slice(0, Math.Min(bytesPerRow, rawData.Length));
            for (Int32 index = 0; index < row.Length; index++) {
                if (index > 0) {
                    sb.Append(' ', index == halfRowWidth ? 2 : 1);
                }
                sb.AppendHexOctet(row[index], forceUpperCase);
            }

            // Align ASCII relative to the hex column, after any address prefix.
            sb.Append(' ', asciiColumn - (sb.Length - hexStart));
            foreach (Byte value in row) {
                sb.Append(value is >= 32 and <= 126 ? (Char)value : '.');
            }

            offset += row.Length;
            rawData = rawData.Slice(row.Length);
            if (!rawData.IsEmpty) {
                sb.Append(eol);
            }
        }

        return sb.Append(eof).ToString();
    }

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

    #region string finalizers

    static PemHeader getPemHeader(EncodingType encoding) {
        if (PemHeader.ContainsEncoding(encoding)) {
            return PemHeader.GetHeader(encoding);
        }

        throw new ArgumentException("Specified encoding is not valid Base64 encoding.");
    }

    #endregion

    #region helper methods

    static void appendAddress(StringBuilder sb, Int32 offset, String digits, ref Int32 addressShift) {
        // A new hex digit is needed when the offset exceeds the current width, e.g. 0x10000 after 0xFFFF.
        if (offset >= (1L << (addressShift + 4))) {
            addressShift += 4;
        }
        // Write the most significant digit first, moving four bits at a time.
        for (Int32 shift = addressShift; shift >= 0; shift -= 4) {
            sb.Append(digits[(offset >> shift) & 0xF]);
        }
        sb.Append("    ");
    }

    static Int32 getAddressPaneLength(Int32 inputLength, Int32 rowCount, Int32 addrLength) {
        Int32 length = checked(rowCount * (addrLength + 4));
        // Address padding sets a minimum width. Count the extra digit on each row beyond each threshold.
        for (Int64 threshold = 1L << (addrLength * 4); threshold < inputLength; threshold <<= 4) {
            length = checked(length + (Int32)((inputLength - 1 - threshold) / 16 + 1));
        }
        return length;
    }

    static Int32 getAddrLength(Int32 size) {
        Int32 div = size / 16;
        if (size % 16 > 0) { div++; }
        String h = $"{div:x}";
        return h.Length < 4
            ? 4
            : h.Length % 2 == 0 ? h.Length : h.Length + 1;
    }

    #endregion
}